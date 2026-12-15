//! The control plane's replicated state and the commands that change it.
//!
//! Every replica applies the same decided log in the same order, so this
//! module must be deterministic: no clocks, no randomness, no I/O. That
//! includes authorization: each entry carries the caller, and [`State::apply`]
//! checks the caller's permissions against the state *at that point in the
//! log*. A replica with a stale view may accept a request, but the decision
//! that counts is the one every replica reaches when applying it.

use std::collections::BTreeMap;

use anyhow::{Result, bail, ensure};
use catnap_types::net::Egress;
use serde::{Deserialize, Serialize};

use crate::rebac::{Graph, Obj, Schema, Subject, Tuple};

/// The cluster object whose `admin` relation grants everything.
pub const CLUSTER: &str = "cluster:main";

/// Who is acting: from their client certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    /// `user:alice` or `node:n1`.
    pub subject: Obj,
    /// The CA marked the certificate as an administrator's.
    pub admin: bool,
    /// The scheduler on the Paxos leader. Never set from a certificate.
    #[serde(default)]
    pub system: bool,
}

impl Principal {
    pub fn system() -> Self {
        Self {
            subject: Obj::new("node", "scheduler"),
            admin: false,
            system: true,
        }
    }
}

/// Keep near (or away from) another service's replicas, judged per value
/// of `topology`: `node`, or a node tag key such as `zone`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Affinity {
    /// `namespace/name`.
    pub service: String,
    pub topology: String,
    #[serde(default)]
    pub anti: bool,
    /// Required rules filter nodes; preferred ones only weigh in.
    #[serde(default)]
    pub required: bool,
}

/// One replica's assignment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Instance {
    pub service: String,
    pub index: u32,
    pub node: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Restart {
    #[default]
    Always,
    OnFailure,
    Never,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Port {
    pub name: String,
    pub port: u16,
    #[serde(default = "tcp")]
    pub proto: String,
}

fn tcp() -> String {
    "tcp".into()
}

/// How a replica proves it's healthy: a TCP connect, or an HTTP GET
/// answered with 2xx when `path` is set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Health {
    pub port: u16,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "five")]
    pub interval_secs: u32,
}

fn five() -> u32 {
    5
}

fn one() -> u8 {
    1
}

fn mib() -> u32 {
    512
}

/// A service: N replicas of one VM definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceSpec {
    /// `namespace/name`.
    pub name: String,
    /// Root filesystem under each node's `~/.catnap/rootfs/`.
    pub image: String,
    pub command: Vec<String>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub hypervisor: Option<String>,
    #[serde(default = "one")]
    pub cpus: u8,
    #[serde(default = "mib")]
    pub memory_mib: u32,
    pub replicas: u32,
    /// Node tag selectors; a replica goes on a node matching any of them.
    #[serde(default)]
    pub placement: Vec<String>,
    #[serde(default)]
    pub restart: Restart,
    #[serde(default)]
    pub ports: Vec<Port>,
    #[serde(default)]
    pub health: Option<Health>,
    #[serde(default = "open")]
    pub egress: Egress,
    #[serde(default)]
    pub allow: Vec<String>,
    /// Spread replicas evenly over this node tag's values (e.g. `zone`).
    #[serde(default)]
    pub spread: Option<String>,
    #[serde(default)]
    pub affinity: Vec<Affinity>,
}

fn open() -> Egress {
    Egress::Open
}

/// `namespace/name`, each part a valid catnap name.
pub fn split_service(name: &str) -> Result<(&str, &str)> {
    let Some((ns, n)) = name.split_once('/') else {
        bail!("service {name:?} must be NAMESPACE/NAME");
    };
    catnap_types::validate_name(ns).map_err(anyhow::Error::msg)?;
    catnap_types::validate_name(n).map_err(anyhow::Error::msg)?;
    Ok((ns, n))
}

impl ServiceSpec {
    pub fn validate(&self) -> Result<()> {
        split_service(&self.name)?;
        catnap_types::validate_name(&crate::sched::instance_id(
            &self.name,
            self.replicas.max(1) - 1,
        ))
        .map_err(|_| anyhow::anyhow!("service name {} is too long for its VM names", self.name))?;
        if let Some(key) = &self.spread {
            catnet::mesh::identity::validate_label("tag", key)?;
        }
        ensure!(self.affinity.len() <= 16, "at most 16 affinity rules");
        for r in &self.affinity {
            split_service(&r.service)?;
            if r.topology != "node" {
                catnet::mesh::identity::validate_label("tag", &r.topology)?;
            }
        }
        catnap_types::validate_name(&self.image).map_err(anyhow::Error::msg)?;
        ensure!(
            !self.command.is_empty(),
            "service {} has no command",
            self.name
        );
        ensure!(self.replicas <= 1000, "at most 1000 replicas");
        ensure!(
            self.cpus >= 1 && self.memory_mib >= 64,
            "too little CPU or memory"
        );
        for sel in &self.placement {
            catnet::share::Selector::parse(sel)?;
        }
        let mut names = std::collections::BTreeSet::new();
        for p in &self.ports {
            catnap_types::validate_name(&p.name).map_err(anyhow::Error::msg)?;
            ensure!(names.insert(&p.name), "port {} named twice", p.name);
            ensure!(
                p.port != 0 && ["tcp", "udp"].contains(&p.proto.as_str()),
                "bad port {}",
                p.name
            );
        }
        if let Some(h) = &self.health {
            ensure!(h.port != 0 && h.interval_secs >= 1, "bad health check");
            if let Some(path) = &h.path {
                ensure!(
                    path.starts_with('/') && !path.contains(char::is_whitespace),
                    "bad health check path"
                );
            }
        }
        catnap_types::net::NetSpec {
            egress: self.egress,
            allow: self.allow.clone(),
            groups: Vec::new(),
            assigned: None,
        }
        .validate()
        .map_err(anyhow::Error::msg)?;
        Ok(())
    }

    pub fn object(&self) -> Obj {
        Obj::new("service", &self.name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Service {
    pub spec: ServiceSpec,
    /// Log index of the last change to the spec.
    pub version: u64,
    /// Who last deployed it; placement is checked against their access to nodes.
    pub deployed_by: Obj,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Command {
    PutService(Box<ServiceSpec>),
    DeleteService(String),
    Scale {
        name: String,
        replicas: u32,
    },
    Relations {
        add: Vec<Tuple>,
        remove: Vec<Tuple>,
    },
    /// From the scheduler only.
    Place(crate::sched::Placement),
}

/// One log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, omnipaxos::macros::Entry)]
pub struct Entry {
    /// Chosen by the proposer, to hand the result back to the caller.
    pub id: u64,
    pub actor: Principal,
    pub cmd: Command,
}

/// Relations only napd writes, never users.
const SYSTEM_RELATIONS: [(&str, &str); 2] = [("service", "parent"), ("node", "zone")];

/// How many recent entry ids each replica remembers to drop re-proposals.
const DEDUP_WINDOW: usize = 65_536;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct State {
    pub services: BTreeMap<String, Service>,
    /// Replica assignments, by VM name.
    pub instances: BTreeMap<String, Instance>,
    pub graph: Graph,
    /// Number of log entries applied.
    pub applied: u64,
    /// Ids of recently applied entries, oldest first. A proposer re-proposes
    /// an entry it hasn't seen applied (a proposal forwarded to a leader
    /// that died is lost), so the same id can be decided twice; only the
    /// first takes effect.
    #[serde(skip)]
    recent: std::collections::VecDeque<u64>,
    #[serde(skip)]
    seen: std::collections::HashSet<u64>,
}

impl State {
    /// Whether `actor` has `permission` on `object` right now.
    pub fn allowed(
        &self,
        schema: &Schema,
        actor: &Principal,
        object: &Obj,
        permission: &str,
    ) -> Result<bool> {
        if actor.admin
            || self
                .graph
                .check(schema, &Obj::parse(CLUSTER)?, "admin", &actor.subject)?
        {
            return Ok(true);
        }
        self.graph.check(schema, object, permission, &actor.subject)
    }

    fn require(
        &self,
        schema: &Schema,
        actor: &Principal,
        object: &Obj,
        permission: &str,
    ) -> Result<()> {
        ensure!(
            self.allowed(schema, actor, object, permission)?,
            "{} may not {permission} {object}",
            actor.subject
        );
        Ok(())
    }

    /// Applies the next decided entry. The error is the caller's answer;
    /// a rejected entry changes nothing but still counts as applied.
    pub fn apply(&mut self, schema: &Schema, entry: &Entry) -> Result<String> {
        self.applied += 1;
        let index = self.applied;
        if entry.id != 0 {
            if !self.seen.insert(entry.id) {
                return Ok("already applied".into());
            }
            self.recent.push_back(entry.id);
            if self.recent.len() > DEDUP_WINDOW {
                let old = self.recent.pop_front().expect("non-empty");
                self.seen.remove(&old);
            }
        }
        let actor = &entry.actor;
        match &entry.cmd {
            Command::PutService(spec) => {
                spec.validate()?;
                let (ns, _) = split_service(&spec.name)?;
                let parent = Obj::new("namespace", ns);
                self.require(schema, actor, &parent, "deploy")?;
                let created = !self.services.contains_key(&spec.name);
                self.services.insert(
                    spec.name.clone(),
                    Service {
                        spec: (**spec).clone(),
                        version: index,
                        deployed_by: actor.subject.clone(),
                    },
                );
                self.graph.insert(Tuple {
                    object: spec.object(),
                    relation: "parent".into(),
                    subject: Subject::Obj(parent),
                });
                Ok(format!(
                    "{} {}",
                    spec.name,
                    if created { "created" } else { "updated" }
                ))
            }
            Command::DeleteService(name) => {
                ensure!(self.services.contains_key(name), "no service {name}");
                self.require(schema, actor, &Obj::new("service", name), "deploy")?;
                self.services.remove(name);
                self.instances.retain(|_, i| i.service != *name);
                self.graph.remove_object(&Obj::new("service", name));
                Ok(format!("{name} deleted"))
            }
            Command::Scale { name, replicas } => {
                ensure!(*replicas <= 1000, "at most 1000 replicas");
                ensure!(self.services.contains_key(name), "no service {name}");
                self.require(schema, actor, &Obj::new("service", name), "deploy")?;
                let svc = self.services.get_mut(name).expect("checked");
                svc.spec.replicas = *replicas;
                svc.version = index;
                Ok(format!("{name} scaled to {replicas}"))
            }
            Command::Place(p) => {
                ensure!(actor.system, "only the scheduler places replicas");
                for id in &p.remove {
                    self.instances.remove(id);
                }
                let mut placed = 0;
                for inst in &p.set {
                    // The service may have changed between planning and now.
                    let Some(svc) = self.services.get(&inst.service) else {
                        continue;
                    };
                    if inst.index >= svc.spec.replicas {
                        continue;
                    }
                    let id = crate::sched::instance_id(&inst.service, inst.index);
                    self.instances.insert(id, inst.clone());
                    placed += 1;
                }
                Ok(format!("{placed} placed, {} removed", p.remove.len()))
            }
            Command::Relations { add, remove } => {
                ensure!(
                    add.len() + remove.len() <= 1000,
                    "too many tuples in one write"
                );
                for t in add.iter().chain(remove) {
                    schema.validate(t)?;
                    if SYSTEM_RELATIONS.contains(&(t.object.ty.as_str(), t.relation.as_str())) {
                        bail!("{}#{} is managed by catnap", t.object.ty, t.relation);
                    }
                    self.require(schema, actor, &t.object, "manage")?;
                }
                // All checks pass before anything changes.
                for t in remove {
                    self.graph.remove(t);
                }
                for t in add {
                    self.graph.insert(t.clone());
                }
                Ok(format!("{} added, {} removed", add.len(), remove.len()))
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn user(name: &str, admin: bool) -> Principal {
        Principal {
            subject: Obj::new("user", name),
            admin,
            system: false,
        }
    }

    pub(crate) fn spec(name: &str) -> ServiceSpec {
        serde_json::from_value(serde_json::json!({
            "name": name, "image": "alpine", "command": ["/bin/sleep", "1000"], "replicas": 2
        }))
        .unwrap()
    }

    fn rel(add: &[&str]) -> Command {
        Command::Relations {
            add: add.iter().map(|t| Tuple::parse(t).unwrap()).collect(),
            remove: Vec::new(),
        }
    }

    fn run(state: &mut State, actor: &Principal, cmd: Command) -> Result<String> {
        state.apply(
            &Schema::catnap(),
            &Entry {
                id: 0,
                actor: actor.clone(),
                cmd,
            },
        )
    }

    #[test]
    fn deploy_needs_permission_granted_by_an_owner() {
        let mut s = State::default();
        let (root, alice, bob) = (user("root", true), user("alice", false), user("bob", false));
        let err = run(
            &mut s,
            &alice,
            Command::PutService(Box::new(spec("prod/api"))),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("may not deploy namespace:prod"),
            "{err}"
        );
        // A non-owner can't grant herself access.
        assert!(run(&mut s, &alice, rel(&["namespace:prod#deployer@user:alice"])).is_err());
        run(&mut s, &root, rel(&["namespace:prod#owner@user:alice"])).unwrap();
        run(&mut s, &alice, rel(&["namespace:prod#deployer@user:bob"])).unwrap();
        run(
            &mut s,
            &bob,
            Command::PutService(Box::new(spec("prod/api"))),
        )
        .unwrap();
        assert_eq!(s.services["prod/api"].spec.replicas, 2);
        run(
            &mut s,
            &bob,
            Command::Scale {
                name: "prod/api".into(),
                replicas: 5,
            },
        )
        .unwrap();
        assert_eq!(s.services["prod/api"].spec.replicas, 5);
        // A deployer can't hand out ownership.
        assert!(run(&mut s, &bob, rel(&["namespace:prod#owner@user:bob"])).is_err());
        // Nobody claims a service by rewriting its parent.
        assert!(
            run(
                &mut s,
                &alice,
                rel(&["service:prod/api#parent@namespace:evil"])
            )
            .is_err()
        );
        assert!(
            run(
                &mut s,
                &root,
                rel(&["service:prod/api#parent@namespace:evil"])
            )
            .is_err()
        );
        run(&mut s, &bob, Command::DeleteService("prod/api".into())).unwrap();
        assert!(s.services.is_empty());
        assert!(!s.graph.tuples().any(|t| t.object.ty == "service"));
        // Rejected entries still count as applied.
        assert_eq!(s.applied, 10);
    }

    #[test]
    fn rejected_writes_change_nothing() {
        let mut s = State::default();
        let root = user("root", true);
        run(&mut s, &root, rel(&["group:ops#owner@user:olga"])).unwrap();
        let olga = user("olga", false);
        // One allowed tuple and one forbidden one: neither is written.
        let err = run(
            &mut s,
            &olga,
            rel(&["group:ops#member@user:x", "namespace:prod#owner@user:olga"]),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("may not manage namespace:prod"),
            "{err}"
        );
        assert_eq!(s.graph.len(), 1);
        // Admin via a tuple works like an admin certificate.
        run(&mut s, &root, rel(&["cluster:main#admin@user:olga"])).unwrap();
        run(&mut s, &olga, rel(&["namespace:prod#owner@user:olga"])).unwrap();
    }

    #[test]
    fn specs_are_validated() {
        let mut bad = spec("prod/api");
        bad.name = "api".into();
        assert!(bad.validate().is_err());
        let mut bad = spec("prod/api");
        bad.placement = vec!["zone".into()];
        assert!(bad.validate().is_err());
        let mut bad = spec("prod/api");
        bad.egress = Egress::Restricted;
        assert!(
            bad.validate().is_err(),
            "restricted egress needs allow entries"
        );
        let mut ok = spec("prod/api");
        ok.ports = vec![Port {
            name: "http".into(),
            port: 8080,
            proto: "tcp".into(),
        }];
        ok.health = Some(Health {
            port: 8080,
            path: Some("/healthz".into()),
            interval_secs: 5,
        });
        ok.validate().unwrap();
    }
}
