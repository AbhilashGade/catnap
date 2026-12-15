//! The scheduler: decides which node runs each replica.
//!
//! [`plan`] is a pure function from the desired state (services and current
//! assignments) and what gossip says about the nodes (tags, capacity,
//! liveness) to a [`Placement`]: instances to assign and instances to drop.
//! The Paxos leader runs it and proposes the result, so placement is
//! decided once and replicated like any other write.
//!
//! For every missing replica, nodes are filtered, then scored:
//!
//! - **Filters:** alive; matching one of the service's placement selectors;
//!   memory left (CPUs may be overcommitted [`CPU_OVERCOMMIT`]-fold); every
//!   *required* affinity and anti-affinity rule holds, including other
//!   services' required anti-affinity toward this one.
//! - **Score:** preferred affinity rules (+/-), spread across the
//!   `spread` tag's values, fewer replicas of the same service on the
//!   node, then lower load. Ties go to the node name, so every leader picks
//!   the same node.
//!
//! An instance whose node has been down (or gone from the mesh) longer than
//! the grace period is dropped, and the next pass places it elsewhere.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::state::{Instance, State};

/// How many times a node's CPUs may be promised to replicas.
pub const CPU_OVERCOMMIT: u32 = 4;

/// What the scheduler knows about a node, from gossip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeView {
    pub name: String,
    pub tags: BTreeMap<String, String>,
    pub cpus: u32,
    pub memory_mib: u64,
    /// `None` while alive; how long it has been down or missing otherwise.
    pub down_for: Option<Duration>,
}

impl NodeView {
    fn alive(&self) -> bool {
        self.down_for.is_none()
    }

    /// The node's value for a topology key: its name for `node`, else a tag.
    fn domain(&self, topology: &str) -> Option<&str> {
        if topology == "node" {
            Some(&self.name)
        } else {
            self.tags.get(topology).map(String::as_str)
        }
    }
}

/// Where the scheduler learns about nodes (napd's mesh).
pub trait NodeSource: Send + Sync {
    fn nodes(&self) -> Vec<NodeView>;
}

/// Changes the leader proposes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Placement {
    pub set: Vec<Instance>,
    pub remove: Vec<String>,
}

impl Placement {
    pub fn is_empty(&self) -> bool {
        self.set.is_empty() && self.remove.is_empty()
    }
}

/// An instance's VM name: `<namespace>-<name>-<index>`.
pub fn instance_id(service: &str, index: u32) -> String {
    format!("{}-{index}", service.replace('/', "-"))
}

#[derive(Default, Clone)]
struct Load {
    cpus: u32,
    memory_mib: u64,
}

pub fn plan(state: &State, nodes: &[NodeView], grace: Duration) -> Placement {
    let by_name: BTreeMap<&str, &NodeView> = nodes.iter().map(|n| (n.name.as_str(), n)).collect();
    let mut out = Placement::default();
    // Instances that stay, by service.
    let mut kept: BTreeMap<&str, Vec<&Instance>> = BTreeMap::new();
    for (id, inst) in &state.instances {
        let gone = match state.services.get(&inst.service) {
            None => true,
            Some(svc) => inst.index >= svc.spec.replicas,
        };
        let lost = match by_name.get(inst.node.as_str()) {
            None => true,
            Some(n) => n.down_for.is_some_and(|d| d >= grace),
        };
        if gone || lost {
            out.remove.push(id.clone());
        } else {
            kept.entry(&inst.service).or_default().push(inst);
        }
    }

    // What each node already carries, and where each service runs.
    let mut load: BTreeMap<String, Load> = BTreeMap::new();
    let mut running: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for inst in kept.values().flatten() {
        let spec = &state.services[&inst.service].spec;
        let l = load.entry(inst.node.clone()).or_default();
        l.cpus += u32::from(spec.cpus);
        l.memory_mib += u64::from(spec.memory_mib);
        running
            .entry(inst.service.clone())
            .or_default()
            .push(inst.node.clone());
    }

    for (name, svc) in &state.services {
        let spec = &svc.spec;
        let have: BTreeSet<u32> = kept
            .get(name.as_str())
            .into_iter()
            .flatten()
            .map(|i| i.index)
            .collect();
        for index in (0..spec.replicas).filter(|i| !have.contains(i)) {
            let selectors: Vec<catnet::share::Selector> = spec
                .placement
                .iter()
                .filter_map(|s| catnet::share::Selector::parse(s).ok())
                .collect();
            let mut best: Option<(i64, &NodeView)> = None;
            for node in nodes.iter().filter(|n| n.alive()) {
                if !selectors.is_empty() && !selectors.iter().any(|s| s.matches(&node.tags)) {
                    continue;
                }
                let l = load.get(&node.name).cloned().unwrap_or_default();
                if l.memory_mib + u64::from(spec.memory_mib) > node.memory_mib
                    || l.cpus + u32::from(spec.cpus) > node.cpus * CPU_OVERCOMMIT
                {
                    continue;
                }
                let mut score: i64 = 0;
                let mut allowed = true;
                for rule in &spec.affinity {
                    let here = node.domain(&rule.topology);
                    let present = here.is_some_and(|v| {
                        running
                            .get(&rule.service)
                            .into_iter()
                            .flatten()
                            .filter_map(|n| by_name.get(n.as_str()))
                            .any(|other| other.domain(&rule.topology) == Some(v))
                    });
                    let satisfied = if rule.anti { !present } else { present };
                    if rule.required && !satisfied {
                        allowed = false;
                        break;
                    }
                    if !rule.required {
                        score += if satisfied { 100 } else { -100 };
                    }
                }
                if !allowed {
                    continue;
                }
                // Required anti-affinity holds both ways: don't land next to
                // a service that must stay away from this one.
                let repelled = state.services.iter().any(|(other, o)| {
                    o.spec.affinity.iter().any(|r| {
                        r.anti
                            && r.required
                            && r.service == *name
                            && node.domain(&r.topology).is_some_and(|v| {
                                running
                                    .get(other)
                                    .into_iter()
                                    .flatten()
                                    .filter_map(|n| by_name.get(n.as_str()))
                                    .any(|o| o.domain(&r.topology) == Some(v))
                            })
                    })
                });
                if repelled {
                    continue;
                }
                let mine = running.get(name).map(Vec::as_slice).unwrap_or_default();
                if let Some(key) = &spec.spread {
                    let value = node.tags.get(key);
                    let same = mine
                        .iter()
                        .filter_map(|n| by_name.get(n.as_str()))
                        .filter(|other| other.tags.get(key) == value)
                        .count();
                    score -= 50 * same as i64;
                }
                score -= 20 * mine.iter().filter(|n| **n == node.name).count() as i64;
                // Lower memory use, in percent.
                score -= (l.memory_mib * 10 / node.memory_mib.max(1)) as i64;
                let better = match best {
                    None => true,
                    Some((s, b)) => score > s || (score == s && node.name < b.name),
                };
                if better {
                    best = Some((score, node));
                }
            }
            if let Some((_, node)) = best {
                let inst = Instance {
                    service: name.clone(),
                    index,
                    node: node.name.clone(),
                };
                let l = load.entry(node.name.clone()).or_default();
                l.cpus += u32::from(spec.cpus);
                l.memory_mib += u64::from(spec.memory_mib);
                running
                    .entry(name.clone())
                    .or_default()
                    .push(node.name.clone());
                out.set.push(inst);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rebac::Schema;
    use crate::state::tests::{spec, user};
    use crate::state::{Affinity, Command, Entry, ServiceSpec};

    fn node(name: &str, zone: &str) -> NodeView {
        NodeView {
            name: name.into(),
            tags: BTreeMap::from([("zone".into(), zone.into())]),
            cpus: 4,
            memory_mib: 8192,
            down_for: None,
        }
    }

    fn state_with(specs: Vec<ServiceSpec>) -> State {
        let mut s = State::default();
        for (i, sp) in specs.into_iter().enumerate() {
            s.apply(
                &Schema::catnap(),
                &Entry {
                    id: i as u64 + 1,
                    actor: user("root", true),
                    cmd: Command::PutService(Box::new(sp)),
                },
            )
            .unwrap();
        }
        s
    }

    fn apply(s: &mut State, p: &Placement) {
        s.apply(
            &Schema::catnap(),
            &Entry {
                id: 0,
                actor: crate::state::Principal::system(),
                cmd: Command::Place(p.clone()),
            },
        )
        .unwrap();
    }

    fn nodes_of(s: &State, service: &str) -> Vec<String> {
        let mut v: Vec<String> = s
            .instances
            .values()
            .filter(|i| i.service == service)
            .map(|i| i.node.clone())
            .collect();
        v.sort();
        v
    }

    fn rule(service: &str, topology: &str, anti: bool, required: bool) -> Affinity {
        Affinity {
            service: service.into(),
            topology: topology.into(),
            anti,
            required,
        }
    }

    const GRACE: Duration = Duration::from_secs(30);

    #[test]
    fn spreads_across_zones_and_is_stable() {
        let mut web = spec("prod/web");
        web.replicas = 4;
        web.spread = Some("zone".into());
        let mut s = state_with(vec![web]);
        let nodes = vec![
            node("a1", "a"),
            node("a2", "a"),
            node("b1", "b"),
            node("b2", "b"),
        ];
        let p = plan(&s, &nodes, GRACE);
        apply(&mut s, &p);
        assert_eq!(nodes_of(&s, "prod/web"), ["a1", "a2", "b1", "b2"]);
        // Nothing to do the second time round.
        assert!(plan(&s, &nodes, GRACE).is_empty());
    }

    #[test]
    fn placement_selectors_and_capacity() {
        let mut fra = spec("prod/fra");
        fra.replicas = 3;
        fra.placement = vec!["zone=a".into()];
        fra.memory_mib = 3000;
        let mut s = state_with(vec![fra]);
        let nodes = vec![node("a1", "a"), node("b1", "b")];
        let p = plan(&s, &nodes, GRACE);
        apply(&mut s, &p);
        // Only zone a, and only two 3000 MiB replicas fit in 8192.
        assert_eq!(nodes_of(&s, "prod/fra"), ["a1", "a1"]);
    }

    #[test]
    fn required_affinity_and_anti_affinity() {
        let mut db = spec("prod/db");
        db.replicas = 2;
        db.affinity = vec![rule("prod/db", "node", true, true)];
        let mut cache = spec("prod/cache");
        cache.replicas = 1;
        cache.affinity = vec![rule("prod/db", "node", false, true)];
        let mut batch = spec("prod/batch");
        batch.replicas = 1;
        batch.affinity = vec![rule("prod/db", "zone", true, true)];
        let mut s = state_with(vec![batch, cache, db]);
        // batch is placed first (alphabetical), say in zone a; its rule
        // then keeps db out of that zone too, so db needs two nodes in b.
        let nodes = vec![
            node("a1", "a"),
            node("a2", "a"),
            node("b1", "b"),
            node("b2", "b"),
        ];
        // Passes until settled (cache waits for db to exist).
        for _ in 0..3 {
            let p = plan(&s, &nodes, GRACE);
            apply(&mut s, &p);
        }
        let db_nodes = nodes_of(&s, "prod/db");
        assert_eq!(db_nodes.len(), 2);
        assert_ne!(db_nodes[0], db_nodes[1], "one db per node");
        let cache_node = &nodes_of(&s, "prod/cache")[0];
        assert!(db_nodes.contains(cache_node), "cache sits with a db");
        // batch and db never share a zone, whichever was placed first.
        let batch_nodes = nodes_of(&s, "prod/batch");
        let db_zones: BTreeSet<&str> = db_nodes.iter().map(|n| &n[..1]).collect();
        for b in &batch_nodes {
            assert!(!db_zones.contains(&b[..1]), "batch in a db zone: {b}");
        }
    }

    #[test]
    fn preferred_rules_only_tilt_the_score() {
        let mut db = spec("prod/db");
        db.replicas = 1;
        db.placement = vec!["zone=b".into()];
        let mut api = spec("prod/api");
        api.replicas = 1;
        api.affinity = vec![rule("prod/db", "zone", false, false)];
        let mut s = state_with(vec![api, db]);
        let nodes = vec![node("a1", "a"), node("b1", "b")];
        let p = plan(&s, &nodes, GRACE);
        apply(&mut s, &p);
        // First pass: db isn't placed yet when api is scored (alphabetical).
        let p = plan(&s, &nodes, GRACE);
        apply(&mut s, &p);
        assert_eq!(nodes_of(&s, "prod/db"), ["b1"]);
        // A preferred rule never blocks: api is placed somewhere.
        assert_eq!(nodes_of(&s, "prod/api").len(), 1);
    }

    #[test]
    fn replicas_move_off_dead_nodes_after_the_grace_period() {
        let mut web = spec("prod/web");
        web.replicas = 2;
        let mut s = state_with(vec![web]);
        let mut nodes = vec![node("a1", "a"), node("a2", "a"), node("a3", "a")];
        let p = plan(&s, &nodes, GRACE);
        apply(&mut s, &p);
        let before = nodes_of(&s, "prod/web");
        let victim = before[0].clone();
        let n = nodes.iter_mut().find(|n| n.name == victim).unwrap();
        n.down_for = Some(Duration::from_secs(5));
        // Within the grace period: nothing moves.
        assert!(plan(&s, &nodes, GRACE).is_empty());
        nodes
            .iter_mut()
            .find(|n| n.name == victim)
            .unwrap()
            .down_for = Some(GRACE);
        let p = plan(&s, &nodes, GRACE);
        assert_eq!(p.remove.len(), 1);
        assert_eq!(p.set.len(), 1);
        assert_ne!(p.set[0].node, victim);
        apply(&mut s, &p);
        assert!(!nodes_of(&s, "prod/web").contains(&victim));
        // Scaling down drops the highest indexes.
        s.services.get_mut("prod/web").unwrap().spec.replicas = 1;
        let p = plan(&s, &nodes, GRACE);
        assert_eq!(p.remove, vec![instance_id("prod/web", 1)]);
    }
}
