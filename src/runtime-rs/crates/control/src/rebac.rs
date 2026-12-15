//! Relationship-based access control, Zanzibar style.
//!
//! Access is a graph of relationship tuples, `object#relation@subject`:
//!
//! ```text
//! group:ops#member@user:alice
//! namespace:prod#deployer@group:ops#member
//! service:prod/api#parent@namespace:prod
//! service:prod/db#caller@service:prod/api
//! ```
//!
//! A subject is an object (`user:alice`) or a set of them (`group:ops#member`:
//! whoever is a member of ops). The [`Schema`] says, for each object type,
//! how every relation and permission is computed: from tuples written
//! directly (`this`), from another relation on the same object
//! (`computed`), or by following a relation to another object and asking
//! there (`arrow`, e.g. a service's `deploy` is its parent namespace's
//! `deploy`). [`Graph::check`] evaluates that; [`Graph::expand`] lists the
//! objects a relation reaches, which the network layer turns into firewall
//! sets.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};

/// `type:id`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Obj {
    pub ty: String,
    pub id: String,
}

impl Obj {
    pub fn new(ty: &str, id: &str) -> Self {
        Self {
            ty: ty.into(),
            id: id.into(),
        }
    }

    pub fn parse(text: &str) -> Result<Self> {
        let Some((ty, id)) = text.split_once(':') else {
            bail!("{text:?} is not TYPE:ID");
        };
        validate_word("type", ty)?;
        ensure!(
            !id.is_empty()
                && id.len() <= 128
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_./=*".contains(&b)),
            "bad id {id:?} in {text:?}"
        );
        Ok(Self::new(ty, id))
    }
}

impl fmt::Display for Obj {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.ty, self.id)
    }
}

/// Who a tuple grants to: an object, or everyone with `relation` on an object.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Subject {
    Obj(Obj),
    Set(Obj, String),
}

impl Subject {
    pub fn parse(text: &str) -> Result<Self> {
        Ok(match text.split_once('#') {
            Some((obj, rel)) => {
                validate_word("relation", rel)?;
                Self::Set(Obj::parse(obj)?, rel.into())
            }
            None => Self::Obj(Obj::parse(text)?),
        })
    }
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Obj(o) => write!(f, "{o}"),
            Self::Set(o, r) => write!(f, "{o}#{r}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Tuple {
    pub object: Obj,
    pub relation: String,
    pub subject: Subject,
}

impl Tuple {
    /// `type:id#relation@subject`.
    pub fn parse(text: &str) -> Result<Self> {
        let Some((left, subject)) = text.split_once('@') else {
            bail!("{text:?} is not OBJECT#RELATION@SUBJECT");
        };
        let Some((object, relation)) = left.split_once('#') else {
            bail!("{text:?} is not OBJECT#RELATION@SUBJECT");
        };
        validate_word("relation", relation)?;
        Ok(Self {
            object: Obj::parse(object)?,
            relation: relation.into(),
            subject: Subject::parse(subject)?,
        })
    }
}

impl fmt::Display for Tuple {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}#{}@{}", self.object, self.relation, self.subject)
    }
}

fn validate_word(kind: &str, word: &str) -> Result<()> {
    ensure!(
        !word.is_empty()
            && word.len() <= 32
            && word
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
        "bad {kind} {word:?}"
    );
    Ok(())
}

/// How a relation or permission is computed.
#[derive(Debug, Clone)]
pub enum Rewrite {
    /// Tuples written for exactly this relation.
    This,
    /// Another relation on the same object.
    Computed(&'static str),
    /// Follow `via` tuples to other objects and evaluate `relation` there.
    Arrow {
        via: &'static str,
        relation: &'static str,
    },
    Union(Vec<Rewrite>),
}

impl Rewrite {
    fn allows_direct(&self) -> bool {
        match self {
            Self::This => true,
            Self::Union(parts) => parts.iter().any(Self::allows_direct),
            _ => false,
        }
    }
}

/// Object types and their relations.
pub struct Schema {
    types: BTreeMap<&'static str, BTreeMap<&'static str, Rewrite>>,
}

use Rewrite::{Arrow, Computed, This, Union};

fn arrow(via: &'static str, relation: &'static str) -> Rewrite {
    Arrow { via, relation }
}

impl Schema {
    /// catnap's object model. Every type has a `manage` permission, which
    /// decides who may write tuples about objects of that type.
    pub fn catnap() -> Self {
        let mut types = BTreeMap::new();
        types.insert(
            "cluster",
            BTreeMap::from([("admin", This), ("manage", Computed("admin"))]),
        );
        types.insert(
            "group",
            BTreeMap::from([
                ("owner", This),
                ("member", Union(vec![This, Computed("owner")])),
                ("manage", Computed("owner")),
            ]),
        );
        types.insert(
            "namespace",
            BTreeMap::from([
                ("owner", This),
                ("deployer", Union(vec![This, Computed("owner")])),
                ("viewer", Union(vec![This, Computed("deployer")])),
                ("manage", Computed("owner")),
                ("deploy", Computed("deployer")),
                ("view", Computed("viewer")),
            ]),
        );
        types.insert(
            "service",
            BTreeMap::from([
                ("parent", This),
                // Who may open connections to the service's replicas.
                ("caller", This),
                ("manage", arrow("parent", "manage")),
                ("deploy", arrow("parent", "deploy")),
                ("view", Union(vec![arrow("parent", "view")])),
                ("call", Computed("caller")),
            ]),
        );
        types.insert(
            "share",
            BTreeMap::from([
                ("owner", This),
                ("publisher", Union(vec![This, Computed("owner")])),
                ("reader", Union(vec![This, Computed("publisher")])),
                ("manage", Computed("owner")),
                ("publish", Computed("publisher")),
                ("read", Computed("reader")),
            ]),
        );
        types.insert(
            "zone",
            BTreeMap::from([
                ("scheduler", This),
                ("manage", Computed("scheduler")),
                ("schedule", Computed("scheduler")),
            ]),
        );
        types.insert(
            "node",
            BTreeMap::from([
                // Filled in from node certificates, not written by users.
                ("zone", This),
                ("scheduler", This),
                (
                    "schedule",
                    Union(vec![Computed("scheduler"), arrow("zone", "schedule")]),
                ),
                ("manage", Computed("scheduler")),
            ]),
        );
        Self { types }
    }

    fn rewrite(&self, ty: &str, relation: &str) -> Result<&Rewrite> {
        let Some(relations) = self.types.get(ty) else {
            bail!("unknown object type {ty:?}");
        };
        let Some(rw) = relations.get(relation) else {
            bail!("{ty} has no relation {relation:?}");
        };
        Ok(rw)
    }

    /// A tuple may only name a relation that takes direct tuples.
    pub fn validate(&self, tuple: &Tuple) -> Result<()> {
        ensure!(
            self.rewrite(&tuple.object.ty, &tuple.relation)?
                .allows_direct(),
            "{}#{} is computed and can't be written directly",
            tuple.object.ty,
            tuple.relation
        );
        if let Subject::Set(o, r) = &tuple.subject {
            self.rewrite(&o.ty, r)?;
        }
        Ok(())
    }

    pub fn has(&self, ty: &str, relation: &str) -> bool {
        self.rewrite(ty, relation).is_ok()
    }
}

/// Deep enough for any sane schema; cycles stop here too.
const MAX_DEPTH: usize = 24;

/// Tuples by object and relation.
type Edges = BTreeMap<(Obj, String), BTreeSet<Subject>>;

/// Tuples indexed for evaluation.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Graph {
    #[serde(with = "tuple_list")]
    edges: Edges,
}

mod tuple_list {
    use super::*;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(edges: &Edges, s: S) -> Result<S::Ok, S::Error> {
        let list: Vec<Tuple> = edges
            .iter()
            .flat_map(|((o, r), subs)| {
                subs.iter().map(|sub| Tuple {
                    object: o.clone(),
                    relation: r.clone(),
                    subject: sub.clone(),
                })
            })
            .collect();
        list.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Edges, D::Error> {
        let list = Vec::<Tuple>::deserialize(d)?;
        let mut g = Graph::default();
        for t in list {
            g.insert(t);
        }
        Ok(g.edges)
    }
}

impl Graph {
    pub fn insert(&mut self, t: Tuple) -> bool {
        self.edges
            .entry((t.object, t.relation))
            .or_default()
            .insert(t.subject)
    }

    pub fn remove(&mut self, t: &Tuple) -> bool {
        let key = (t.object.clone(), t.relation.clone());
        let Some(set) = self.edges.get_mut(&key) else {
            return false;
        };
        let removed = set.remove(&t.subject);
        if set.is_empty() {
            self.edges.remove(&key);
        }
        removed
    }

    /// Removes every tuple about `object` or naming it as a subject.
    pub fn remove_object(&mut self, object: &Obj) {
        self.edges.retain(|(o, _), _| o != object);
        for set in self.edges.values_mut() {
            set.retain(|s| match s {
                Subject::Obj(o) | Subject::Set(o, _) => o != object,
            });
        }
        self.edges.retain(|_, set| !set.is_empty());
    }

    pub fn tuples(&self) -> impl Iterator<Item = Tuple> + '_ {
        self.edges.iter().flat_map(|((o, r), subs)| {
            subs.iter().map(move |s| Tuple {
                object: o.clone(),
                relation: r.clone(),
                subject: s.clone(),
            })
        })
    }

    pub fn len(&self) -> usize {
        self.edges.values().map(BTreeSet::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.edges.is_empty()
    }

    fn subjects(&self, object: &Obj, relation: &str) -> impl Iterator<Item = &Subject> {
        self.edges
            .get(&(object.clone(), relation.to_string()))
            .into_iter()
            .flatten()
    }

    /// Whether `subject` has `relation` (or permission) on `object`.
    pub fn check(
        &self,
        schema: &Schema,
        object: &Obj,
        relation: &str,
        subject: &Obj,
    ) -> Result<bool> {
        let mut seen = BTreeSet::new();
        self.check_at(schema, object, relation, subject, 0, &mut seen)
    }

    fn check_at(
        &self,
        schema: &Schema,
        object: &Obj,
        relation: &str,
        subject: &Obj,
        depth: usize,
        seen: &mut BTreeSet<(Obj, String)>,
    ) -> Result<bool> {
        if depth > MAX_DEPTH || !seen.insert((object.clone(), relation.to_string())) {
            return Ok(false);
        }
        let rw = schema.rewrite(&object.ty, relation)?;
        let found = self.eval(schema, rw, object, relation, subject, depth, seen)?;
        seen.remove(&(object.clone(), relation.to_string()));
        Ok(found)
    }

    #[allow(clippy::too_many_arguments)]
    fn eval(
        &self,
        schema: &Schema,
        rw: &Rewrite,
        object: &Obj,
        relation: &str,
        subject: &Obj,
        depth: usize,
        seen: &mut BTreeSet<(Obj, String)>,
    ) -> Result<bool> {
        match rw {
            This => {
                for s in self.subjects(object, relation) {
                    match s {
                        Subject::Obj(o) if o == subject => return Ok(true),
                        Subject::Obj(_) => {}
                        Subject::Set(o, r) => {
                            if self.check_at(schema, o, r, subject, depth + 1, seen)? {
                                return Ok(true);
                            }
                        }
                    }
                }
                Ok(false)
            }
            Computed(r) => self.check_at(schema, object, r, subject, depth + 1, seen),
            Arrow { via, relation: r } => {
                let targets: Vec<Obj> = self
                    .subjects(object, via)
                    .filter_map(|s| match s {
                        Subject::Obj(o) => Some(o.clone()),
                        Subject::Set(..) => None,
                    })
                    .collect();
                for t in targets {
                    if schema.has(&t.ty, r)
                        && self.check_at(schema, &t, r, subject, depth + 1, seen)?
                    {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Union(parts) => {
                for p in parts {
                    if self.eval(schema, p, object, relation, subject, depth, seen)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
        }
    }

    /// Every object that has `relation` on `object`, following sets and
    /// rewrites (e.g. every service that may call `service:prod/db`).
    pub fn expand(&self, schema: &Schema, object: &Obj, relation: &str) -> Result<BTreeSet<Obj>> {
        let mut out = BTreeSet::new();
        let mut seen = BTreeSet::new();
        self.expand_at(schema, object, relation, 0, &mut seen, &mut out)?;
        Ok(out)
    }

    fn expand_at(
        &self,
        schema: &Schema,
        object: &Obj,
        relation: &str,
        depth: usize,
        seen: &mut BTreeSet<(Obj, String)>,
        out: &mut BTreeSet<Obj>,
    ) -> Result<()> {
        if depth > MAX_DEPTH || !seen.insert((object.clone(), relation.to_string())) {
            return Ok(());
        }
        let rw = schema.rewrite(&object.ty, relation)?.clone();
        self.expand_rw(schema, &rw, object, relation, depth, seen, out)
    }

    #[allow(clippy::too_many_arguments)]
    fn expand_rw(
        &self,
        schema: &Schema,
        rw: &Rewrite,
        object: &Obj,
        relation: &str,
        depth: usize,
        seen: &mut BTreeSet<(Obj, String)>,
        out: &mut BTreeSet<Obj>,
    ) -> Result<()> {
        match rw {
            This => {
                let subjects: Vec<Subject> = self.subjects(object, relation).cloned().collect();
                for s in subjects {
                    match s {
                        Subject::Obj(o) => {
                            out.insert(o);
                        }
                        Subject::Set(o, r) => {
                            self.expand_at(schema, &o, &r, depth + 1, seen, out)?
                        }
                    }
                }
            }
            Computed(r) => self.expand_at(schema, object, r, depth + 1, seen, out)?,
            Arrow { via, relation: r } => {
                let targets: Vec<Obj> = self
                    .subjects(object, via)
                    .filter_map(|s| match s {
                        Subject::Obj(o) => Some(o.clone()),
                        Subject::Set(..) => None,
                    })
                    .collect();
                for t in targets {
                    if schema.has(&t.ty, r) {
                        self.expand_at(schema, &t, r, depth + 1, seen, out)?;
                    }
                }
            }
            Union(parts) => {
                for p in parts {
                    self.expand_rw(schema, p, object, relation, depth, seen, out)?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn graph(tuples: &[&str]) -> Graph {
        let schema = Schema::catnap();
        let mut g = Graph::default();
        for t in tuples {
            let t = Tuple::parse(t).unwrap();
            schema.validate(&t).unwrap();
            g.insert(t);
        }
        g
    }

    fn check(g: &Graph, object: &str, rel: &str, subject: &str) -> bool {
        g.check(
            &Schema::catnap(),
            &Obj::parse(object).unwrap(),
            rel,
            &Obj::parse(subject).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn parse_and_print() {
        for text in [
            "group:ops#member@user:alice",
            "namespace:prod#deployer@group:ops#member",
            "service:prod/api#caller@service:prod/web",
        ] {
            assert_eq!(Tuple::parse(text).unwrap().to_string(), text);
        }
        for bad in [
            "group:ops#member",
            "group#member@user:alice",
            "Group:ops#member@user:a",
            "group:o ps#member@user:a",
            "group:ops#Member@user:a",
        ] {
            assert!(Tuple::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn permissions_flow_through_groups_and_parents() {
        let g = graph(&[
            "group:ops#member@user:alice",
            "group:ops#owner@user:olga",
            "namespace:prod#deployer@group:ops#member",
            "namespace:prod#viewer@user:victor",
            "namespace:prod#owner@user:owen",
            "service:prod/api#parent@namespace:prod",
        ]);
        assert!(check(&g, "service:prod/api", "deploy", "user:alice"));
        // A group's owner counts as a member.
        assert!(check(&g, "service:prod/api", "deploy", "user:olga"));
        assert!(check(&g, "service:prod/api", "deploy", "user:owen"));
        assert!(!check(&g, "service:prod/api", "deploy", "user:victor"));
        assert!(check(&g, "service:prod/api", "view", "user:victor"));
        assert!(check(&g, "service:prod/api", "view", "user:alice"));
        assert!(!check(&g, "service:prod/api", "view", "user:mallory"));
        // Only the namespace owner manages it.
        assert!(check(&g, "service:prod/api", "manage", "user:owen"));
        assert!(!check(&g, "service:prod/api", "manage", "user:alice"));
    }

    #[test]
    fn schema_rejects_computed_and_unknown_relations() {
        let s = Schema::catnap();
        assert!(
            s.validate(&Tuple::parse("namespace:prod#deploy@user:a").unwrap())
                .is_err()
        );
        assert!(
            s.validate(&Tuple::parse("namespace:prod#nope@user:a").unwrap())
                .is_err()
        );
        assert!(
            s.validate(&Tuple::parse("widget:x#owner@user:a").unwrap())
                .is_err()
        );
        assert!(
            s.validate(&Tuple::parse("group:a#member@group:b#nope").unwrap())
                .is_err()
        );
    }

    #[test]
    fn cycles_terminate() {
        let g = graph(&[
            "group:a#member@group:b#member",
            "group:b#member@group:a#member",
        ]);
        assert!(!check(&g, "group:a", "member", "user:x"));
        assert!(
            g.expand(&Schema::catnap(), &Obj::parse("group:a").unwrap(), "member")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn expand_lists_callers_through_groups() {
        let g = graph(&[
            "group:frontends#member@service:prod/web",
            "group:frontends#member@service:prod/admin",
            "service:prod/db#caller@group:frontends#member",
            "service:prod/db#caller@service:prod/worker",
        ]);
        let callers: Vec<String> = g
            .expand(
                &Schema::catnap(),
                &Obj::parse("service:prod/db").unwrap(),
                "call",
            )
            .unwrap()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            callers,
            [
                "service:prod/admin",
                "service:prod/web",
                "service:prod/worker"
            ]
        );
    }

    #[test]
    fn nodes_inherit_zone_schedulers() {
        let g = graph(&[
            "node:n1#zone@zone:fra",
            "zone:fra#scheduler@group:ops#member",
            "group:ops#member@user:alice",
            "node:n2#scheduler@user:bob",
        ]);
        assert!(check(&g, "node:n1", "schedule", "user:alice"));
        assert!(!check(&g, "node:n2", "schedule", "user:alice"));
        assert!(check(&g, "node:n2", "schedule", "user:bob"));
    }

    #[test]
    fn remove_and_round_trip() {
        let mut g = graph(&[
            "group:ops#member@user:alice",
            "namespace:prod#owner@group:ops#member",
        ]);
        let json = serde_json::to_string(&g).unwrap();
        let back: Graph = serde_json::from_str(&json).unwrap();
        assert_eq!(back.len(), 2);
        assert!(g.remove(&Tuple::parse("group:ops#member@user:alice").unwrap()));
        assert!(!check(&g, "namespace:prod", "deploy", "user:alice"));
        g.remove_object(&Obj::parse("group:ops").unwrap());
        assert!(g.is_empty());
    }
}
