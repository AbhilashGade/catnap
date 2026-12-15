//! The member table: every other node's latest verified record.
//!
//! Merging is where a node decides what to believe. A record is accepted
//! only when it verifies (see [`super::identity::Record::verify`]), is newer
//! than what we have for that node, and doesn't take a slot that another
//! node's certificate already holds. Records about ourselves are never
//! taken from others.

use std::collections::BTreeMap;

use anyhow::{Result, bail};

use super::identity::{Cluster, Crl, Record};

#[derive(Debug, Clone)]
pub struct Member {
    pub record: Record,
    /// From SWIM: false once the cluster declared the node down.
    pub alive: bool,
}

/// What a merge did.
#[derive(Debug, PartialEq, Eq)]
pub enum Merge {
    /// A node we didn't know.
    New,
    /// A newer record for a known node.
    Updated,
    /// Same or older version: nothing to do.
    Stale,
    /// Our own record, coming back from a peer.
    Ours,
}

#[derive(Debug, Default)]
pub struct Table {
    members: BTreeMap<String, Member>,
}

impl Table {
    pub fn merge(
        &mut self,
        record: Record,
        own_name: &str,
        cluster: &Cluster,
        crl: Option<&Crl>,
        now: u64,
    ) -> Result<Merge> {
        if record.body.node == own_name {
            return Ok(Merge::Ours);
        }
        record.verify(cluster, crl, now)?;
        let name = record.body.node.clone();
        let slot = record.cert.body.slot;
        if let Some((holder, _)) = self
            .members
            .iter()
            .find(|(n, m)| **n != name && m.record.cert.body.slot == slot)
        {
            bail!("{name} claims slot {slot}, which {holder} already holds");
        }
        match self.members.get_mut(&name) {
            Some(existing) if existing.record.body.version >= record.body.version => {
                Ok(Merge::Stale)
            }
            Some(existing) => {
                existing.record = record;
                Ok(Merge::Updated)
            }
            None => {
                self.members.insert(
                    name,
                    Member {
                        record,
                        alive: true,
                    },
                );
                Ok(Merge::New)
            }
        }
    }

    /// Drops members whose certificates are now revoked or expired.
    pub fn prune(&mut self, cluster: &Cluster, crl: Option<&Crl>, now: u64) -> Vec<String> {
        let gone: Vec<String> = self
            .members
            .iter()
            .filter(|(_, m)| m.record.cert.verify(cluster, crl, now).is_err())
            .map(|(n, _)| n.clone())
            .collect();
        for name in &gone {
            self.members.remove(name);
        }
        gone
    }

    pub fn set_alive_by_slot(&mut self, slot: u8, alive: bool) -> Option<String> {
        let (name, member) = self
            .members
            .iter_mut()
            .find(|(_, m)| m.record.cert.body.slot == slot)?;
        member.alive = alive;
        Some(name.clone())
    }

    pub fn members(&self) -> impl Iterator<Item = &Member> {
        self.members.values()
    }

    pub fn records(&self) -> Vec<Record> {
        self.members.values().map(|m| m.record.clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::super::identity::tests::{fixture, node, record, vm};
    use super::super::identity::{now_secs, revoke};
    use super::*;

    #[test]
    fn merges_by_version_and_ignores_our_own_record() {
        let f = fixture();
        let (c1, k1) = node(&f, "n1", 1, &["web"]);
        let (c2, k2) = node(&f, "n2", 2, &[]);
        let now = now_secs();
        let mut t = Table::default();
        let m = |t: &mut Table, r| t.merge(r, "n2", &f.cluster, None, now);
        assert_eq!(m(&mut t, record(&c1, &k1, 5, vec![])).unwrap(), Merge::New);
        assert_eq!(
            m(&mut t, record(&c1, &k1, 5, vec![])).unwrap(),
            Merge::Stale
        );
        // A replayed older record changes nothing.
        assert_eq!(
            m(
                &mut t,
                record(&c1, &k1, 4, vec![vm("x", [10, 88, 1, 9], &[])])
            )
            .unwrap(),
            Merge::Stale
        );
        assert!(t.records()[0].body.vms.is_empty());
        let newer = record(&c1, &k1, 6, vec![vm("a", [10, 88, 1, 2], &["web"])]);
        assert_eq!(m(&mut t, newer).unwrap(), Merge::Updated);
        assert_eq!(t.records()[0].body.vms.len(), 1);
        assert_eq!(
            m(&mut t, record(&c2, &k2, 99, vec![])).unwrap(),
            Merge::Ours
        );
        assert_eq!(t.members().count(), 1);
    }

    #[test]
    fn rejects_forgeries_and_slot_theft() {
        let f = fixture();
        let (c1, k1) = node(&f, "n1", 1, &[]);
        // The CA mistakenly issued two certs for slot 1.
        let (dup, kd) = node(&f, "dup", 1, &[]);
        let now = now_secs();
        let mut t = Table::default();
        t.merge(record(&c1, &k1, 1, vec![]), "me", &f.cluster, None, now)
            .unwrap();
        let err = t
            .merge(record(&dup, &kd, 1, vec![]), "me", &f.cluster, None, now)
            .unwrap_err();
        assert!(err.to_string().contains("already holds"), "{err}");
        // A record whose signature doesn't match is rejected outright.
        let mut forged = record(&c1, &k1, 9, vec![]);
        forged.body.version = 10;
        assert!(t.merge(forged, "me", &f.cluster, None, now).is_err());
        assert_eq!(t.records()[0].body.version, 1);
    }

    #[test]
    fn revocation_prunes_members() {
        let f = fixture();
        let (c1, k1) = node(&f, "n1", 1, &[]);
        let (c2, k2) = node(&f, "n2", 2, &[]);
        let now = now_secs();
        let mut t = Table::default();
        for (c, k) in [(&c1, &k1), (&c2, &k2)] {
            t.merge(record(c, k, 1, vec![]), "me", &f.cluster, None, now)
                .unwrap();
        }
        let crl = revoke(&f.ca, &f.cluster, None, &[c1.body.serial]).unwrap();
        assert_eq!(t.prune(&f.cluster, Some(&crl), now), vec!["n1".to_string()]);
        assert!(
            t.merge(
                record(&c1, &k1, 2, vec![]),
                "me",
                &f.cluster,
                Some(&crl),
                now
            )
            .is_err()
        );
        assert_eq!(t.set_alive_by_slot(2, false), Some("n2".into()));
        assert!(!t.members().next().unwrap().alive);
    }
}
