//! Durable storage for OmniPaxos: an in-memory store plus a journal.
//!
//! Every batch OmniPaxos asks to apply atomically becomes one line in
//! `paxos.journal`, written and fsynced before the batch reaches memory.
//! On start the journal is replayed. A torn last line (the process died
//! mid-write) is dropped: its batch never reached memory, so OmniPaxos
//! never acted on it. Promises and accepted rounds thus survive restarts,
//! which Paxos needs to stay safe.

use std::fs::{File, OpenOptions};
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::Path;

use omnipaxos::ballot_leader_election::Ballot;
use omnipaxos::storage::{StopSign, Storage, StorageOp, StorageResult};
use omnipaxos_storage::memory_storage::MemoryStorage;
use serde::{Deserialize, Serialize};

use crate::state::Entry;

type Snapshot = <Entry as omnipaxos::storage::Entry>::Snapshot;

/// A serializable mirror of [`StorageOp`]. Only lives while a batch is
/// written, so the size difference between variants doesn't matter.
#[derive(Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
enum Op {
    AppendEntry(Entry),
    AppendEntries(Vec<Entry>),
    AppendOnPrefix(usize, Vec<Entry>),
    SetPromise(Ballot),
    SetDecidedIndex(usize),
    SetAcceptedRound(Ballot),
    SetCompactedIdx(usize),
    Trim(usize),
    SetStopsign(Option<StopSign>),
    SetSnapshot(Option<Snapshot>),
}

impl From<StorageOp<Entry>> for Op {
    fn from(op: StorageOp<Entry>) -> Self {
        match op {
            StorageOp::AppendEntry(e) => Self::AppendEntry(e),
            StorageOp::AppendEntries(v) => Self::AppendEntries(v),
            StorageOp::AppendOnPrefix(i, v) => Self::AppendOnPrefix(i, v),
            StorageOp::SetPromise(b) => Self::SetPromise(b),
            StorageOp::SetDecidedIndex(i) => Self::SetDecidedIndex(i),
            StorageOp::SetAcceptedRound(b) => Self::SetAcceptedRound(b),
            StorageOp::SetCompactedIdx(i) => Self::SetCompactedIdx(i),
            StorageOp::Trim(i) => Self::Trim(i),
            StorageOp::SetStopsign(s) => Self::SetStopsign(s),
            StorageOp::SetSnapshot(s) => Self::SetSnapshot(s),
        }
    }
}

impl From<Op> for StorageOp<Entry> {
    fn from(op: Op) -> Self {
        match op {
            Op::AppendEntry(e) => Self::AppendEntry(e),
            Op::AppendEntries(v) => Self::AppendEntries(v),
            Op::AppendOnPrefix(i, v) => Self::AppendOnPrefix(i, v),
            Op::SetPromise(b) => Self::SetPromise(b),
            Op::SetDecidedIndex(i) => Self::SetDecidedIndex(i),
            Op::SetAcceptedRound(b) => Self::SetAcceptedRound(b),
            Op::SetCompactedIdx(i) => Self::SetCompactedIdx(i),
            Op::Trim(i) => Self::Trim(i),
            Op::SetStopsign(s) => Self::SetStopsign(s),
            Op::SetSnapshot(s) => Self::SetSnapshot(s),
        }
    }
}

pub struct Journal {
    mem: MemoryStorage<Entry>,
    file: File,
}

fn io_err(err: impl std::error::Error + Send + Sync + 'static) -> Box<dyn std::error::Error> {
    Box::new(err)
}

impl Journal {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let mut mem = MemoryStorage::default();
        let mut replayed = 0_usize;
        let mut good_len = 0_u64;
        if let Ok(file) = File::open(path) {
            let mut reader = BufReader::new(file);
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line)?;
                if n == 0 || !line.ends_with('\n') {
                    break;
                }
                let Ok(ops) = serde_json::from_str::<Vec<Op>>(&line) else {
                    break;
                };
                mem.write_atomically(ops.into_iter().map(Into::into).collect())
                    .map_err(|e| anyhow::anyhow!("replaying the Paxos journal: {e}"))?;
                good_len += n as u64;
                replayed += 1;
            }
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        // Drop a torn tail so new lines start clean.
        if file.metadata()?.len() != good_len {
            file.set_len(good_len)?;
        }
        tracing::info!(batches = replayed, "Paxos journal replayed");
        Ok(Self { mem, file })
    }

    fn record(&mut self, ops: &[Op]) -> StorageResult<()> {
        let mut line = serde_json::to_vec(ops).map_err(io_err)?;
        line.push(b'\n');
        self.file.write_all(&line).map_err(io_err)?;
        self.file.sync_data().map_err(io_err)?;
        Ok(())
    }

    fn one(&mut self, op: StorageOp<Entry>) -> StorageResult<()> {
        self.write_atomically(vec![op])
    }
}

impl Storage<Entry> for Journal {
    fn write_atomically(&mut self, ops: Vec<StorageOp<Entry>>) -> StorageResult<()> {
        let ops: Vec<Op> = ops.into_iter().map(Op::from).collect();
        self.record(&ops)?;
        self.mem
            .write_atomically(ops.into_iter().map(Into::into).collect())
    }

    fn append_entry(&mut self, entry: Entry) -> StorageResult<()> {
        self.one(StorageOp::AppendEntry(entry))
    }

    fn append_entries(&mut self, entries: Vec<Entry>) -> StorageResult<()> {
        self.one(StorageOp::AppendEntries(entries))
    }

    fn append_on_prefix(&mut self, from_idx: usize, entries: Vec<Entry>) -> StorageResult<()> {
        self.one(StorageOp::AppendOnPrefix(from_idx, entries))
    }

    fn set_promise(&mut self, n_prom: Ballot) -> StorageResult<()> {
        self.one(StorageOp::SetPromise(n_prom))
    }

    fn set_decided_idx(&mut self, ld: usize) -> StorageResult<()> {
        self.one(StorageOp::SetDecidedIndex(ld))
    }

    fn get_decided_idx(&self) -> StorageResult<usize> {
        self.mem.get_decided_idx()
    }

    fn set_accepted_round(&mut self, na: Ballot) -> StorageResult<()> {
        self.one(StorageOp::SetAcceptedRound(na))
    }

    fn get_accepted_round(&self) -> StorageResult<Option<Ballot>> {
        self.mem.get_accepted_round()
    }

    fn get_entries(&self, from: usize, to: usize) -> StorageResult<Vec<Entry>> {
        self.mem.get_entries(from, to)
    }

    fn get_log_len(&self) -> StorageResult<usize> {
        self.mem.get_log_len()
    }

    fn get_suffix(&self, from: usize) -> StorageResult<Vec<Entry>> {
        self.mem.get_suffix(from)
    }

    fn get_promise(&self) -> StorageResult<Option<Ballot>> {
        self.mem.get_promise()
    }

    fn set_stopsign(&mut self, s: Option<StopSign>) -> StorageResult<()> {
        self.one(StorageOp::SetStopsign(s))
    }

    fn get_stopsign(&self) -> StorageResult<Option<StopSign>> {
        self.mem.get_stopsign()
    }

    fn trim(&mut self, idx: usize) -> StorageResult<()> {
        self.one(StorageOp::Trim(idx))
    }

    fn set_compacted_idx(&mut self, idx: usize) -> StorageResult<()> {
        self.one(StorageOp::SetCompactedIdx(idx))
    }

    fn get_compacted_idx(&self) -> StorageResult<usize> {
        self.mem.get_compacted_idx()
    }

    fn set_snapshot(&mut self, snapshot: Option<Snapshot>) -> StorageResult<()> {
        self.one(StorageOp::SetSnapshot(snapshot))
    }

    fn get_snapshot(&self) -> StorageResult<Option<Snapshot>> {
        self.mem.get_snapshot()
    }
}
