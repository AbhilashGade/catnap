use std::collections::{BTreeMap, HashMap};
use std::mem;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::thread;
use std::time::{Instant, SystemTime};

use anyhow::{Context, bail};
use memchr::memchr_iter;
#[cfg(test)]
use regex_automata::meta;
use serde::Serialize;

use crate::extract::{Extracted, Kind, Sheet, column_name};
use crate::plan::{Plan, Query};
use crate::trigram::Collector;

/// The target content chunk size. Chunks are always split at line boundaries.
pub const CHUNK_BYTES: usize = 8192;

const RADIX_THRESHOLD: usize = 4096;
const GALLOPING_RATIO: usize = 16;
const MAX_SEGMENTS: usize = 16;
const MAX_LINES_PER_FILE: usize = 5;
const SNIPPET_BYTES: usize = 160;

/// One indexed version of a file.
///
/// Document and chunk ids are assigned by [`Index::upsert`]. Until then,
/// `first_chunk` is zero and all chunk helper arguments are local chunk indexes.
pub struct Doc {
    pub path: String,
    pub size: u64,
    pub mtime: Option<SystemTime>,
    pub kind: Kind,
    pub text: String,
    pub sheets: Vec<Sheet>,
    pub line_starts: Vec<u32>,
    pub chunk_starts: Vec<u32>,
    pub first_chunk: u32,
}

impl Doc {
    pub fn new(
        path: String,
        size: u64,
        mtime: Option<SystemTime>,
        extracted: Extracted,
    ) -> anyhow::Result<Self> {
        let Extracted {
            kind,
            text: contents,
            sheets,
        } = extracted;

        // Extraction owns the synthetic path line. Name-only documents consist
        // of just that line; other formats append their rows or source text.
        let text = contents;
        if text.len() > u32::MAX as usize {
            bail!("extracted document is too large: {} bytes", text.len());
        }

        let mut line_starts = vec![0usize];
        line_starts.extend(memchr_iter(b'\n', text.as_bytes()).map(|p| p + 1));

        let mut chunk_starts = vec![0usize];
        let mut current = None;
        for &start in &line_starts[1..] {
            if start >= text.len() {
                continue;
            }
            if current.is_none_or(|old| start - old >= CHUNK_BYTES) {
                chunk_starts.push(start);
                current = Some(start);
            }
        }

        let line_starts = line_starts
            .into_iter()
            .map(|p| u32::try_from(p).context("line offset exceeds u32"))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let chunk_starts = chunk_starts
            .into_iter()
            .map(|p| u32::try_from(p).context("chunk offset exceeds u32"))
            .collect::<anyhow::Result<Vec<_>>>()?;

        Ok(Self {
            path,
            size,
            mtime,
            kind,
            text,
            sheets,
            line_starts,
            chunk_starts,
            first_chunk: 0,
        })
    }

    pub fn chunk_count(&self) -> u32 {
        self.chunk_starts.len() as u32
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    /// Return a chunk's byte base and its text, without the final newline.
    pub fn chunk(&self, local: u32) -> (usize, &str) {
        let i = local as usize;
        let start = self.chunk_starts[i] as usize;
        let mut end = self
            .chunk_starts
            .get(i + 1)
            .map_or(self.text.len(), |&p| p as usize);
        if end > start && self.text.as_bytes()[end - 1] == b'\n' {
            end -= 1;
        }
        (start, &self.text[start..end])
    }

    pub fn line_of(&self, offset: usize) -> usize {
        let offset = offset.min(self.text.len());
        self.line_starts
            .partition_point(|&start| start as usize <= offset)
            .saturating_sub(1)
    }

    pub fn line_text(&self, line: usize) -> &str {
        let start = self.line_starts[line] as usize;
        let mut end = self
            .line_starts
            .get(line + 1)
            .map_or(self.text.len(), |&p| p as usize);
        if end > start && self.text.as_bytes()[end - 1] == b'\n' {
            end -= 1;
        }
        &self.text[start..end]
    }

    /// Format a match location using the source format's coordinate system.
    pub fn locate(&self, line: usize, offset: usize) -> String {
        if line == 0 {
            return "name".to_owned();
        }
        match &self.kind {
            Kind::Spreadsheet => {
                let sheet_index = self
                    .sheets
                    .partition_point(|sheet| sheet.first_line <= line)
                    .saturating_sub(1);
                if let Some(sheet) = self.sheets.get(sheet_index) {
                    let row_index = line.saturating_sub(sheet.first_line);
                    if let Some(&row) = sheet.rows.get(row_index) {
                        let start = self.line_starts[line] as usize;
                        let end = offset.min(self.text.len()).max(start);
                        let tabs = self.text.as_bytes()[start..end]
                            .iter()
                            .filter(|&&b| b == b'\t')
                            .count();
                        let column = u32::try_from(tabs)
                            .unwrap_or(u32::MAX)
                            .saturating_add(sheet.first_col);
                        let name = quote_sheet_name(&sheet.name);
                        return format!(
                            "{}!{}{}",
                            name,
                            column_name(column),
                            row.saturating_add(1)
                        );
                    }
                }
                format!("line {line}")
            }
            Kind::Delimited => format!("row {line}"),
            Kind::Text => format!("line {line}"),
            Kind::Pdf => {
                let sheet_index = self
                    .sheets
                    .partition_point(|sheet| sheet.first_line <= line)
                    .saturating_sub(1);
                self.sheets.get(sheet_index).map_or_else(
                    || format!("line {line}"),
                    |sheet| format!("page {}", sheet.name),
                )
            }
            Kind::Docx => format!("paragraph {line}"),
            Kind::Image => format!("ocr line {line}"),
            Kind::Media => format!("segment {line}"),
            Kind::NameOnly => "name".to_owned(),
        }
    }

    /// Make a roughly 160-byte, char-boundary-safe excerpt around a match.
    pub fn snippet(&self, line: usize, offset: usize) -> String {
        let line_start = self.line_starts[line] as usize;
        let text = self.line_text(line);
        let at = offset.saturating_sub(line_start).min(text.len());

        let mut start = at.saturating_sub(SNIPPET_BYTES / 2);
        let mut end = (start + SNIPPET_BYTES).min(text.len());
        if end == text.len() {
            start = end.saturating_sub(SNIPPET_BYTES);
        }
        while start > 0 && !text.is_char_boundary(start) {
            start -= 1;
        }
        while end > start && end < text.len() && !text.is_char_boundary(end) {
            end -= 1;
        }

        let mut out = String::with_capacity(end - start + 6);
        if start != 0 {
            out.push('…');
        }
        out.push_str(&text[start..end]);
        if end != text.len() {
            out.push('…');
        }
        out.replace('\t', " | ")
    }
}

fn quote_sheet_name(name: &str) -> String {
    if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        name.to_owned()
    } else {
        format!("'{}'", name.replace('\'', "''"))
    }
}

/// A document with all expensive trigram preparation completed.
pub struct PreparedDoc {
    doc: Doc,
    pairs: Vec<u64>,
    groups: Vec<(u32, Range<usize>)>,
}

impl PreparedDoc {
    pub fn new(doc: Doc, collector: &mut Collector) -> Self {
        let mut pairs = Vec::new();
        for local in 0..doc.chunk_count() {
            let grams = collector.collect(doc.chunk(local).1);
            pairs.extend(
                grams
                    .iter()
                    .map(|&gram| ((gram as u64) << 32) | local as u64),
            );
        }
        sort_by_gram(&mut pairs);

        let mut groups: Vec<(u32, Range<usize>)> = Vec::new();
        let mut start = 0;
        while start < pairs.len() {
            let gram = (pairs[start] >> 32) as u32;
            let mut end = start + 1;
            while end < pairs.len() && (pairs[end] >> 32) as u32 == gram {
                end += 1;
            }
            groups.push((gram, start..end));
            start = end;
        }

        Self { doc, pairs, groups }
    }

    pub fn doc(&self) -> &Doc {
        &self.doc
    }

    pub fn pairs(&self) -> &[u64] {
        &self.pairs
    }
}

/// Stable three-pass LSD radix sort by the high 24-bit trigram.
///
/// Chunks are collected in increasing order, so stability also leaves every
/// trigram's local chunk indexes sorted. Small inputs use a full integer sort.
fn sort_by_gram(pairs: &mut Vec<u64>) {
    if pairs.len() < RADIX_THRESHOLD {
        pairs.sort_unstable();
        return;
    }
    let mut buf = vec![0; pairs.len()];
    for shift in [32, 40, 48] {
        let mut starts = [0usize; 257];
        for &pair in pairs.iter() {
            starts[((pair >> shift) & 0xff) as usize + 1] += 1;
        }
        for byte in 0..256 {
            starts[byte + 1] += starts[byte];
        }
        for &pair in pairs.iter() {
            let byte = ((pair >> shift) & 0xff) as usize;
            buf[starts[byte]] = pair;
            starts[byte] += 1;
        }
        mem::swap(pairs, &mut buf);
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub docs: usize,
    pub postings: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            docs: 256,
            postings: 2_000_000,
        }
    }
}

#[derive(Default)]
struct Delta {
    map: HashMap<u32, Vec<u32>>,
    ids: Vec<u32>,
    postings: usize,
    docs: usize,
}

struct Segment {
    keys: Vec<u32>,
    offs: Vec<u32>,
    posts: Vec<u32>,
    ids: Vec<u32>,
}

impl Segment {
    fn empty() -> Self {
        Self {
            keys: Vec::new(),
            offs: vec![0],
            posts: Vec::new(),
            ids: Vec::new(),
        }
    }

    fn postings(&self) -> usize {
        self.posts.len()
    }

    fn list_at(&self, i: usize) -> &[u32] {
        &self.posts[self.offs[i] as usize..self.offs[i + 1] as usize]
    }

    fn from_delta(delta: &Delta, alive: &[u64]) -> Self {
        let mut keys: Vec<u32> = delta.map.keys().copied().collect();
        keys.sort_unstable();
        let mut out = Self {
            keys: Vec::new(),
            offs: vec![0],
            posts: Vec::new(),
            ids: delta
                .ids
                .iter()
                .copied()
                .filter(|&id| is_alive(alive, id))
                .collect(),
        };
        for key in keys {
            let before = out.posts.len();
            out.posts.extend(
                delta.map[&key]
                    .iter()
                    .copied()
                    .filter(|&id| is_alive(alive, id)),
            );
            if out.posts.len() != before {
                out.keys.push(key);
                out.offs.push(offset_u32(out.posts.len()));
            }
        }
        out
    }
}

fn offset_u32(offset: usize) -> u32 {
    u32::try_from(offset).expect("more than u32::MAX postings in one segment")
}

trait PostingLayer {
    fn list(&self, gram: u32) -> &[u32];
    fn ids(&self) -> &[u32];
}

impl PostingLayer for Delta {
    fn list(&self, gram: u32) -> &[u32] {
        self.map.get(&gram).map_or(&[], Vec::as_slice)
    }

    fn ids(&self) -> &[u32] {
        &self.ids
    }
}

impl PostingLayer for Segment {
    fn list(&self, gram: u32) -> &[u32] {
        let Ok(i) = self.keys.binary_search(&gram) else {
            return &[];
        };
        self.list_at(i)
    }

    fn ids(&self) -> &[u32] {
        &self.ids
    }
}

#[derive(Default)]
struct Inner {
    segments: Vec<Arc<Segment>>,
    frozen: Option<Arc<Delta>>,
    delta: Delta,
    docs: Vec<Option<Arc<Doc>>>,
    chunk_doc: Vec<u32>,
    alive: Vec<u64>,
    dead: usize,
    by_path: BTreeMap<String, u32>,
    text_bytes: usize,
    bulk: bool,
}

impl Inner {
    fn set_alive(&mut self, range: Range<u32>, value: bool) {
        if range.is_empty() {
            return;
        }
        let words = (range.end as usize).div_ceil(64);
        if self.alive.len() < words {
            self.alive.resize(words, 0);
        }
        for id in range {
            let word = id as usize / 64;
            let bit = 1u64 << (id & 63);
            if value {
                self.alive[word] |= bit;
            } else {
                self.alive[word] &= !bit;
            }
        }
    }

    fn kill(&mut self, id: u32) {
        let Some(slot) = self.docs.get_mut(id as usize) else {
            return;
        };
        let Some(doc) = slot.take() else {
            return;
        };
        self.set_alive(doc.first_chunk..doc.first_chunk + doc.chunk_count(), false);
        self.text_bytes = self.text_bytes.saturating_sub(doc.text.len());
        self.dead += 1;
    }
}

fn is_alive(alive: &[u64], id: u32) -> bool {
    alive
        .get(id as usize / 64)
        .is_some_and(|word| word & (1u64 << (id & 63)) != 0)
}

struct CompactionState {
    active: AtomicBool,
    gate: Mutex<()>,
    idle: Condvar,
}

impl Default for CompactionState {
    fn default() -> Self {
        Self {
            active: AtomicBool::new(false),
            gate: Mutex::new(()),
            idle: Condvar::new(),
        }
    }
}

impl CompactionState {
    fn begin(&self) -> bool {
        self.active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn finish(&self) {
        self.active.store(false, Ordering::Release);
        let _guard = mutex_lock(&self.gate);
        self.idle.notify_all();
    }
}

struct CompactionGuard<'a>(&'a CompactionState);

impl Drop for CompactionGuard<'_> {
    fn drop(&mut self) {
        self.0.finish();
    }
}

#[derive(Clone)]
pub struct Index {
    inner: Arc<RwLock<Inner>>,
    compaction: Arc<CompactionState>,
    limits: Limits,
}

impl Default for Index {
    fn default() -> Self {
        Self::new()
    }
}

impl Index {
    pub fn new() -> Self {
        Self::with_limits(Limits::default())
    }

    pub fn with_limits(limits: Limits) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Inner::default())),
            compaction: Arc::new(CompactionState::default()),
            limits,
        }
    }

    pub fn upsert(&self, prepared: PreparedDoc) -> anyhow::Result<()> {
        // Grouping is preparation too: the write-side loop below needs one map
        // lookup per distinct trigram, not one per posting.
        let PreparedDoc {
            mut doc,
            pairs,
            groups,
        } = prepared;
        let n = doc.chunk_count();
        let path = doc.path.clone();
        let text_len = doc.text.len();

        {
            let mut g = self.write();
            let id = u32::try_from(g.docs.len()).context("too many document versions")?;
            let first = u32::try_from(g.chunk_doc.len()).context("too many chunk ids")?;
            let end = first.checked_add(n).context("chunk id space exhausted")?;

            g.chunk_doc.extend(std::iter::repeat_n(id, n as usize));
            g.delta.ids.extend(first..end);
            for (gram, range) in groups {
                let list = g.delta.map.entry(gram).or_default();
                list.reserve(range.len());
                list.extend(pairs[range].iter().map(|pair| first + (*pair as u32)));
            }
            g.delta.postings = g.delta.postings.saturating_add(pairs.len());
            g.delta.docs += 1;

            doc.first_chunk = first;
            g.text_bytes = g.text_bytes.saturating_add(text_len);
            g.docs.push(Some(Arc::new(doc)));
            g.set_alive(first..end, true);
            if let Some(old) = g.by_path.insert(path, id) {
                g.kill(old);
            }
        }

        self.maybe_compact(false);
        Ok(())
    }

    pub fn upsert_doc(&self, doc: Doc) -> anyhow::Result<()> {
        let mut collector = Collector::new();
        self.upsert(PreparedDoc::new(doc, &mut collector))
    }

    pub fn remove_tree(&self, path: &str) {
        let root = path.trim_end_matches('/');
        let mut g = self.write();
        let mut doomed: Vec<(String, u32)> = Vec::new();
        if root.is_empty() {
            doomed.extend(g.by_path.iter().map(|(path, &id)| (path.clone(), id)));
        } else {
            if let Some((path, &id)) = g.by_path.get_key_value(root) {
                doomed.push((path.clone(), id));
            }
            let prefix = format!("{root}/");
            doomed.extend(
                g.by_path
                    .range(prefix.clone()..)
                    .take_while(|(path, _)| path.starts_with(&prefix))
                    .map(|(path, &id)| (path.clone(), id)),
            );
        }
        for (path, id) in doomed {
            g.by_path.remove(&path);
            g.kill(id);
        }
    }

    pub fn contains_path(&self, path: &str) -> bool {
        self.read().by_path.contains_key(path)
    }

    pub fn doc_meta(&self, path: &str) -> Option<(u64, Option<SystemTime>)> {
        let g = self.read();
        let &id = g.by_path.get(path)?;
        let doc = g.docs.get(id as usize)?.as_ref()?;
        Some((doc.size, doc.mtime))
    }

    /// Live relative paths, in lexicographic order.
    pub fn paths(&self) -> Vec<String> {
        self.read().by_path.keys().cloned().collect()
    }

    pub fn set_bulk(&self, bulk: bool) {
        let finish_bulk = {
            let mut g = self.write();
            let was_bulk = mem::replace(&mut g.bulk, bulk);
            was_bulk && !bulk && !g.delta.ids.is_empty()
        };
        if finish_bulk {
            // A bulk load is compacted once at its end, even when it was too
            // small to reach the normal trigger.
            self.start_background_compaction();
        }
    }

    /// Compact synchronously. If another compaction is active, this is a
    /// single-flight no-op; use [`Index::wait_for_compaction`] to wait for it.
    pub fn compact(&self) {
        if !self.compaction.begin() {
            return;
        }
        let _guard = CompactionGuard(&self.compaction);
        self.compact_started();
    }

    pub fn wait_for_compaction(&self) {
        let mut guard = mutex_lock(&self.compaction.gate);
        while self.compaction.active.load(Ordering::Acquire) {
            guard = self
                .compaction
                .idle
                .wait(guard)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }

    fn maybe_compact(&self, force: bool) {
        let needed = {
            let g = self.read();
            !g.bulk
                && ((force && !g.delta.ids.is_empty())
                    || g.delta.docs >= self.limits.docs
                    || g.delta.postings >= self.limits.postings)
        };
        if needed {
            self.start_background_compaction();
        }
    }

    fn start_background_compaction(&self) {
        if !self.compaction.begin() {
            return;
        }
        let index = self.clone();
        match thread::Builder::new()
            .name("catnap-index-compact".to_owned())
            .spawn(move || {
                lower_priority();
                let _guard = CompactionGuard(&index.compaction);
                index.compact_started();
            }) {
            Ok(_) => {}
            Err(_) => {
                // Spawning can fail under resource pressure. Preserve indexing
                // correctness by finishing the requested work on this thread.
                self.compaction.finish();
                self.compact();
            }
        }
    }

    fn compact_started(&self) {
        let (frozen, alive) = {
            let mut g = self.write();
            let frozen = Arc::new(mem::take(&mut g.delta));
            g.frozen = Some(frozen.clone());
            (frozen, g.alive.clone())
        };

        // Conversion and all merges run without the index lock. The alive
        // snapshots may become stale, but ids are never reused and verification
        // always checks the current document table.
        let fresh = Segment::from_delta(&frozen, &alive);
        {
            let mut g = self.write();
            if !fresh.ids.is_empty() {
                g.segments.push(Arc::new(fresh));
            }
            g.frozen = None;
        }

        loop {
            let (job, segments, alive) = {
                let g = self.read();
                (
                    pick_job(&g.segments, &g.alive),
                    g.segments.clone(),
                    g.alive.clone(),
                )
            };
            match job {
                None => break,
                Some(MergeJob::Merge(i)) => {
                    let merged = merge_segments(&segments[i], &segments[i + 1], &alive);
                    self.write().segments.splice(i..=i + 1, [Arc::new(merged)]);
                }
                Some(MergeJob::Purge(i)) => {
                    let purged = merge_segments(&segments[i], &Segment::empty(), &alive);
                    let mut g = self.write();
                    if purged.ids.is_empty() {
                        g.segments.remove(i);
                    } else {
                        g.segments[i] = Arc::new(purged);
                    }
                }
            }
        }
    }

    pub fn search(&self, query: &Query) -> SearchReply {
        self.search_with_plan(query, &query.plan)
    }

    pub fn search_with_plan(&self, query: &Query, plan: &Plan) -> SearchReply {
        let started = Instant::now();
        let (mut candidates, docs) = {
            let g = self.read();
            let mut ids = Vec::new();
            for segment in &g.segments {
                ids.extend(eval(plan, segment.as_ref()));
            }
            if let Some(frozen) = &g.frozen {
                ids.extend(eval(plan, frozen.as_ref()));
            }
            ids.extend(eval(plan, &g.delta));

            let mut candidates: Vec<(Arc<Doc>, Vec<u32>)> = Vec::new();
            for chunk in ids {
                let Some(&doc_id) = g.chunk_doc.get(chunk as usize) else {
                    continue;
                };
                if !is_alive(&g.alive, chunk) {
                    continue;
                }
                let Some(doc) = g.docs.get(doc_id as usize).and_then(Option::as_ref) else {
                    continue;
                };
                let local = chunk.saturating_sub(doc.first_chunk);
                if local >= doc.chunk_count() {
                    continue;
                }
                let same_document = candidates
                    .last()
                    .is_some_and(|(last, _)| Arc::ptr_eq(last, doc));
                if same_document {
                    candidates.last_mut().unwrap().1.push(local);
                } else {
                    candidates.push((Arc::clone(doc), vec![local]));
                }
            }
            (candidates, g.by_path.len())
        };

        let candidate_files = candidates.len();
        candidates.sort_by(|a, b| a.0.path.cmp(&b.0.path));
        let mut hits = Vec::new();
        let mut chunks_scanned = 0usize;
        let mut files = 0usize;
        let mut truncated = false;

        'verify: for (doc, local_chunks) in candidates {
            if query
                .path
                .as_ref()
                .is_some_and(|path| !path.is_match(&doc.path))
            {
                continue;
            }
            let mut last_line = None;
            let mut file_lines = 0usize;
            'file: for local in local_chunks {
                let (base, text) = doc.chunk(local);
                chunks_scanned += 1;
                for found in query.regex.find_iter(text) {
                    let offset = base + found.start();
                    let line = doc.line_of(offset);
                    if last_line == Some(line) {
                        continue;
                    }
                    if file_lines >= MAX_LINES_PER_FILE {
                        truncated = true;
                        break 'file;
                    }
                    if hits.len() >= query.limit {
                        truncated = true;
                        break 'verify;
                    }
                    if file_lines == 0 {
                        files += 1;
                    }
                    hits.push(Hit {
                        path: doc.path.clone(),
                        at: doc.locate(line, offset),
                        text: doc.snippet(line, offset),
                    });
                    file_lines += 1;
                    last_line = Some(line);
                }
            }
        }

        SearchReply {
            status: "ok".to_owned(),
            hits,
            files,
            candidates: candidate_files,
            chunks: chunks_scanned,
            docs,
            truncated,
            took_us: micros(started),
        }
    }

    pub fn stats(&self) -> Stats {
        let g = self.read();
        let segment_postings = g.segments.iter().map(|s| s.postings()).sum();
        let frozen_postings = g.frozen.as_ref().map_or(0, |d| d.postings);
        let frozen_docs = g.frozen.as_ref().map_or(0, |d| d.docs);
        let live = g.by_path.len();
        Stats {
            files: live,
            docs: live,
            versions: g.docs.len(),
            dead: g.dead,
            chunks: g.alive.iter().map(|word| word.count_ones() as usize).sum(),
            chunk_ids: g.chunk_doc.len(),
            text_bytes: g.text_bytes,
            postings: segment_postings + frozen_postings + g.delta.postings,
            segment_postings,
            delta_postings: g.delta.postings,
            frozen_postings,
            delta_docs: g.delta.docs,
            frozen_docs,
            segments: g.segments.len(),
            frozen: g.frozen.is_some(),
            compacting: self.compaction.active.load(Ordering::Acquire),
            bulk: g.bulk,
        }
    }

    fn read(&self) -> RwLockReadGuard<'_, Inner> {
        self.inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write(&self) -> RwLockWriteGuard<'_, Inner> {
        self.inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

fn mutex_lock(mutex: &Mutex<()>) -> MutexGuard<'_, ()> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn micros(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Hit {
    pub path: String,
    pub at: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchReply {
    pub status: String,
    pub hits: Vec<Hit>,
    pub files: usize,
    pub candidates: usize,
    pub chunks: usize,
    pub docs: usize,
    pub truncated: bool,
    pub took_us: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Stats {
    pub files: usize,
    pub docs: usize,
    pub versions: usize,
    pub dead: usize,
    pub chunks: usize,
    pub chunk_ids: usize,
    pub text_bytes: usize,
    pub postings: usize,
    pub segment_postings: usize,
    pub delta_postings: usize,
    pub frozen_postings: usize,
    pub delta_docs: usize,
    pub frozen_docs: usize,
    pub segments: usize,
    pub frozen: bool,
    pub compacting: bool,
    pub bulk: bool,
}

#[derive(Clone, Copy)]
enum MergeJob {
    Merge(usize),
    Purge(usize),
}

fn pick_job(segments: &[Arc<Segment>], alive: &[u64]) -> Option<MergeJob> {
    for (i, segment) in segments.iter().enumerate() {
        let surviving = segment
            .ids
            .iter()
            .filter(|&&id| is_alive(alive, id))
            .count();
        if surviving * 2 < segment.ids.len() {
            return Some(MergeJob::Purge(i));
        }
    }

    if segments.len() > MAX_SEGMENTS {
        return Some(MergeJob::Merge(segments.len() - 2));
    }
    if segments.len() >= 2 {
        let older = segments[segments.len() - 2].postings();
        let newest = segments[segments.len() - 1].postings();
        if newest.saturating_mul(2) >= older {
            return Some(MergeJob::Merge(segments.len() - 2));
        }
    }
    None
}

fn merge_segments(older: &Segment, newer: &Segment, alive: &[u64]) -> Segment {
    let mut out = Segment {
        keys: Vec::new(),
        offs: vec![0],
        posts: Vec::new(),
        ids: older
            .ids
            .iter()
            .chain(&newer.ids)
            .copied()
            .filter(|&id| is_alive(alive, id))
            .collect(),
    };
    let (mut i, mut j) = (0, 0);
    while i < older.keys.len() || j < newer.keys.len() {
        let key = match (older.keys.get(i), newer.keys.get(j)) {
            (Some(&a), Some(&b)) => a.min(b),
            (Some(&a), None) => a,
            (None, Some(&b)) => b,
            (None, None) => unreachable!(),
        };
        let before = out.posts.len();
        if older.keys.get(i) == Some(&key) {
            out.posts.extend(
                older
                    .list_at(i)
                    .iter()
                    .copied()
                    .filter(|&id| is_alive(alive, id)),
            );
            i += 1;
        }
        if newer.keys.get(j) == Some(&key) {
            out.posts.extend(
                newer
                    .list_at(j)
                    .iter()
                    .copied()
                    .filter(|&id| is_alive(alive, id)),
            );
            j += 1;
        }
        if out.posts.len() != before {
            out.keys.push(key);
            out.offs.push(offset_u32(out.posts.len()));
        }
    }
    out
}

fn eval<L: PostingLayer + ?Sized>(plan: &Plan, layer: &L) -> Vec<u32> {
    match plan {
        Plan::All => layer.ids().to_vec(),
        Plan::Grams(grams) => {
            if grams.is_empty() {
                return layer.ids().to_vec();
            }
            let mut lists: Vec<&[u32]> = grams.iter().map(|&gram| layer.list(gram)).collect();
            lists.sort_unstable_by_key(|list| list.len());
            let mut acc = lists[0].to_vec();
            for list in &lists[1..] {
                if acc.is_empty() {
                    break;
                }
                acc = intersect(&acc, list);
            }
            acc
        }
        Plan::And(plans) => {
            let Some((first, rest)) = plans.split_first() else {
                return layer.ids().to_vec();
            };
            let mut acc = eval(first, layer);
            for plan in rest {
                if acc.is_empty() {
                    break;
                }
                acc = intersect(&acc, &eval(plan, layer));
            }
            acc
        }
        Plan::Or(plans) => {
            let mut acc = Vec::new();
            for plan in plans {
                acc = union(&acc, &eval(plan, layer));
            }
            acc
        }
    }
}

fn intersect(a: &[u32], b: &[u32]) -> Vec<u32> {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    if long.len() > short.len().saturating_mul(GALLOPING_RATIO) {
        return intersect_galloping(short, long);
    }

    let mut out = Vec::with_capacity(short.len().min(long.len()));
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                if out.last() != Some(&a[i]) {
                    out.push(a[i]);
                }
                i += 1;
                j += 1;
            }
        }
    }
    out
}

fn intersect_galloping(short: &[u32], long: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(short.len());
    let mut base = 0usize;
    for &id in short {
        if base >= long.len() {
            break;
        }
        match long[base..].binary_search(&id) {
            Ok(relative) => {
                if out.last() != Some(&id) {
                    out.push(id);
                }
                base += relative + 1;
            }
            Err(relative) => base += relative,
        }
    }
    out
}

fn union(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        if a[i] < b[j] {
            out.push(a[i]);
            i += 1;
        } else if b[j] < a[i] {
            out.push(b[j]);
            j += 1;
        } else {
            out.push(a[i]);
            i += 1;
            j += 1;
        }
    }
    out.extend_from_slice(&a[i..]);
    out.extend_from_slice(&b[j..]);
    out.dedup();
    out
}

#[cfg(unix)]
fn lower_priority() {
    // On Linux nice applies to this thread. It is process-wide on some other
    // Unix systems, but still preferable to competing with interactive search.
    unsafe {
        let _ = libc::nice(19);
    }
}

#[cfg(not(unix))]
fn lower_priority() {}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(path: &str, text: &str) -> Doc {
        Doc::new(
            path.to_owned(),
            text.len() as u64,
            None,
            Extracted {
                kind: Kind::Text,
                text: if text.is_empty() {
                    path.to_owned()
                } else {
                    format!("{path}\n{text}")
                },
                sheets: Vec::new(),
            },
        )
        .unwrap()
    }

    fn sheet_doc(path: &str, text: &str, sheets: Vec<Sheet>) -> Doc {
        Doc::new(
            path.to_owned(),
            text.len() as u64,
            None,
            Extracted {
                kind: Kind::Spreadsheet,
                text: if text.is_empty() {
                    path.to_owned()
                } else {
                    format!("{path}\n{text}")
                },
                sheets,
            },
        )
        .unwrap()
    }

    fn query(pattern: &str) -> Query {
        Query {
            regex: meta::Regex::new(pattern).unwrap(),
            plan: Plan::All,
            path: None,
            limit: 50,
        }
    }

    fn put(index: &Index, collector: &mut Collector, document: Doc) {
        index.upsert(PreparedDoc::new(document, collector)).unwrap();
    }

    fn no_compaction() -> Index {
        Index::with_limits(Limits {
            docs: usize::MAX,
            postings: usize::MAX,
        })
    }

    #[test]
    fn chunks_reconstruct_long_document() {
        let text = (0..3000)
            .map(|line| format!("line {line:04}:abcdefghijklmnopqrstuvwxyz0123456789"))
            .collect::<Vec<_>>()
            .join("\n");
        let document = doc("notes/long.txt", &text);
        assert!(document.chunk_count() > 10);
        let rebuilt = (0..document.chunk_count())
            .map(|chunk| document.chunk(chunk).1)
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(rebuilt, document.text);
        assert_eq!(document.chunk(0).1, "notes/long.txt");

        let long = format!("{}\nshort", "x".repeat(CHUNK_BYTES * 2));
        let document = doc("long-line.txt", &long);
        assert_eq!(document.chunk(1).1.len(), CHUNK_BYTES * 2);
        assert_eq!(document.chunk(2).1, "short");
    }

    #[test]
    fn delta_updates_deletes_and_filename_hits() {
        let index = no_compaction();
        let mut collector = Collector::new();
        put(&index, &mut collector, doc("dir/a.txt", "old-token"));
        put(&index, &mut collector, doc("dir/sub/b.txt", "keep-b"));
        put(&index, &mut collector, doc("directory/c.txt", "keep-c"));

        let filename = index.search(&query(r"dir/a\.txt"));
        assert_eq!(filename.hits.len(), 1);
        assert_eq!(filename.hits[0].at, "name");
        assert_eq!(filename.hits[0].text, "dir/a.txt");

        put(&index, &mut collector, doc("dir/a.txt", "new-token"));
        assert!(index.search(&query("old-token")).hits.is_empty());
        assert_eq!(index.search(&query("new-token")).hits.len(), 1);
        assert!(index.contains_path("dir/a.txt"));
        assert_eq!(index.doc_meta("dir/a.txt"), Some((9, None)));

        index.remove_tree("dir");
        assert!(!index.contains_path("dir/a.txt"));
        assert!(!index.contains_path("dir/sub/b.txt"));
        assert!(index.contains_path("directory/c.txt"));
        assert!(index.search(&query("new-token")).hits.is_empty());
        assert_eq!(index.search(&query("keep-c")).hits.len(), 1);
        assert_eq!(index.paths(), vec!["directory/c.txt"]);
        assert_eq!(index.stats().docs, 1);
        assert_eq!(index.stats().dead, 3);
    }

    #[test]
    fn compaction_updates_and_deletes_preserve_only_live_versions() {
        let index = no_compaction();
        let mut collector = Collector::new();
        for round in 0..40 {
            for file in 0..7 {
                if file == 6 && round > 20 {
                    continue;
                }
                put(
                    &index,
                    &mut collector,
                    doc(
                        &format!("tree/file-{file}.txt"),
                        &format!("common-{round:02}-{file:02} unique-{file}"),
                    ),
                );
            }
            if round == 20 {
                index.remove_tree("tree/file-6.txt");
            }
            index.compact();
            let expected = if round < 20 { 7 } else { 6 };
            let reply = index.search(&query(r"common-[0-9]+-[0-9]+"));
            assert_eq!(reply.hits.len(), expected, "round {round}");
            assert_eq!(reply.files, expected);
            assert!(
                reply
                    .hits
                    .iter()
                    .all(|hit| { hit.text.contains(&format!("common-{round:02}-")) })
            );
            assert!(index.stats().segments <= 8);
        }
        assert_eq!(index.search(&query("common-00-00")).hits.len(), 0);
        assert_eq!(index.search(&query("common-39-00")).hits.len(), 1);
        assert!(!index.contains_path("tree/file-6.txt"));
        index.compact();
        assert_eq!(index.stats().files, 6);
    }

    #[test]
    fn posting_plans_path_filters_and_sorted_hits() {
        let index = no_compaction();
        let body = format!("{}\nneedle here", "x".repeat(CHUNK_BYTES + 10));
        index.upsert_doc(doc("planned.txt", &body)).unwrap();
        let planned = Query::new("needle", true, None, 50).unwrap();
        let before = index.search(&planned);
        assert_eq!(before.hits.len(), 1);
        assert_eq!(before.chunks, 1, "only the matching content chunk");
        index.compact();
        let after = index.search(&planned);
        assert_eq!(after.hits, before.hits);
        assert_eq!(after.chunks, 1);

        index.upsert_doc(doc("planned.txt", "no match")).unwrap();
        let dead = index.search(&planned);
        assert!(dead.hits.is_empty());
        assert_eq!(dead.candidates, 0, "the dead version is not a candidate");
        assert_eq!(dead.docs, 1);

        let sorted = no_compaction();
        for path in ["z.txt", "a.txt", "m.txt"] {
            sorted.upsert_doc(doc(path, "shared-hit")).unwrap();
        }
        let reply = sorted.search(&query("shared-hit"));
        let paths: Vec<&str> = reply.hits.iter().map(|hit| hit.path.as_str()).collect();
        assert_eq!(paths, ["a.txt", "m.txt", "z.txt"]);

        let mut filtered = query("shared-hit");
        filtered.path = Some(meta::Regex::new(r"(?:a|m)\.txt$").unwrap());
        let reply = sorted.search(&filtered);
        assert_eq!(reply.files, 2);
        assert_eq!(reply.candidates, 3);
        assert_eq!(reply.docs, 3);
        assert!(reply.hits.iter().all(|hit| hit.path != "z.txt"));
    }

    #[test]
    fn background_compaction_is_single_flight_and_waitable() {
        let index = Index::with_limits(Limits {
            docs: 1,
            postings: usize::MAX,
        });
        index.set_bulk(true);
        let mut collector = Collector::new();
        for file in 0..12 {
            put(
                &index,
                &mut collector,
                doc(&format!("bulk/{file}.txt"), "bulk contents"),
            );
        }
        assert_eq!(index.stats().segments, 0);
        index.set_bulk(false);
        index.compact();
        index.wait_for_compaction();
        assert_eq!(index.search(&query("bulk contents")).files, 12);
        assert!(!index.stats().compacting);
        assert!(!index.stats().frozen);
    }

    #[test]
    fn radix_matches_integer_sort_for_valid_random_pairs() {
        let mut random = 0x4d59_5df4_d0f3_3173u64;
        let mut next_local = [0u32; 1024];
        let mut pairs = Vec::with_capacity(20_000);
        for _ in 0..20_000 {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            let gram = (random as usize) & 1023;
            let local = next_local[gram];
            next_local[gram] += 1;
            pairs.push(((gram as u64) << 32) | local as u64);
        }
        let mut expected = pairs.clone();
        expected.sort_unstable();
        sort_by_gram(&mut pairs);
        assert_eq!(pairs, expected);
    }

    #[test]
    fn adaptive_intersection_and_union() {
        let a = vec![1, 3, 5, 7, 100, 16_001];
        let b = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 100, 16_001];
        assert_eq!(intersect(&a, &b), vec![1, 3, 5, 7, 100, 16_001]);
        assert_eq!(intersect(&b, &a), vec![1, 3, 5, 7, 100, 16_001]);
        assert_eq!(union(&a, &b), vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 100, 16_001]);

        let short = vec![3, 999, 20_001];
        let long: Vec<u32> = (0..30_000).collect();
        assert_eq!(intersect(&short, &long), short);
        assert_eq!(intersect(&long, &short), short);
        assert_eq!(union(&[1, 1, 2], &[1, 3, 3]), vec![1, 2, 3]);
    }

    #[test]
    fn unicode_snippets_and_tabs_are_safe() {
        let text = format!("{}\tneedle\t{}", "🦀".repeat(100), "é".repeat(100));
        let document = doc("unicode.txt", &text);
        let offset = document.text.find("needle").unwrap();
        let snippet = document.snippet(1, offset);
        assert!(snippet.contains("needle"));
        assert!(snippet.contains(" | "));
        assert!(snippet.starts_with('…'));
        assert!(snippet.ends_with('…'));

        let index = no_compaction();
        index.upsert_doc(document).unwrap();
        let reply = index.search(&query("needle"));
        assert_eq!(reply.hits.len(), 1);
        assert!(reply.hits[0].text.contains("🦀"));
        assert!(reply.hits[0].text.contains('é'));
    }

    #[test]
    fn locations_for_spreadsheets_csv_text_and_names() {
        let spreadsheet = sheet_doc(
            "book.xlsx",
            "first\tneedle\nsecond\tvalue",
            vec![Sheet {
                name: "Q1 2025".to_owned(),
                first_line: 1,
                rows: vec![2539, 2540],
                first_col: 0,
            }],
        );
        let needle = spreadsheet.text.find("needle").unwrap();
        assert_eq!(spreadsheet.locate(1, needle), "'Q1 2025'!B2540");

        let index = no_compaction();
        index.upsert_doc(spreadsheet).unwrap();
        let reply = index.search(&query("needle"));
        assert_eq!(reply.hits[0].at, "'Q1 2025'!B2540");

        let csv = Doc::new(
            "data.csv".to_owned(),
            0,
            None,
            Extracted {
                kind: Kind::Delimited,
                text: "data.csv\na,b\nneedle,value".to_owned(),
                sheets: Vec::new(),
            },
        )
        .unwrap();
        let at = csv.text.find("needle").unwrap();
        assert_eq!(csv.locate(csv.line_of(at), at), "row 2");
        let text = doc("plain.txt", "first\nneedle");
        let at = text.text.find("needle").unwrap();
        assert_eq!(text.locate(text.line_of(at), at), "line 2");
        assert_eq!(text.locate(0, 0), "name");

        let pdf = Doc::new(
            "scan.pdf".to_string(),
            0,
            None,
            Extracted {
                kind: Kind::Pdf,
                text: "scan.pdf\nneedle".to_string(),
                sheets: vec![Sheet {
                    name: "2".to_string(),
                    first_line: 1,
                    rows: Vec::new(),
                    first_col: 0,
                }],
            },
        )
        .unwrap();
        let at = pdf.text.find("needle").unwrap();
        assert_eq!(pdf.locate(pdf.line_of(at), at), "page 2");

        for (kind, expected) in [
            (Kind::Docx, "paragraph 1"),
            (Kind::Image, "ocr line 1"),
            (Kind::Media, "segment 1"),
        ] {
            let document = Doc::new(
                "media-file".to_string(),
                0,
                None,
                Extracted {
                    kind,
                    text: "media-file\nneedle".to_string(),
                    sheets: Vec::new(),
                },
            )
            .unwrap();
            let at = document.text.find("needle").unwrap();
            assert_eq!(document.locate(document.line_of(at), at), expected);
        }
    }

    #[test]
    fn hit_limits_and_reply_counts() {
        let index = no_compaction();
        index
            .upsert_doc(doc(
                "many.txt",
                &(0..10)
                    .map(|i| format!("match line {i}"))
                    .collect::<Vec<_>>()
                    .join("\n"),
            ))
            .unwrap();
        let reply = index.search(&query("match"));
        assert_eq!(reply.hits.len(), MAX_LINES_PER_FILE);
        assert_eq!(reply.files, 1);
        assert_eq!(reply.candidates, 1);
        assert_eq!(reply.docs, 1);
        assert!(reply.truncated);

        let mut limited = query("match");
        limited.limit = 2;
        let reply = index.search(&limited);
        assert_eq!(reply.hits.len(), 2);
        assert!(reply.truncated);
    }
}
