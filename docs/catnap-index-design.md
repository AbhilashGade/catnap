# catnap-index: design and implementation

This document describes the search index in `src/tools/catnap-index` in enough detail
to rebuild it. It covers the data model, every algorithm on the write and read paths,
the change detection, the concurrency model, the measured costs, and the mistakes
worth avoiding. Names in `code` refer to that crate (`index.rs`, `plan.rs` and so on).

## Contents

1. [What it does](#1-what-it-does)
2. [Architecture](#2-architecture)
3. [Data model](#3-data-model)
4. [Extraction](#4-extraction)
5. [Write path: indexing one file](#5-write-path-indexing-one-file)
6. [Compaction: tiered segments](#6-compaction-tiered-segments)
7. [Read path: compiling a query](#7-read-path-compiling-a-query)
8. [Read path: evaluating and verifying](#8-read-path-evaluating-and-verifying)
9. [Change detection](#9-change-detection)
10. [Concurrency](#10-concurrency)
11. [Interface](#11-interface)
12. [Memory](#12-memory)
13. [Benchmark](#13-benchmark)
14. [Pitfalls we hit](#14-pitfalls-we-hit)
15. [Limits and next steps](#15-limits-and-next-steps)
16. [Rebuilding it: order of work and tests](#16-rebuilding-it-order-of-work-and-tests)
17. [Constants](#17-constants)

---

## 1. What it does

Inside a catnap guest, `catnap-index serve /data` indexes every file under `/data` and
keeps the index current while files change. Searches are grep-like: a regex or literal
string, matched one line at a time, smart case. Spreadsheets are indexed cell by cell,
and a hit says where it is: `'Q1 2025'!B2540`.

Goals:

- Substring and regex search, including inside `.xlsx` files, which `grep` cannot read
  because they are zip archives.
- A saved file is searchable within 200 ms.
- Fits a default guest: 1 vCPU, 512 MiB.

Non-goals for now: relevance ranking, fuzzy matching, persistence across restarts.

**The algorithm in one paragraph.** A trigram inverted index, the family of Google Code
Search and Zoekt. Every 3-byte sequence of the (lowercased) text is a key; each key maps
to a sorted list of the places that contain it (a *posting list*). A query regex is
turned into an AND/OR expression over trigrams, the lists are intersected to find
candidates, and only the candidates are checked with the real regex. Two changes adapt
it to this use: posting lists point at **8 KiB chunks** of a file instead of whole
files, and new versions go into an **in-memory delta** that a background compaction
folds into immutable **segments**, in the style of an LSM tree (log-structured merge),
so an update never rewrites the whole index.

## 2. Architecture

```mermaid
flowchart LR
    subgraph write["Write path (one worker thread)"]
        EV["inotify / FSEvents"] --> WK["worker: queue, debounce, dedupe"]
        WK --> EX["extract: rows and lines"]
        EX --> CH["split into 8 KiB chunks, collect trigrams"]
        CH --> UP["upsert into the delta"]
        UP -.->|"delta full"| CO["compaction thread, nice 19"]
        CO --> SG[("segments")]
    end
    subgraph read["Read path (any thread)"]
        Q["pattern"] --> PA["parse, remove newlines from classes"]
        PA --> PL["trigram plan"]
        PA --> RX["verifying regex"]
        PL --> EVL["evaluate on segments + frozen delta + delta"]
        EVL --> CA["candidate chunks"]
        CA --> VE["run regex on candidate chunks"]
        RX --> VE
        VE --> HI["hits: path, Sheet!A1, snippet"]
    end
```

| Module | Role |
|---|---|
| `extract.rs` | File to text: spreadsheet rows, CSV, text, or name only |
| `trigram.rs` | Trigram keys, the per-chunk distinct-trigram collector, literal trigrams |
| `plan.rs` | Pattern parsing, one-line rewrite, regex-to-trigram planner |
| `index.rs` | Documents, chunks, delta, segments, tombstones, compaction, search |
| `watch.rs` | Event loop, debounce and dedupe, scans and rescans |
| `server.rs` | JSON lines over a Unix socket |
| `main.rs` | CLI: `serve`, `search`, `stats`, `rescan`, `once` |

Dependencies: `calamine` (spreadsheets), `notify` (inotify/FSEvents), `regex-syntax`
(parsing), `regex-automata` (matching), `memchr`, `serde`/`serde_json`, `libc`.

## 3. Data model

### 3.1 Documents are versions

A `Doc` is one version of one file. Saving a file creates a new `Doc` with a new doc id
and new chunk ids; the previous version is marked dead. **Ids are never reused and only
grow.** That single rule is what keeps every posting list sorted without re-sorting (see
3.5).

```rust
struct Doc {
    path: String,               // relative to the indexed root
    size: u64,
    mtime: Option<SystemTime>,  // size and mtime: change check for rescans
    kind: Kind,                 // Spreadsheet | Delimited | Text | NameOnly
    text: String,               // extracted text, kept for verification
    sheets: Vec<Sheet>,         // where each sheet's lines are (spreadsheets only)
    line_starts: Vec<u32>,      // byte offset of every line start
    chunk_starts: Vec<u32>,     // byte offset of every chunk start
    first_chunk: u32,           // global id of chunk 0, set at insert time
}
```

**Text layout.** Line 0 is always the relative path, so file names are searched through
the same index as contents. After it:

```
invoices/inv-0042.xlsx                                         <- line 0, chunk 0
Invoice\tCustomer\tEmail\tAmount\tCurrency\tDate\tStatus\tNotes   <- row 1 of sheet 1
INV-2023-00042\tGranitehaven LLC\tbilling@granitehaven.example\t1234.5\tUSD\t2023-05-17\tPaid\tfreight q3
...
```

### 3.2 Chunks

Content is cut into chunks of about 8 KiB at line starts:

- Chunk 0 is line 0 (the path) alone, so a file-name search never scans contents.
- The next chunk starts at line 1. A new chunk starts at the first line that begins at
  least `CHUNK_BYTES` (8192) bytes after the current chunk's start.
- A line longer than 8 KiB is a chunk on its own. A chunk never splits a line.
- A chunk's text excludes the newline that ends it.

```rust
// Doc::new
let mut chunk_starts = vec![0];               // chunk 0 = the path line
let mut current = None;
for start in line_starts[1..] where start < text.len() {
    if current.is_none() || start - current.unwrap() >= CHUNK_BYTES {
        chunk_starts.push(start);
        current = Some(start);
    }
}

// Doc::chunk(i) -> (start offset, text without the final newline)
let start = chunk_starts[i];
let end = if i + 1 < chunk_starts.len() { chunk_starts[i + 1] - 1 }
          else { text.len() - (text.ends_with('\n') as usize) };
```

**Why chunks and not files.** Spreadsheets are full of numbers. In the benchmark corpus
each invoice file contains hundreds of different digit trigrams, so a file-level index
could rule out few files for a query like `INV-2023-00042`: 371 of 1,242 files were
candidates and the search took 5.9 ms, barely better than scanning everything. Requiring all of a
query's trigrams to appear in the *same 8 KiB chunk* cut that to 165 files and 0.47 ms,
and only the candidate chunks are scanned. A file-name query went from 26 ms to 0.01 ms.
This gets much of the effect of Zoekt's positional trigrams (which store every
occurrence's offset) without storing offsets. The price: posting lists grew about 7x
(10 MiB to 70 MiB for 88 MiB of text), because a trigram is now recorded once per chunk
instead of once per file.

### 3.3 Trigrams

```rust
fn fold(b: u8) -> u8 { b.to_ascii_lowercase() }
fn key(a: u8, b: u8, c: u8) -> u32 { (a as u32) << 16 | (b as u32) << 8 | c as u32 }
```

- Byte trigrams over UTF-8, ASCII-lowercased: the index is case-insensitive, and the
  verifying regex decides the real case rules.
- Keys live in a 2^24 space (three bytes).
- Windows that contain `\n` are skipped. Matching never crosses lines (7.2), so queries
  never need them.
- Two non-ASCII characters fold to ASCII letters under Unicode simple case folding:
  U+212A KELVIN SIGN to `k` and U+017F LONG S to `s`. A case-insensitive regex for `k`
  also matches the Kelvin sign. So before collecting, the collector replaces those two
  characters with `k` and `s` (only when the text contains them, found with `memmem`).
  That keeps `k` and `s` usable as literal bytes in case-insensitive plans (7.3).

**Collecting the distinct trigrams of a chunk** uses a 2 MiB bitmap with one bit per
possible key, reused across chunks. Only the bits that were set get cleared, so the cost
is proportional to the chunk, not to the bitmap:

```rust
struct Collector { seen: Vec<u64> /* 1 << 18 words = 2^24 bits */, list: Vec<u32> }

fn collect(&mut self, text: &str) -> &[u32] {
    for t in &self.list { self.seen[t >> 6] &= !(1 << (t & 63)); }   // clear last chunk
    self.list.clear();
    let (mut a, mut b) = (fold(bytes[0]), fold(bytes[1]));
    for c in bytes[2..].map(fold) {
        if a != b'\n' && b != b'\n' && c != b'\n' {
            let t = key(a, b, c);
            if self.seen[t >> 6] & (1 << (t & 63)) == 0 {
                self.seen[t >> 6] |= 1 << (t & 63);
                self.list.push(t);          // first-seen order, not sorted
            }
        }
        (a, b) = (b, c);
    }
    &self.list
}
```

Each worker thread owns one `Collector`.

### 3.4 Posting layers

The index is a stack of layers, oldest first. Each maps a trigram to a sorted list of
chunk ids.

```
chunk ids grow ─────────────────────────────────────────────────────────────▶
segments[0]   [ 0 … 9,871 ]                       immutable, flat arrays
segments[1]                [ 9,872 … 11,940 ]     immutable
segments[2]                                   [ 11,941 … 12,300 ]
frozen delta                                                 [ … ]   being compacted
delta                                                             [ … ]   HashMap, live
alive bitmap  111110111111111011111111110111111111111111111111111111   1 bit per chunk id
```

**Segment** (immutable, CSR layout: compressed sparse rows):

```rust
struct Segment {
    keys:  Vec<u32>,   // sorted trigram keys present in this segment
    offs:  Vec<u32>,   // keys.len() + 1 offsets into posts
    posts: Vec<u32>,   // chunk ids; posts[offs[i]..offs[i+1]] is key i's sorted list
    ids:   Vec<u32>,   // every chunk id in the segment, sorted (used by Plan::All)
}
// lookup: binary search keys, then slice posts
```

Flat arrays make a segment cheap to merge and ready to be written to disk and mmap'd
later, as Zoekt does with its shards.

**Delta** (mutable, takes every insert):

```rust
struct Delta {
    map: HashMap<u32, Vec<u32>>,   // trigram -> chunk ids, appended in increasing order
    ids: Vec<u32>,                 // chunk ids in this layer
    postings: usize,               // total list entries, for the compaction trigger
    docs: usize,                   // versions inserted, for the compaction trigger
}
```

**Frozen delta**: while a compaction runs, the delta it is converting stays searchable as
`frozen: Option<Arc<Delta>>`, and new inserts go to a fresh delta.

**Global tables** (all in one `Inner` behind one `RwLock`):

```rust
struct Inner {
    segments: Vec<Arc<Segment>>,
    frozen: Option<Arc<Delta>>,
    delta: Delta,
    docs: Vec<Option<Arc<Doc>>>,    // by doc id; None = dead version
    chunk_doc: Vec<u32>,            // doc id of every chunk id
    alive: Vec<u64>,                // one bit per chunk id
    dead: usize,                    // dead versions, for stats
    by_path: BTreeMap<String, u32>, // live path -> doc id; ordered for prefix removal
    text_bytes: usize,
}
```

### 3.5 The ordering invariant

Chunk ids are handed out in insertion order, and each new layer only ever receives ids
newer than everything below it. So for any trigram:

```
ids in segments[0] < ids in segments[1] < … < ids in frozen < ids in delta
```

and within a layer each list is sorted. Concatenating a trigram's lists from all layers,
oldest first, therefore gives one sorted list with no merge step. Compaction preserves
this by merging only adjacent segments and always putting the older one first.

## 4. Extraction

`extract(rel, path, size)` returns `{ kind, text, sheets }`. It runs outside every lock.

| Input | Treatment |
|---|---|
| `.xlsx` `.xlsm` `.xlsb` `.xls` `.ods` | calamine, one line per non-empty row (below) |
| `.csv` `.tsv` | file text as-is, one line per row |
| anything else | text as-is (lossy UTF-8) if the first 8 KiB has no NUL byte |
| binary, or larger than 64 MiB | name only (line 0) |

Extracted text is cut at 256 MiB (on a char boundary), which keeps every offset in a u32.

**Spreadsheets** (`spreadsheet()`):

```rust
for sheet_name in book.sheet_names() {
    let range = book.worksheet_range(sheet_name)?;
    let Some((row0, col0)) = range.start() else { continue };   // empty sheet
    let mut sheet = Sheet { name, first_line: line, rows: vec![], first_col: col0 };
    for (i, row) in range.rows().enumerate() {
        let Some(last) = row.iter().rposition(|c| !c.is_empty()) else { continue };
        // cells 0..=last joined by '\t'; empty cells inside the row stay empty,
        // so tab count = column offset; trailing empty cells are dropped
        text.push_line(row[..=last].join_with('\t', format_cell));
        sheet.rows.push(row0 + i);
        line += 1;
    }
    if !sheet.rows.is_empty() { sheets.push(sheet); }
}
```

Cell formatting (`push_cell`):

- Strings: as-is, with `\t`, `\n` and `\r` replaced by spaces so the one-row-per-line
  layout holds.
- Dates: ISO `YYYY-MM-DD`, plus ` HH:MM:SS` when the time is not midnight (calamine's
  `to_ymd_hms_milli`), so searching `2023-05` works.
- Numbers, booleans, errors: their display form (`42.0` shows as `42`).

**Locating a hit** (`Doc::locate`): line 0 is `name`. For spreadsheets, binary-search
`sheets` by `first_line`; row = `rows[line - first_line] + 1`; column =
`first_col + (tabs before the match in this line)`, written as letters (`A`…`Z`, `AA`…).
Sheet names that are not `[A-Za-z0-9_]+` are quoted Excel-style: `'Q1 2025'!B2540`.
CSV lines are `row N`; text lines are `line N`.

**When parsing fails** (usually a file caught mid-write): if an older version is indexed,
keep it and report the error; if not, index the name only. The close or rename event that
ends the write triggers another attempt.

## 5. Write path: indexing one file

`index_one()` in `watch.rs`, then `Index::upsert()`:

1. **Extract** (4). No lock.
2. **Build the `Doc`**: line starts with `memchr`, chunk starts (3.2). No lock.
3. **Collect trigrams per chunk** into pairs `(trigram << 32) | local_chunk_index` and
   sort them by trigram (`Doc::grams`). No lock.
4. **Insert under the write lock** (`upsert`).
5. **Maybe start a compaction** (6).

Step 3's sort must be stable on the trigram and keep chunk order within a trigram. For
large files it is a 3-pass LSD radix sort over the trigram's three bytes; under 4,096
pairs a plain `sort_unstable` is cheaper (and since pairs are unique, it gives the same
order):

```rust
fn sort_by_gram(pairs: &mut Vec<u64>) {
    if pairs.len() < 4096 { pairs.sort_unstable(); return; }
    let mut buf = vec![0; pairs.len()];
    for shift in [32, 40, 48] {                       // the trigram's 3 bytes, low first
        let mut starts = [0usize; 257];
        for p in pairs.iter() { starts[((p >> shift) & 0xff) as usize + 1] += 1; }
        for b in 0..256 { starts[b + 1] += starts[b]; }
        for p in pairs.iter() {
            let b = ((p >> shift) & 0xff) as usize;
            buf[starts[b]] = *p; starts[b] += 1;
        }
        std::mem::swap(pairs, &mut buf);
    }
}
```

Step 4, the only part under the lock:

```rust
fn upsert(doc, pairs) {
    let mut g = inner.write();
    let id = g.docs.len();                    // new doc id
    let first = g.chunk_doc.len();            // first new chunk id
    let n = doc.chunk_count();
    g.chunk_doc.extend(repeat(id).take(n));
    for run in pairs.group_by_trigram() {     // pairs are sorted, so one pass
        let list = g.delta.map.entry(run.trigram).or_default();
        for p in run { list.push(first + p.local_chunk); }   // stays sorted
    }
    g.delta.postings += pairs.len();
    g.delta.ids.extend(first..first + n);
    g.delta.docs += 1;
    doc.first_chunk = first;
    g.docs.push(Some(Arc::new(doc)));
    g.set_alive(first..first + n, true);
    if let Some(old) = g.by_path.insert(path, id) {
        g.kill(old);                          // tombstone the previous version
    }
}

fn kill(id) {                                  // a tombstone is just cleared bits
    if let Some(doc) = docs[id].take() {
        set_alive(doc.first_chunk..doc.first_chunk + doc.chunk_count(), false);
        dead += 1;
    }
}
```

Grouping pairs by trigram *before* taking the lock means one HashMap lookup per distinct
trigram in the file instead of one per (trigram, chunk) pair. For the 3.3 MiB export that
is 3,009 lookups instead of 1,281,066.

Dead versions stay in the posting lists until compaction drops them; searches skip them
by checking `docs[chunk_doc[chunk]]`.

**Removing** (`remove_tree(path)`): removes `path` and every path under `path/`, using a
`BTreeMap` range scan on the prefix, and kills each. That handles a directory moved out of
the tree, which inotify reports as one event for the directory.

**Measured cost per update** (one 2.3 GHz Xeon core):

| File | Extract | Trigrams | Insert (locked) |
|---|---|---|---|
| Invoice xlsx, 18 KiB | 1.2 ms | 0.17 ms | 0.25 ms |
| Ledger xlsx, 675 KiB | 54 ms | 8.0 ms | 5.5 ms |
| Export xlsx, 3.3 MiB | 272 ms | 41 ms | 7.6 ms |
| CSV, 45 KiB | <0.1 ms | 0.25 ms | 0.10 ms |

## 6. Compaction: tiered segments

**Trigger** (`maybe_compact`, after every upsert): the delta holds at least 256 versions
or 2,000,000 postings. It is skipped while the first scan is loading (bulk mode, which
compacts once at the end), and only one compaction runs at a time (an atomic flag). It
runs on its own thread at nice 19 (on Linux the nice value is per thread), so on a 1-vCPU
guest the worker and searches preempt it.

**Steps** (`compact`):

```rust
fn compact() {
    if compacting.swap(true) { return; }                     // single flight
    // 1. Freeze: O(1) under the write lock.
    let (frozen, alive) = {
        let mut g = inner.write();
        let f = Arc::new(take(&mut g.delta));                 // fresh empty delta
        g.frozen = Some(f.clone());
        (f, g.alive.clone())                                  // snapshot of live chunks
    };
    // 2. Convert, no lock: sort the keys, drop dead chunk ids.
    let fresh = from_delta(&frozen, &alive);
    // 3. Publish: O(1) under the write lock.
    { let mut g = inner.write(); if !fresh.ids.is_empty() { g.segments.push(fresh) }; g.frozen = None; }
    // 4. Merge tiers until the policy is satisfied; each merge runs without the lock.
    loop {
        let (job, segs, alive) = { let g = inner.read(); (pick(&g.segments, &g.alive), g.segments.clone(), g.alive.clone()) };
        match job {
            None => break,
            Some(Merge(i)) => { let m = merge(&segs[i], &segs[i + 1], &alive);
                                inner.write().segments.splice(i..=i + 1, [m]); }
            Some(Purge(i)) => { let m = merge(&segs[i], &Segment::empty(), &alive);
                                // replace segment i, or remove it if nothing survived
                              }
        }
    }
    compacting.store(false);
}
```

**Merge policy** (`pick`), checked after every step:

1. **Purge**: a segment with fewer than half of its chunk ids alive is rewritten alone.
2. **Merge**: the two newest segments merge while the newest has at least half as many
   postings as the one before it, or while there are more than 16 segments.

Rule 2 works like carrying in a binary counter. Segment sizes stay roughly geometric, so
there are O(log n) segments and each posting is copied O(log n) times over its life.

**Merging two segments** is a two-pointer walk over both sorted key arrays. For each key,
append the older segment's live ids, then the newer one's (3.5 guarantees the result is
sorted), and drop keys that end up empty:

```rust
fn merge(older, newer, alive) -> Segment {
    let mut out = Segment { offs: vec![0], .. };
    let (mut i, mut j) = (0, 0);
    while i < older.keys.len() || j < newer.keys.len() {
        let key = min(older.keys.get(i), newer.keys.get(j));
        let before = out.posts.len();
        if older.keys.get(i) == Some(key) { out.posts.extend(older.list(i).filter(alive)); i += 1; }
        if newer.keys.get(j) == Some(key) { out.posts.extend(newer.list(j).filter(alive)); j += 1; }
        if out.posts.len() > before { out.keys.push(key); out.offs.push(out.posts.len()); }
    }
    out.ids = older.ids.chain(newer.ids).filter(alive).collect();
    out
}
```

**Why not one base segment.** The first version merged the delta into a single base every
time, rewriting all 18 million postings: about 120 ms of CPU per compaction at this size,
eleven times during one benchmark run, with two full copies of the index in memory during
each merge. With tiered merging the last compaction of a run took 3 ms. (A 377 ms outlier
seen at the time looked like compaction but turned out to be pitfall 1 in section 14.)

**Alive snapshots.** A merge filters with the `alive` bitmap as it was when the merge
started. A version killed during the merge stays in the merged lists until a later
compaction, and searches still skip it, so a stale snapshot is harmless. Ids are never
reused, so nothing dead can come back.

## 7. Read path: compiling a query

`Query::new(pattern, fixed, path_filter, limit)` produces the verifying regex and the
trigram plan from a **single parse**, so the two can never disagree.

### 7.1 Options

- **Smart case**: case-insensitive unless the pattern has an uppercase letter outside an
  escape (`\D`, `\W` do not count).
- **Fixed** (`-F`): the pattern is escaped first (`regex_syntax::escape`).
- **Multi-line mode on**, so `^` and `$` match at line boundaries, as in grep.
- **Path filter**: a separate regex on the relative path, also smart case.

### 7.2 One-line rewrite (grep semantics)

After parsing to a syntax tree (`regex-syntax` HIR), `one_line()` rebuilds it with `\n`
removed from every character class, including `\s`, `[^a]` and `(?s).`. A pattern with
a literal `\n` is rejected with an error. The verifying regex is then built from the
rewritten tree (`regex-automata` `meta::Regex::build_from_hir`).

This is what makes chunk-level postings exact: a match can never span lines, so it lies
inside one line, so inside one chunk, so that chunk contains every trigram of the match.

### 7.3 The planner: regex to trigram query

```rust
enum Plan { All, Grams(Vec<u32> /* sorted, distinct */), And(Vec<Plan>), Or(Vec<Plan>) }
```

`from_hir()` walks the tree:

| Node | Plan |
|---|---|
| Literal | `Grams(trigrams of its bytes)`; `All` if shorter than 3 bytes |
| Concatenation | Adjacent *fixed* pieces are joined into one run first (so `in` + `[Vv]` + `oice` gives `invoice` and its cross-boundary trigrams); each run becomes `Grams`; other children are planned recursively; all of it is ANDed |
| Alternation | `Or` of the children |
| Repetition, min ≥ 1 | the child's plan (at least one copy must appear) |
| Repetition, min 0 | `All` |
| Capture group | the child's plan |
| Empty, `^`, `$`, `\b` | `All` |

A piece is **fixed** (`fixed_bytes`) when it matches one string up to ASCII case:

- a literal;
- a class whose members, at most 4, all fold to the same ASCII byte. That covers
  `[Kk\u{212A}]`, which is what `(?i)k` produces, and `[Ss\u{17F}]`;
- a concatenation of fixed pieces;
- an exact repetition `x{n}` with n ≤ 16.

Other classes (`\d`, `[a-z]`, `(?i)ü`, which is `[Üü]`) break the run.

`simplify()` then flattens nested ANDs and ORs, drops `All` from ANDs, merges all `Grams`
inside one AND into a single sorted set, and turns an OR containing `All` into `All`.

Examples (all checked by unit tests):

| Pattern | Case | Plan |
|---|---|---|
| `invoice` | insensitive | Grams(inv nvo voi oic ice) |
| `INV-2024-\d+` | sensitive | Grams(trigrams of `inv-2024-`) |
| `(acme\|globex) corp` | insensitive | And(Grams(` corp`), Or(Grams(acme), Grams(globex))) |
| `ab.*cd` | insensitive | All |
| `a+bcd` | insensitive | Grams(bcd) |
| `(foo)?barbaz` | insensitive | Grams(barbaz) |
| `x{3}yz` | insensitive | Grams(xxxyz) |
| `kiosks` | insensitive | Grams(kiosks): Kelvin sign and long s still fold |
| `müller` | insensitive | Grams(ller): `[Üü]` breaks the run |

**The correctness rule:** a plan may be weaker than necessary (`All` is always safe), but
it must never exclude a chunk the regex can match. Every `Grams` set comes from a string
that every match must contain, and every match lies inside one chunk (7.2), so every
matching chunk contains the whole set. Non-positional trigrams give false candidates,
never false negatives; the verifier removes the false candidates.

## 8. Read path: evaluating and verifying

### 8.1 Evaluating the plan (under the read lock)

```rust
fn eval(plan, layer) -> Vec<u32> {           // sorted chunk ids in this layer
    match plan {
        All => layer.ids().to_vec(),
        Grams(gs) => {
            let mut lists: Vec<&[u32]> = gs.iter().map(|g| layer.get(g)).collect();
            lists.sort_by_key(|l| l.len());  // start from the rarest trigram
            let mut acc = lists[0].to_vec();
            for l in &lists[1..] { if acc.is_empty() { break } acc = intersect(&acc, l); }
            acc
        }
        And(ps) => intersect the children in order, stopping when empty,
        Or(ps)  => union of the children,
    }
}
```

`intersect(a, b)`: if one list is more than 16 times shorter, binary-search each of its
ids in the remaining part of the longer one (galloping); otherwise a linear merge.
`union` is a linear merge that drops duplicates.

`search()` evaluates the plan on each segment (oldest first), the frozen delta, then the
delta, and concatenates the results, which by 3.5 is already sorted. It then groups chunk
ids by document in one pass (chunk ids of one version are consecutive), skipping dead
versions, and collects `(Arc<Doc>, local chunk indexes)`. Then **the lock is released**.

### 8.2 Verifying (no lock)

```rust
candidates.sort_by(path);
for (doc, chunks) in candidates {
    if path filter set and does not match doc.path { continue }
    for c in chunks {
        let (base, text) = doc.chunk(c);
        for m in regex.find_iter(text) {
            let offset = base + m.start();
            let line = doc.line_of(offset);       // binary search in line_starts
            if line == last_line { continue }     // one hit per line
            // stop at the overall limit (default 50) and 5 lines per file,
            // and set `truncated` when anything was cut
            hits.push(Hit { path, at: doc.locate(line, offset), text: snippet(line, offset) });
        }
    }
}
```

Because the verifier runs on `Arc<Doc>` clones after the lock is released, a slow regex
never delays an update, and an update that replaces a file mid-search cannot pull its
text away from the search.

The snippet is about 160 bytes of the line around the match (cut on char boundaries,
`…` marking cuts), with tabs shown as ` | ` so cells are readable.

The reply also reports `candidates` (files the plan could not rule out), `chunks`
(scanned), `files`, `docs` and `took_us`.

## 9. Change detection

### 9.1 Events

`notify` gives inotify on Linux (the guest) and FSEvents on macOS. The watcher subscribes
to create, remove, data modification, rename and close-after-write. Each event is stamped
with the time it was reported, in the notify callback, before it enters the channel.

**Start-up order matters**: start watching *first*, then scan and build. A change during
the scan then queues an event and is not lost. The scan runs in bulk mode (no compaction),
extracting files in parallel with one thread per CPU, then compacts once into the first
segment, then the worker thread starts consuming events.

### 9.2 What each event does

| Event | Indexed | Counts as a write |
|---|---|---|
| Close after write (`IN_CLOSE_WRITE`) | now | yes |
| Rename, From or To | now | no |
| Rename, Both | **ignored** (repeats From and To) | |
| Remove | now | no |
| Folder created or moved in | now (walk it) | no |
| File created, data modified | after 30 ms with no further event | modified: yes |
| Queue overflow | full rescan | |

Excel and LibreOffice save by writing a temporary file and renaming it over the original,
so a save arrives as a rename into place and is indexed immediately. Temporary and lock
files are ignored by name (9.5).

### 9.3 The worker loop

```rust
pending: HashMap<Path, Pending { due: Instant, newest: Instant, wrote: bool }>

loop {
    wait for a message until the earliest `due`;
    drain up to 10,000 queued messages, so a burst for one file collapses;
    for each event, for each path:
        entry.due = if final { now } else { now + 30 ms };   // later events push it back
        entry.newest = max(entry.newest, event time);
        entry.wrote |= event is a write;
    for each path whose due time has passed:
        if read_at[path] >= newest { skip }    // already read after this change
        read_at[path] = now;
        update(path, wrote);
}

fn update(path, wrote) {
    match lstat(path) {
        not found => index.remove_tree(path),
        directory => walk it and index every file,
        file => {
            let s = (inode, size, mtime_ns, ctime_ns);
            if !wrote && stamps[path] == s { return }   // a repeat event, nothing new
            if index_one(path).is_ok() { stamps[path] = s }
        }
    }
}
```

There are three guards against parsing the same version twice. A rename produces several
events, some of which arrive just after work on the first has started:

1. Drop notify's `Rename(Both)`, which repeats `From` and `To`.
2. Skip a path that was read after its newest event (`read_at`).
3. Without a write event, skip a file whose inode, size, mtime and ctime are unchanged.
   A write event always reindexes, because a fast rewrite can keep size and mtime.

Guard 3 alone is not enough on an rclone mount, because rclone changes a file's
attributes after the upload finishes. Guard 1 is what fixed it there.

### 9.4 Rescan

`rescan` walks the tree, compares each file's size and mtime with the indexed version,
indexes what differs (in parallel), and removes indexed paths that no longer exist. It is
also what the first build uses. It runs on the worker thread, so it never races with
event handling.

### 9.5 Ignored names

Any path component that starts with `.` or `~$`, ends with `~`, or ends with `.tmp`,
`.swp`, `.part`, `.partial` or `.crdownload`. That covers Excel owner files (`~$book.xlsx`),
LibreOffice locks (`.~lock.book.xlsx#`), rclone partial uploads and hidden directories.
Symlinks are not followed.

### 9.6 What events cannot see

inotify only reports changes made through the guest's own kernel: the workload, `nap exec`,
and writes through the rclone mount from inside the guest. It reports nothing for:

- **Edits made on the remote** (S3, WebDAV, SFTP). rclone cannot poll these backends for
  changes; it logs that poll-interval is not supported. S3 event notifications usually
  arrive within seconds, sometimes a minute or more. With `nap mount --cache`, rclone
  also hides new remote files until its listing cache expires. The flow is
  `nap refresh` (rclone `vfs/forget`) then `rescan`: 90 ms for 1,244 files with a local
  backend in the benchmark; listing a real bucket takes longer.
- **Host-side edits on a live virtio-fs share.** The guest gets no inotify events for
  them. (Today `nap mount` clones a host folder, so it never changes underneath the guest.)
  A live share would need FSEvents on the host forwarded over vsock.

## 10. Concurrency

| Thread | Does | Lock use |
|---|---|---|
| notify | reads kernel events, stamps them, sends to the channel | none |
| worker (one) | debounce, extract, trigrams, upsert, rescans | write lock only inside `upsert` and `remove_tree` |
| compaction (on demand, nice 19) | freeze, convert, merge | write lock only for O(1) swaps |
| scan workers (during scans) | parallel extraction | `upsert` |
| socket connections (one each) | search, stats | read lock for planning and grouping only |

One `RwLock<Inner>` guards everything. Write sections are short: 0.25 ms for an invoice,
5 to 8 ms for the largest workbooks, O(1) for compaction swaps. Read sections cover plan
evaluation and grouping, typically well under a millisecond; regex verification happens
outside the lock on `Arc<Doc>` clones.

Only `compact()` changes `segments`, and only one runs at a time, so it can read the
segment list, merge without the lock, and splice the result back by index.

One worker thread means a burst of large files is processed one after another. A second
extraction thread is a possible next step (15).

## 11. Interface

**CLI** (`main.rs`):

```
catnap-index serve ROOT --socket PATH [--debounce-ms N] [--threads N]
catnap-index search --socket PATH [-F] [--path REGEX] [--limit N] [--json] PATTERN
catnap-index stats --socket PATH
catnap-index rescan --socket PATH
catnap-index once ROOT [-F] [--path REGEX] [--limit N] PATTERN
```

**Socket protocol** (`server.rs`): JSON lines on a Unix socket, one request line and one
reply line, the same framing as the catnap agent.

```json
{"op":"search","q":"INV-2024-\\d+","limit":20,"path":"\\.xlsx$"}
{"op":"search","q":"Acme Corp","fixed":true}
{"op":"stats"}
{"op":"rescan"}
```

A search reply has this shape (values made up for illustration):

```json
{"status":"ok","hits":[{"path":"ledgers/ledger-001.xlsx","at":"'Q1 2025'!B2540",
  "text":"INV-2024-01337 | Granitehaven LLC | billing@granitehaven.example | …"}],
 "files":1,"candidates":12,"chunks":14,"docs":1242,"truncated":false,"took_us":410}
```

Errors are `{"status":"error","message":"..."}`.

## 12. Memory

| Item | Cost |
|---|---|
| Extracted text | its size (kept for verification) |
| Postings | 4 bytes per (trigram, chunk) pair |
| Segment keys and offsets | 8 bytes per distinct trigram per segment |
| `line_starts` | 4 bytes per line |
| `chunk_doc` | 4 bytes per chunk id ever issued |
| `alive` | 1 bit per chunk id ever issued |
| `docs` | 8 bytes per version ever indexed |
| Delta | about 48 bytes per distinct trigram plus 4 per posting |
| Collector | 2 MiB per thread |

Per file in the benchmark corpus:

| File | Extracted text | Chunks | Postings | Distinct trigrams |
|---|---|---|---|---|
| Invoice xlsx, 18 KiB | 23.6 KB | 4 | 4,450 | 2,267 |
| Ledger xlsx, 675 KiB | 1.26 MB | 155 | 256,595 | 3,000 |
| Export xlsx, 3.3 MiB | 6.3 MB | 766 | 1,281,066 | 3,009 |

Whole corpus: 88 MiB of text, 12,602 chunks, 18.4 million postings (about 1,450 per
8 KiB chunk), 70 MiB of posting lists. So roughly 1.8x the extracted text in total,
which matters in a 512 MiB guest (15).

`chunk_doc`, `alive` and `docs` grow with every saved version and are never compacted:
8 bytes per version plus just over 4 bytes per chunk. Small, but unbounded; a periodic
renumbering would fix it (15).

## 13. Benchmark

`examples/bench.rs`. The crate's default target is the guest's, so name the host target
when running it. On a Mac:

```sh
cargo run --release --target aarch64-apple-darwin --example bench -- --root /tmp/bench --gen
```

**Setup**: Intel Xeon 2.3 GHz, everything pinned to one CPU (`taskset -c 0`) to mimic a
default 1-vCPU guest. Run on local disk and through a real rclone FUSE mount with catnap's
`--cache` settings (full VFS cache, write-back 0s, 1 h listings), rclone on the same CPU.

**Corpus** (`--gen`): 1,000 invoices (200 rows × 8 columns, 18 KiB), 40 ledgers
(2 sheets × 5,000 rows × 10 columns, 675 KiB), 2 exports (50,000 rows × 10 columns,
3.3 MiB), 100 CSVs (1,000 rows), 100 Markdown notes. 1,242 files, 88 MiB of text.
Generated with `rust_xlsxwriter` and a fixed-seed PRNG. The vocabulary is small (about
3,700 distinct trigrams in the whole corpus), which is harsh on common-word queries.

**Method**:

- Each update round writes a new version of a file with a unique token in a random cell,
  saving the way Excel does (temp file, then rename). The clock starts *just before* the
  rename and stops when a search returns the token, polling every 0.5 ms. Before saving,
  the token must not already be found. When a round rewrites the same file as the round
  before, the earlier token must be gone.
- 20 rounds per size (6 for the exports), plus CSV rewrites, Markdown appends and deletes.
- Searches: 6 queries × 30 runs with the index, compared with the same query planned as
  `All` (every chunk scanned) and with `grep -rlF`.

**Results through the rclone mount** (p50 / p95):

| Change | Latency |
|---|---|
| Invoice xlsx saved | 4.6 / 6.3 ms |
| Ledger xlsx saved | 67 / 84 ms |
| Export xlsx saved | 322 / 353 ms |
| CSV rewritten | 3.7 / 4.5 ms |
| Markdown appended | 3.0 / 4.5 ms |
| File deleted | 1.1 / 1.3 ms |

On local disk: 1.8, 62, 318, 0.5, 0.6 and 0.0 ms at p50.

| Search | Files | Indexed | All chunks |
|---|---|---|---|
| `INV-2023-00042` (literal) | 1 | 0.40 ms | 13 ms |
| `INV-2024-0\d{3}7` | 25 | 0.42 ms | 0.4 ms |
| `ledger-01\d\.xlsx` (name) | 10 | 0.01 ms | 15 ms |
| `disputed refund` (0 hits) | 0 | 18 ms | 21 ms |
| `grep -rlF Overdue` | 100, 0 of them xlsx | 704 ms | |
| index, `Overdue` | 1,142, 1,042 of them xlsx | 5.5 ms | |

First build: 4.1 s on disk, 5.5 s through the mount.

## 14. Pitfalls we hit

The first six produced wrong numbers or real slowdowns before they were fixed; the last
is a correctness trap caught during design.

1. **One rename, three events.** notify reports a rename as From, To and Both. Both could
   arrive just after the worker had started parsing, and a 3.3 MiB workbook was parsed
   twice. The next edit, even a tiny CSV, then waited about 300 ms behind the redundant
   parse. Fix: drop Both, plus the guards in 9.3.
2. **Stat stamps are not stable on FUSE.** On the rclone mount the "same inode, size,
   mtime and ctime" check did not catch that duplicate, most likely because rclone updates
   a file's attributes after the upload finishes. Dropping Both did.
3. **Full merges.** Merging everything into one base rewrote the whole index on every
   compaction (6, "Why not one base segment").
4. **Sorting twice.** An early version sorted each chunk's trigrams, then sorted all pairs
   again with a comparison sort: 87 ms for the large workbook. One radix sort over all
   pairs, with no per-chunk sort, brought it to 41 to 58 ms across runs.
5. **Timing from the wrong moment.** With one CPU, the indexer often finished before the
   benchmark thread even returned from `rename()`, so a timer started after the call
   reported 0.1 ms. Start the clock before the save call.
6. **Tokens left over from an earlier run.** Reusing a corpus with deterministic tokens
   made some updates look instant, because the token was already indexed. Make tokens
   unique per run and assert they are absent before saving.
7. **Regex matches across lines.** `\s` matches `\n`, so `foo\s+bar` could match across
   two lines and therefore across two chunks, which chunk-level postings cannot represent.
   Fix: the one-line rewrite (7.2), which is also what grep does.

## 15. Limits and next steps

- **Large single sheets exceed 200 ms** on this CPU (about 320 ms for 50,000 rows), almost
  all of it xlsx parsing. Options: skip sheets whose zip entry CRC did not change (each
  sheet is its own XML file inside the xlsx), parse sheets in parallel when the guest has
  more vCPUs, or read xlsx with calamine's streaming `Xlsx::worksheet_cells_reader`,
  whose cells borrow the shared strings instead of building a full `Range` of copies.
- **Positional trigrams**, as Zoekt does, would filter common-word phrases like
  `disputed refund` exactly, for roughly 2 to 3 times the index memory.
- **Memory**: delta-varint or Roaring-compressed postings, compressed stored text, and
  segments written to disk and mmap'd (the CSR layout is already the on-disk shape).
- **Persistence**: write segments and a document table on compaction, so a restart loads
  instead of re-parsing everything.
- **Renumbering**: periodically rebuild with dense ids, so `chunk_doc`, `alive` and `docs`
  stop growing with every saved version.
- **A second extraction thread** for bursts of large files.
- **docx and pdf** (docx is zipped XML like xlsx; pdf needs a text extractor).
- **catnap integration**: `nap mount --index` starts the indexer through the agent,
  `nap search VM [--in /data] PATTERN` proxies `{"op":"search"}`, and `nap refresh` runs
  a rescan.

## 16. Rebuilding it: order of work and tests

Build it in this order; each step is testable before the next exists. The crate has unit
tests for everything listed here except the workbook round trip in step 2 and the watcher
in step 10, which the benchmark covers.

1. **Trigram collector** (3.3). Test: distinct folded trigrams; reuse clears old bits;
   newline windows skipped; Kelvin sign folds to `k`.
2. **Extraction** (4). Test: column names (`A`, `Z`, `AA`, `AB`, `ZZ`, `AAA`); a small
   workbook's rows, dates and cell positions.
3. **Doc and chunks** (3.1, 3.2). Test: joining every chunk with `\n` reproduces the text
   exactly, for a 3,000-line file that spans more than 10 chunks.
4. **Delta-only index with search** (5, 8): no segments yet. Test: updates replace
   versions; deletes and directory removal; file names are hits on line 0.
5. **Planner and one-line rewrite** (7). Test the table in 7.3, plus: `foo\s+bar` does
   not match across a newline, `(?s)a.b` does not match `a\nb`, a literal `\n` is
   rejected, and `^paid$` matches a whole line in the middle of a text.
6. **Segments and compaction** (6). Test: forty rounds of updates over seven files with a
   compaction after each; only the latest version of each file is found, and the segment
   count stays at 8 or fewer.
7. **Radix sort** (5). Test: equal to `sort_unstable` on 20,000 random pairs.
8. **Set operations** (8.1). Test: intersection both ways (merge and galloping), union.
9. **Snippets**. Test: cutting inside a multi-byte character stays on a char boundary.
10. **Watcher** (9). Test by hand with the benchmark: editor-style saves, in-place writes,
    deletes, directory moves, and duplicate events.
11. **Server and CLI** (11).
12. **Benchmark** (13), on one CPU, through a real FUSE mount, with the timing rules
    from 14.

## 17. Constants

| Name | Value | Where |
|---|---|---|
| Chunk size | 8 KiB (new chunk at the first line ≥ 8,192 bytes on) | `index.rs` `CHUNK_BYTES` |
| Debounce for unfinished writes | 30 ms | `watch.rs` `Options` |
| Messages drained per wake | 10,000 | `watch.rs` `run` |
| Compaction trigger | 256 versions or 2,000,000 postings in the delta | `index.rs` `Limits` |
| Merge rule | newest ≥ ½ of previous, or more than 16 segments | `index.rs` `pick` |
| Purge rule | under ½ of a segment's chunks alive | `index.rs` `pick` |
| Galloping threshold | one list over 16× longer | `index.rs` `intersect` |
| Radix sort threshold | 4,096 pairs | `index.rs` `sort_by_gram` |
| Max class size treated as one byte | 4 members | `plan.rs` `class_byte` |
| Max exact repeat expanded | `x{16}` | `plan.rs` `fixed_bytes` |
| Max file size for content | 64 MiB | `extract.rs` |
| Max extracted text | 256 MiB | `extract.rs` |
| Binary sniff | NUL byte in the first 8 KiB | `extract.rs` |
| Search limits | 50 hits, 5 lines per file | `index.rs` `Query` |
| Snippet width | about 160 bytes | `index.rs` `snippet` |
| Compaction thread priority | nice 19 | `index.rs` `lower_priority` |
| Timing log | last 4,096 updates | `watch.rs` `index_one` |
