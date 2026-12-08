use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::fs::{self, Metadata};
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
#[cfg(not(unix))]
use std::time::SystemTime;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use notify::event::{AccessKind, AccessMode, CreateKind, ModifyKind, RenameMode};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher as _};

use crate::{Collector, Doc, Extracted, Index, Kind, PreparedDoc, extract};

const DRAIN_LIMIT: usize = 10_000;
const TIMING_LIMIT: usize = 4_096;

static UPDATE_TIMINGS: Mutex<VecDeque<u64>> = Mutex::new(VecDeque::new());

#[derive(Clone, Debug)]
pub struct Options {
    pub debounce: Duration,
    pub threads: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            debounce: Duration::from_millis(30),
            threads: thread_count(0),
        }
    }
}

/// Reconcile the index with `root`, indexing changed files in parallel.
///
/// A zero thread count selects the available parallelism. The caller controls
/// bulk mode and compaction so this function can be used for both one-shot
/// scans and watcher rescans.
pub fn rescan(root: &Path, index: &Index, threads: usize) -> Result<()> {
    scan(root, index, threads, None)
}

#[derive(Clone)]
pub struct Watcher {
    sender: mpsc::Sender<Message>,
    // A mutex makes the keep-alive handle Sync even on backends whose concrete
    // watcher is only Send. It is never accessed after start-up.
    _notify: Arc<Mutex<RecommendedWatcher>>,
}

impl Watcher {
    pub fn start(root: PathBuf, index: Index, options: Options) -> Result<Self> {
        // Canonical paths are important on FSEvents, which may report absolute
        // canonical paths even when given a relative watch root.
        let root = root
            .canonicalize()
            .with_context(|| format!("canonicalize {}", root.display()))?;

        let (sender, receiver) = mpsc::channel();
        let callback_sender = sender.clone();
        let mut notify = notify::recommended_watcher(move |event| {
            // Stamp in the callback: queueing and a large initial scan must not
            // make an old event look newer than work already completed.
            let at = Instant::now();
            let _ = callback_sender.send(Message::Event { event, at });
        })
        .context("create filesystem watcher")?;

        // Subscribe before looking at any files. Changes made during the first
        // scan therefore remain queued for the worker below.
        notify
            .watch(&root, RecursiveMode::Recursive)
            .with_context(|| format!("watch {}", root.display()))?;

        let mut stamps = HashMap::new();
        run_rescan(&root, &index, options.threads, &mut stamps).context("initial index scan")?;

        let worker_index = index.clone();
        let worker_root = root.clone();
        thread::Builder::new()
            .name("catnap-index-watch".into())
            .spawn(move || {
                Worker::new(worker_root, worker_index, options, stamps).run(receiver);
            })
            .context("spawn index watcher worker")?;

        Ok(Self {
            sender,
            _notify: Arc::new(Mutex::new(notify)),
        })
    }

    /// Run a rescan on the event worker and wait for it to finish.
    pub fn rescan(&self) -> Result<()> {
        let (done, wait) = mpsc::channel();
        self.sender
            .send(Message::Rescan { done })
            .map_err(|_| anyhow::anyhow!("index watcher worker has stopped"))?;
        wait.recv()
            .map_err(|_| anyhow::anyhow!("index watcher worker stopped during rescan"))?
    }
}

fn run_rescan(
    root: &Path,
    index: &Index,
    threads: usize,
    stamps: &mut HashMap<String, Stamp>,
) -> Result<()> {
    index.set_bulk(true);
    let result = scan(root, index, threads, Some(stamps));
    // Always leave bulk mode, including after a walk error. Compacting what was
    // successfully scanned also leaves a useful index if a caller retains it.
    index.set_bulk(false);
    index.compact();
    index.wait_for_compaction();
    result
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Stamp {
    inode: u64,
    size: u64,
    mtime_ns: i128,
    ctime_ns: i128,
}

#[cfg(unix)]
impl Stamp {
    fn new(metadata: &Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;

        Self {
            inode: metadata.ino(),
            size: metadata.len(),
            mtime_ns: i128::from(metadata.mtime()) * 1_000_000_000
                + i128::from(metadata.mtime_nsec()),
            ctime_ns: i128::from(metadata.ctime()) * 1_000_000_000
                + i128::from(metadata.ctime_nsec()),
        }
    }
}

#[cfg(not(unix))]
impl Stamp {
    fn new(metadata: &Metadata) -> Self {
        fn nanos(time: Result<SystemTime, std::io::Error>) -> i128 {
            time.ok()
                .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as i128)
                .unwrap_or(0)
        }

        Self {
            inode: 0,
            size: metadata.len(),
            mtime_ns: nanos(metadata.modified()),
            ctime_ns: 0,
        }
    }
}

struct ScanFile {
    absolute: PathBuf,
    relative: String,
    metadata: Metadata,
    stamp: Stamp,
}

struct Walk {
    files: Vec<ScanFile>,
    // An unreadable entry is not proof that its old indexed children vanished.
    incomplete: Vec<String>,
}

fn scan(
    root: &Path,
    index: &Index,
    threads: usize,
    stamps: Option<&mut HashMap<String, Stamp>>,
) -> Result<()> {
    let walk = walk_tree(root, root)?;
    let seen: HashSet<&str> = walk.files.iter().map(|f| f.relative.as_str()).collect();

    for old in index.paths() {
        if !seen.contains(old.as_str()) && !preserved_by_incomplete(&old, &walk.incomplete) {
            index.remove_tree(&old);
        }
    }

    let previous = stamps
        .as_ref()
        .map(|stamps| (*stamps).clone())
        .unwrap_or_default();
    let mut next_stamps = HashMap::new();
    let mut changed = Vec::new();

    for file in walk.files {
        let modified = file.metadata.modified().ok();
        let unchanged = index
            .doc_meta(&file.relative)
            .is_some_and(|(size, mtime)| size == file.metadata.len() && mtime == modified);
        if unchanged {
            next_stamps.insert(file.relative.clone(), file.stamp);
        } else {
            changed.push(file);
        }
    }

    let next = AtomicUsize::new(0);
    let worker_count = thread_count(threads).min(changed.len());
    let (send, receive) = mpsc::channel();

    if worker_count != 0 {
        thread::scope(|scope| {
            for _ in 0..worker_count {
                let send = send.clone();
                let next = &next;
                let changed = &changed;
                scope.spawn(move || {
                    // The two-MiB collector is deliberately per scan thread.
                    let mut collector = Collector::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(file) = changed.get(i) else { break };
                        let result = index_one(
                            &file.absolute,
                            &file.relative,
                            &file.metadata,
                            index,
                            &mut collector,
                        );
                        if send.send((i, result)).is_err() {
                            break;
                        }
                    }
                });
            }
            drop(send);

            for (i, result) in receive {
                let file = &changed[i];
                match result {
                    Ok(()) => {
                        next_stamps.insert(file.relative.clone(), file.stamp);
                    }
                    Err(error) => {
                        eprintln!("catnap-index: {}: {error:#}", file.absolute.display());
                        // Extraction errors retain an older version. Retain its
                        // stamp too, rather than claiming we read the new one.
                        if let Some(stamp) = previous.get(&file.relative) {
                            next_stamps.insert(file.relative.clone(), *stamp);
                        }
                    }
                }
            }
        });
    }

    if let Some(stamps) = stamps {
        *stamps = next_stamps;
    }
    Ok(())
}

fn index_one(
    absolute: &Path,
    relative: &str,
    metadata: &Metadata,
    index: &Index,
    collector: &mut Collector,
) -> Result<()> {
    let started = Instant::now();
    let extracted = match extract::extract(relative, absolute, metadata.len()) {
        Ok(extracted) => extracted,
        Err(error) if index.contains_path(relative) => {
            return Err(error).context("extract new version; retaining older indexed version");
        }
        Err(error) => {
            eprintln!(
                "catnap-index: {}: extraction failed ({error:#}); indexing name only",
                absolute.display()
            );
            Extracted {
                kind: Kind::NameOnly,
                text: relative.to_owned(),
                sheets: Vec::new(),
            }
        }
    };

    // Doc construction and trigram collection are intentionally outside the
    // index lock. PreparedDoc owns the sorted grams consumed by upsert.
    let doc = Doc::new(
        relative.to_owned(),
        metadata.len(),
        metadata.modified().ok(),
        extracted,
    )?;
    let prepared = PreparedDoc::new(doc, collector);
    index.upsert(prepared)?;

    let micros = started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
    let mut timings = UPDATE_TIMINGS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if timings.len() == TIMING_LIMIT {
        timings.pop_front();
    }
    timings.push_back(micros);
    Ok(())
}

fn walk_tree(root: &Path, start: &Path) -> Result<Walk> {
    let metadata = fs::symlink_metadata(start)
        .with_context(|| format!("stat scan root {}", start.display()))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        bail!("scan root {} is not a directory", start.display());
    }

    let mut files = Vec::new();
    let mut incomplete = Vec::new();
    let mut directories = vec![start.to_path_buf()];

    while let Some(directory) = directories.pop() {
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if directory == start => {
                return Err(error).with_context(|| format!("read {}", directory.display()));
            }
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => {
                eprintln!("catnap-index: {}: {error}", directory.display());
                if let Some(relative) = relative_path(root, &directory) {
                    incomplete.push(relative);
                } else {
                    incomplete.push(String::new());
                }
                continue;
            }
        };

        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    eprintln!("catnap-index: {}: {error}", directory.display());
                    if let Some(relative) = relative_path(root, &directory) {
                        incomplete.push(relative);
                    }
                    continue;
                }
            };
            if ignored_name(&entry.file_name()) {
                continue;
            }

            let absolute = entry.path();
            let Some(relative) = relative_path(root, &absolute) else {
                continue;
            };
            let metadata = match fs::symlink_metadata(&absolute) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == ErrorKind::NotFound => continue,
                Err(error) => {
                    eprintln!("catnap-index: {}: {error}", absolute.display());
                    incomplete.push(relative);
                    continue;
                }
            };
            let file_type = metadata.file_type();
            if file_type.is_symlink() {
                continue;
            }
            if metadata.is_dir() {
                directories.push(absolute);
            } else if metadata.is_file() {
                let stamp = Stamp::new(&metadata);
                files.push(ScanFile {
                    absolute,
                    relative,
                    metadata,
                    stamp,
                });
            }
        }
    }

    Ok(Walk { files, incomplete })
}

fn preserved_by_incomplete(path: &str, incomplete: &[String]) -> bool {
    incomplete.iter().any(|prefix| within_tree(path, prefix))
}

fn within_tree(path: &str, prefix: &str) -> bool {
    prefix.is_empty()
        || path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn relative_path(root: &Path, path: &Path) -> Option<String> {
    let relative = path.strip_prefix(root).ok()?;
    if relative.as_os_str().is_empty() {
        return Some(String::new());
    }
    if ignored_relative(relative) {
        return None;
    }
    relative.to_str().map(str::to_owned)
}

fn ignored_relative(path: &Path) -> bool {
    path.components().any(|component| match component {
        Component::Normal(name) => ignored_name(name),
        _ => false,
    })
}

fn ignored_name(name: &OsStr) -> bool {
    let name = name.to_string_lossy();
    name.starts_with('.')
        || name.starts_with("~$")
        || name.ends_with('~')
        || [".tmp", ".swp", ".part", ".partial", ".crdownload"]
            .iter()
            .any(|suffix| name.ends_with(suffix))
}

enum Message {
    Event {
        event: notify::Result<Event>,
        at: Instant,
    },
    Rescan {
        done: mpsc::Sender<Result<()>>,
    },
}

struct Pending {
    relative: String,
    due: Instant,
    newest: Instant,
    wrote: bool,
}

struct Worker {
    root: PathBuf,
    index: Index,
    options: Options,
    pending: HashMap<PathBuf, Pending>,
    read_at: HashMap<PathBuf, Instant>,
    stamps: HashMap<String, Stamp>,
    collector: Collector,
}

impl Worker {
    fn new(root: PathBuf, index: Index, options: Options, stamps: HashMap<String, Stamp>) -> Self {
        Self {
            root,
            index,
            options,
            pending: HashMap::new(),
            read_at: HashMap::new(),
            stamps,
            collector: Collector::new(),
        }
    }

    fn run(mut self, receiver: mpsc::Receiver<Message>) {
        loop {
            let first = match self.earliest_due() {
                Some(due) => {
                    match receiver.recv_timeout(due.saturating_duration_since(Instant::now())) {
                        Ok(message) => Some(message),
                        Err(mpsc::RecvTimeoutError::Timeout) => None,
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
                None => match receiver.recv() {
                    Ok(message) => Some(message),
                    Err(_) => break,
                },
            };

            if let Some(first) = first {
                self.handle(first);
                // One receive plus at most 9,999 more messages: a large burst
                // is coalesced without starving updates already due.
                for _ in 1..DRAIN_LIMIT {
                    match receiver.try_recv() {
                        Ok(message) => self.handle(message),
                        Err(mpsc::TryRecvError::Empty) => break,
                        Err(mpsc::TryRecvError::Disconnected) => {
                            self.process_due();
                            return;
                        }
                    }
                }
            }
            self.process_due();
        }
    }

    fn earliest_due(&self) -> Option<Instant> {
        self.pending.values().map(|pending| pending.due).min()
    }

    fn handle(&mut self, message: Message) {
        match message {
            Message::Rescan { done } => {
                let result = run_rescan(
                    &self.root,
                    &self.index,
                    self.options.threads,
                    &mut self.stamps,
                );
                let _ = done.send(result);
            }
            Message::Event {
                event: Err(error), ..
            } => {
                // A backend error can mean missed events. Keep the worker alive
                // and reconcile instead of guessing which paths were affected.
                eprintln!("catnap-index: filesystem notification: {error}");
                if let Err(error) = run_rescan(
                    &self.root,
                    &self.index,
                    self.options.threads,
                    &mut self.stamps,
                ) {
                    eprintln!("catnap-index: rescan after notification error: {error:#}");
                }
            }
            Message::Event {
                event: Ok(event),
                at,
                ..
            } => self.event(event, at),
        }
    }

    fn event(&mut self, event: Event, at: Instant) {
        if event.need_rescan() {
            if let Err(error) = run_rescan(
                &self.root,
                &self.index,
                self.options.threads,
                &mut self.stamps,
            ) {
                eprintln!("catnap-index: overflow rescan: {error:#}");
            }
            return;
        }

        let (immediate, wrote, relevant) = match event.kind {
            EventKind::Access(AccessKind::Close(AccessMode::Write)) => (true, true, true),
            EventKind::Modify(ModifyKind::Name(RenameMode::Both)) => {
                // inotify already emitted From and To. Processing Both as well
                // can parse a large workbook a second time.
                return;
            }
            EventKind::Modify(ModifyKind::Name(_)) | EventKind::Remove(_) => (true, false, true),
            EventKind::Create(CreateKind::Folder) => (true, false, true),
            EventKind::Create(_) => (false, false, true),
            EventKind::Modify(ModifyKind::Data(_)) => (false, true, true),
            EventKind::Modify(_) | EventKind::Any => (false, false, true),
            EventKind::Access(_) | EventKind::Other => (false, false, false),
        };
        if !relevant {
            return;
        }

        let now = Instant::now();
        let due = if immediate {
            now
        } else {
            now + self.options.debounce
        };
        for absolute in event.paths {
            let Some(relative) = relative_path(&self.root, &absolute) else {
                continue;
            };
            let pending = self.pending.entry(absolute).or_insert_with(|| Pending {
                relative: relative.clone(),
                due,
                newest: at,
                wrote: false,
            });
            pending.relative = relative;
            pending.due = due;
            pending.newest = pending.newest.max(at);
            pending.wrote |= wrote;
        }
    }

    fn process_due(&mut self) {
        let now = Instant::now();
        let due: Vec<PathBuf> = self
            .pending
            .iter()
            .filter(|(_, pending)| pending.due <= now)
            .map(|(path, _)| path.clone())
            .collect();

        for absolute in due {
            let Some(pending) = self.pending.remove(&absolute) else {
                continue;
            };
            if self
                .read_at
                .get(&absolute)
                .is_some_and(|read| *read >= pending.newest)
            {
                continue;
            }
            // Set this before doing I/O. An event reported during extraction is
            // newer and will not be incorrectly suppressed when it is drained.
            self.read_at.insert(absolute.clone(), Instant::now());
            if let Err(error) = self.update(&absolute, &pending.relative, pending.wrote) {
                eprintln!("catnap-index: {}: {error:#}", absolute.display());
            }
        }
    }

    fn update(&mut self, absolute: &Path, relative: &str, wrote: bool) -> Result<()> {
        let metadata = match fs::symlink_metadata(absolute) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                self.remove(relative);
                return Ok(());
            }
            Err(error) => {
                return Err(error).with_context(|| format!("stat {}", absolute.display()));
            }
        };

        if metadata.is_dir() && !metadata.file_type().is_symlink() {
            return self.update_directory(absolute, relative);
        }
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            // A symlink or special file replacing an indexed regular file must
            // tombstone that file rather than leaving its old text searchable.
            self.remove(relative);
            return Ok(());
        }

        let stamp = Stamp::new(&metadata);
        if !wrote && self.stamps.get(relative) == Some(&stamp) {
            return Ok(());
        }
        match index_one(
            absolute,
            relative,
            &metadata,
            &self.index,
            &mut self.collector,
        ) {
            Ok(()) => {
                self.stamps.insert(relative.to_owned(), stamp);
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    fn update_directory(&mut self, absolute: &Path, relative: &str) -> Result<()> {
        let walk = match walk_tree(&self.root, absolute) {
            Ok(walk) => walk,
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == ErrorKind::NotFound) =>
            {
                self.remove(relative);
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let seen: HashSet<&str> = walk
            .files
            .iter()
            .map(|file| file.relative.as_str())
            .collect();
        for old in self.index.paths() {
            if within_tree(&old, relative)
                && !seen.contains(old.as_str())
                && !preserved_by_incomplete(&old, &walk.incomplete)
            {
                self.remove(&old);
            }
        }
        for file in walk.files {
            if self.stamps.get(&file.relative) == Some(&file.stamp) {
                continue;
            }
            match index_one(
                &file.absolute,
                &file.relative,
                &file.metadata,
                &self.index,
                &mut self.collector,
            ) {
                Ok(()) => {
                    self.stamps.insert(file.relative, file.stamp);
                }
                Err(error) => eprintln!("catnap-index: {}: {error:#}", file.absolute.display()),
            }
        }
        Ok(())
    }

    fn remove(&mut self, relative: &str) {
        self.index.remove_tree(relative);
        if relative.is_empty() {
            self.stamps.clear();
        } else {
            self.stamps.remove(relative);
            let prefix = format!("{relative}/");
            self.stamps.retain(|path, _| !path.starts_with(&prefix));
        }
    }
}

fn thread_count(requested: usize) -> usize {
    if requested != 0 {
        return requested;
    }
    thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignored_names_cover_editor_and_upload_files() {
        for name in [
            ".git",
            ".~lock.book.xlsx#",
            "~$book.xlsx",
            "notes.md~",
            "upload.tmp",
            "upload.part",
            "upload.partial",
            "upload.crdownload",
            "notes.swp",
        ] {
            assert!(ignored_name(OsStr::new(name)), "{name} should be ignored");
        }
        for name in ["notes.md", "book.xlsx", "upload.tmpx", "~notes", "partial"] {
            assert!(!ignored_name(OsStr::new(name)), "{name} should be indexed");
        }
    }

    #[test]
    fn any_ignored_component_hides_the_whole_tree() {
        assert!(ignored_relative(Path::new("visible/.git/config")));
        assert!(ignored_relative(Path::new("visible/cache~/file")));
        assert!(!ignored_relative(Path::new("visible/notes/file.md")));
    }

    #[test]
    fn tree_prefixes_do_not_confuse_sibling_names() {
        assert!(within_tree("dir/file", "dir"));
        assert!(within_tree("dir", "dir"));
        assert!(within_tree("anything", ""));
        assert!(!within_tree("directory/file", "dir"));
    }
}
