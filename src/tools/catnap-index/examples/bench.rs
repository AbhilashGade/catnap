//! Reproducible end-to-end benchmark for the live catnap index.
//!
//! Workbook creation is deliberately outside the measured update interval. An update is
//! timed from immediately before an atomic rename until a fixed-string search observes a
//! token that did not exist before the save. No CPU affinity or FUSE mount is configured.

use std::env;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{BufWriter, Write as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use catnap_index::watch::{Options, Watcher};
use catnap_index::{Index, Plan, Query, SearchReply};
use rust_xlsxwriter::Workbook;
use serde::Serialize;
use serde_json::Value;

const SEED: u64 = 0x4d59_5df4_d0f3_3173;
const INVOICES: usize = 1_000;
const LEDGERS: usize = 40;
const EXPORTS: usize = 2;
const CSVS: usize = 100;
const NOTES: usize = 100;
const FILES: usize = INVOICES + LEDGERS + EXPORTS + CSVS + NOTES;
const INVOICE_ROWS: u32 = 200;
const LEDGER_ROWS: u32 = 5_000;
const EXPORT_ROWS: u32 = 50_000;
const CSV_ROWS: u32 = 1_000;
const UPDATE_ROUNDS: usize = 20;
const EXPORT_UPDATE_ROUNDS: usize = 6;
const SEARCH_RUNS: usize = 30;
const SEARCH_LIMIT: usize = 5_000;
const POLL_INTERVAL: Duration = Duration::from_micros(500);
const UPDATE_TIMEOUT: Duration = Duration::from_secs(120);
const OVERDUE_FILES: usize = INVOICES + LEDGERS + EXPORTS + CSVS;
const OVERDUE_XLSX: usize = INVOICES + LEDGERS + EXPORTS;

const CUSTOMERS: &[&str] = &[
    "Acme Corp",
    "Globex Industries",
    "Granitehaven LLC",
    "Northwind Traders",
    "Blue River Partners",
    "Copperleaf Systems",
    "Summit Manufacturing",
    "Harborview Logistics",
    "Silverpine Retail",
    "Cedarworks Group",
    "Prairie Stone Ltd",
    "Juniper Labs",
];
const PRODUCTS: &[&str] = &[
    "granite countertop",
    "cedar beam",
    "copper fitting",
    "steel bracket",
    "walnut desk",
    "oak flooring",
    "quartz panel",
    "linen cabinet",
    "ceramic tile",
    "maple door",
    "slate roof",
    "birch shelving",
    // Keep the words common and their boundary trigrams present, but never generate the
    // exact phrase "disputed refund". This makes the zero-hit query verify real candidates.
    "disputed review",
    "refund adjustment",
];
const REGIONS: &[&str] = &[
    "Portland", "Seattle", "Denver", "Austin", "Boston", "Chicago", "Phoenix", "Atlanta",
];
const ACCOUNTS: &[&str] = &[
    "accounts receivable",
    "sales revenue",
    "inventory asset",
    "cost of goods",
    "shipping expense",
    "payroll clearing",
    "cash operating",
    "tax payable",
];
const NOTE_TOPICS: &[&str] = &[
    "delivery schedule",
    "quarterly planning",
    "warehouse inventory",
    "customer onboarding",
    "vendor review",
    "budget forecast",
    "quality checklist",
    "staffing plan",
];

struct Cli {
    root: PathBuf,
    generate: bool,
    threads: usize,
    json: Option<PathBuf>,
}

fn usage() {
    println!(
        "Usage: bench --root PATH [--gen] [--threads N] [--json PATH]\n\
         \n\
         --root PATH   Corpus directory (required)\n\
         --gen         Generate the fixed-seed corpus; PATH must be empty/nonexistent\n\
         --threads N   Initial-scan worker threads (default: 1)\n\
         --json PATH   Write all samples, summaries, stats, and metadata as JSON"
    );
}

fn next_value(args: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<OsString> {
    args.next()
        .with_context(|| format!("{flag} requires a value"))
}

fn parse_args() -> Result<Option<Cli>> {
    let mut args = env::args_os().skip(1);
    let mut root = None;
    let mut generate = false;
    let mut threads = 1;
    let mut json = None;
    while let Some(arg) = args.next() {
        if arg == "--help" || arg == "-h" {
            usage();
            return Ok(None);
        } else if arg == "--gen" {
            generate = true;
        } else if arg == "--root" {
            root = Some(PathBuf::from(next_value(&mut args, "--root")?));
        } else if arg == "--threads" {
            let value = next_value(&mut args, "--threads")?;
            let value = value
                .into_string()
                .map_err(|_| anyhow::anyhow!("--threads must be valid UTF-8"))?;
            threads = value
                .parse::<usize>()
                .with_context(|| format!("invalid --threads value {value:?}"))?;
            if threads == 0 {
                bail!("--threads must be at least 1");
            }
        } else if arg == "--json" {
            json = Some(PathBuf::from(next_value(&mut args, "--json")?));
        } else {
            bail!("unknown argument {:?}; use --help for usage", arg);
        }
    }
    let Some(root) = root else {
        bail!("--root PATH is required; use --help for usage");
    };
    Ok(Some(Cli {
        root,
        generate,
        threads,
        json,
    }))
}

/// SplitMix64: small, deterministic, and independent of any external RNG crate.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn pick<'a>(&mut self, values: &[&'a str]) -> &'a str {
        values[self.next_u64() as usize % values.len()]
    }

    fn below(&mut self, upper: u32) -> u32 {
        (self.next_u64() % u64::from(upper)) as u32
    }
}

#[derive(Clone, Copy)]
enum WorkbookKind {
    Invoice,
    Ledger,
    Export,
}

impl WorkbookKind {
    fn label(self) -> &'static str {
        match self {
            Self::Invoice => "Invoice xlsx saved",
            Self::Ledger => "Ledger xlsx saved",
            Self::Export => "Export xlsx saved",
        }
    }

    fn seed(self, index: usize) -> u64 {
        let tag = match self {
            Self::Invoice => 0x1000_0000_0000_0000,
            Self::Ledger => 0x2000_0000_0000_0000,
            Self::Export => 0x3000_0000_0000_0000,
        };
        SEED ^ tag ^ index as u64
    }

    fn rows(self) -> u32 {
        match self {
            Self::Invoice => INVOICE_ROWS,
            Self::Ledger => LEDGER_ROWS * 2,
            Self::Export => EXPORT_ROWS,
        }
    }
}

#[derive(Clone, Copy)]
struct TokenCell<'a> {
    sheet: usize,
    row: u32,
    col: u16,
    text: &'a str,
}

fn token_at<'a>(token: Option<TokenCell<'a>>, sheet: usize, row: u32, col: u16) -> Option<&'a str> {
    token.and_then(|cell| {
        (cell.sheet == sheet && cell.row == row && cell.col == col).then_some(cell.text)
    })
}

fn invoice_id(index: usize) -> String {
    if index == 42 {
        "INV-2023-00042".to_owned()
    } else if (100..125).contains(&index) {
        // Exactly 25 files match INV-2024-0\d{3}7, once in each file.
        format!("INV-2024-0{:03}7", index - 100)
    } else {
        // This also guarantees that INV-2023-00042 occurs in only one file.
        format!("INV-2023-{index:05}")
    }
}

fn write_invoice(path: &Path, index: usize, token: Option<TokenCell<'_>>) -> Result<()> {
    let mut rng = Rng::new(WorkbookKind::Invoice.seed(index));
    let id = invoice_id(index);
    let mut workbook = Workbook::new();
    {
        let sheet = workbook.add_worksheet();
        sheet.set_name("Invoice")?;
        let mut text = String::with_capacity(32);
        for row in 0..INVOICE_ROWS {
            if row == 0 {
                sheet.write_string(row, 0, &id)?;
            } else {
                text.clear();
                write!(text, "LINE-{index:04}-{row:04}")?;
                sheet.write_string(row, 0, &text)?;
            }
            sheet.write_string(row, 1, rng.pick(CUSTOMERS))?;
            sheet.write_string(row, 2, rng.pick(REGIONS))?;
            if let Some(value) = token_at(token, 0, row, 3) {
                sheet.write_string(row, 3, value)?;
            } else {
                sheet.write_string(row, 3, rng.pick(PRODUCTS))?;
            }
            let status = if row == 0 {
                "Overdue"
            } else {
                match rng.below(4) {
                    0 => "Paid",
                    1 => "Pending",
                    2 => "Approved",
                    _ => "Settled",
                }
            };
            sheet.write_string(row, 4, status)?;
            let quantity = 1 + rng.below(40);
            let unit_price = (100 + rng.below(250_000)) as f64 / 100.0;
            sheet.write_number(row, 5, f64::from(quantity))?;
            sheet.write_number(row, 6, unit_price)?;
            sheet.write_number(row, 7, f64::from(quantity) * unit_price)?;
        }
    }
    workbook
        .save(path)
        .with_context(|| format!("write invoice workbook {}", path.display()))?;
    Ok(())
}

fn write_ledger(path: &Path, index: usize, token: Option<TokenCell<'_>>) -> Result<()> {
    let mut rng = Rng::new(WorkbookKind::Ledger.seed(index));
    let mut workbook = Workbook::new();
    for sheet_index in 0..2 {
        let sheet = workbook.add_worksheet();
        sheet.set_name(if sheet_index == 0 {
            "Ledger A"
        } else {
            "Ledger B"
        })?;
        let mut text = String::with_capacity(40);
        for row in 0..LEDGER_ROWS {
            text.clear();
            write!(
                text,
                "INV-2022-{:06}",
                sheet_index * LEDGER_ROWS as usize + row as usize
            )?;
            sheet.write_string(row, 0, &text)?;
            text.clear();
            write!(
                text,
                "2024-{:02}-{:02}",
                1 + rng.below(12),
                1 + rng.below(28)
            )?;
            sheet.write_string(row, 1, &text)?;
            sheet.write_string(row, 2, rng.pick(CUSTOMERS))?;
            if let Some(value) = token_at(token, sheet_index, row, 3) {
                sheet.write_string(row, 3, value)?;
            } else {
                sheet.write_string(row, 3, rng.pick(PRODUCTS))?;
            }
            sheet.write_string(row, 4, rng.pick(ACCOUNTS))?;
            sheet.write_string(row, 5, rng.pick(REGIONS))?;
            let status = if sheet_index == 0 && row == 0 {
                "Overdue"
            } else {
                match rng.below(4) {
                    0 => "Posted",
                    1 => "Pending",
                    2 => "Approved",
                    _ => "Reconciled",
                }
            };
            sheet.write_string(row, 6, status)?;
            let debit = (100 + rng.below(900_000)) as f64 / 100.0;
            let credit = if rng.below(3) == 0 {
                (100 + rng.below(900_000)) as f64 / 100.0
            } else {
                0.0
            };
            sheet.write_number(row, 7, debit)?;
            sheet.write_number(row, 8, credit)?;
            sheet.write_number(row, 9, debit - credit)?;
        }
    }
    workbook
        .save(path)
        .with_context(|| format!("write ledger workbook {}", path.display()))?;
    Ok(())
}

fn write_export(path: &Path, index: usize, token: Option<TokenCell<'_>>) -> Result<()> {
    let mut rng = Rng::new(WorkbookKind::Export.seed(index));
    let mut workbook = Workbook::new();
    {
        let sheet = workbook.add_worksheet();
        sheet.set_name("Export")?;
        let mut text = String::with_capacity(40);
        for row in 0..EXPORT_ROWS {
            text.clear();
            write!(text, "INV-2021-{row:06}")?;
            sheet.write_string(row, 0, &text)?;
            text.clear();
            write!(
                text,
                "2023-{:02}-{:02}",
                1 + rng.below(12),
                1 + rng.below(28)
            )?;
            sheet.write_string(row, 1, &text)?;
            sheet.write_string(row, 2, rng.pick(CUSTOMERS))?;
            if let Some(value) = token_at(token, 0, row, 3) {
                sheet.write_string(row, 3, value)?;
            } else {
                sheet.write_string(row, 3, rng.pick(PRODUCTS))?;
            }
            sheet.write_string(row, 4, rng.pick(ACCOUNTS))?;
            sheet.write_string(row, 5, rng.pick(REGIONS))?;
            let status = if row == 0 {
                "Overdue"
            } else {
                match rng.below(4) {
                    0 => "Posted",
                    1 => "Pending",
                    2 => "Approved",
                    _ => "Reconciled",
                }
            };
            sheet.write_string(row, 6, status)?;
            let debit = (100 + rng.below(900_000)) as f64 / 100.0;
            let credit = if rng.below(3) == 0 {
                (100 + rng.below(900_000)) as f64 / 100.0
            } else {
                0.0
            };
            sheet.write_number(row, 7, debit)?;
            sheet.write_number(row, 8, credit)?;
            sheet.write_number(row, 9, debit - credit)?;
        }
    }
    workbook
        .save(path)
        .with_context(|| format!("write export workbook {}", path.display()))?;
    Ok(())
}

fn write_workbook(
    kind: WorkbookKind,
    path: &Path,
    index: usize,
    token: Option<TokenCell<'_>>,
) -> Result<()> {
    match kind {
        WorkbookKind::Invoice => write_invoice(path, index, token),
        WorkbookKind::Ledger => write_ledger(path, index, token),
        WorkbookKind::Export => write_export(path, index, token),
    }
}

fn write_csv(path: &Path, index: usize, token: Option<&str>, token_row: u32) -> Result<()> {
    let file = File::create(path).with_context(|| format!("create {}", path.display()))?;
    let mut out = BufWriter::new(file);
    writeln!(
        out,
        "invoice_id,customer,product,region,status,quantity,amount"
    )?;
    let mut rng = Rng::new(SEED ^ 0x4000_0000_0000_0000 ^ index as u64);
    for row in 0..CSV_ROWS {
        let product = if row == token_row {
            token.unwrap_or("cedar beam")
        } else {
            rng.pick(PRODUCTS)
        };
        let status = if row == 0 {
            "Overdue"
        } else {
            match rng.below(4) {
                0 => "Paid",
                1 => "Pending",
                2 => "Approved",
                _ => "Settled",
            }
        };
        let quantity = 1 + rng.below(30);
        let amount = (100 + rng.below(500_000)) as f64 / 100.0;
        writeln!(
            out,
            "INV-2020-{:06},{},{},{},{},{},{:.2}",
            index * CSV_ROWS as usize + row as usize,
            rng.pick(CUSTOMERS),
            product,
            rng.pick(REGIONS),
            status,
            quantity,
            amount
        )?;
    }
    out.flush()?;
    Ok(())
}

fn write_note(path: &Path, index: usize, token: Option<&str>) -> Result<()> {
    let file = File::create(path).with_context(|| format!("create {}", path.display()))?;
    let mut out = BufWriter::new(file);
    let mut rng = Rng::new(SEED ^ 0x5000_0000_0000_0000 ^ index as u64);
    writeln!(out, "# Operations note {index:03}")?;
    writeln!(
        out,
        "Owner: {} | Region: {}",
        rng.pick(CUSTOMERS),
        rng.pick(REGIONS)
    )?;
    for line in 0..32 {
        writeln!(
            out,
            "{}. Review {} with {} and confirm {} before the next planning session.",
            line + 1,
            rng.pick(NOTE_TOPICS),
            rng.pick(CUSTOMERS),
            rng.pick(PRODUCTS)
        )?;
    }
    if let Some(token) = token {
        writeln!(out, "Benchmark token: {token}")?;
    }
    out.flush()?;
    Ok(())
}

fn prepare_root(cli: &Cli) -> Result<()> {
    if cli.root.exists() {
        if !cli.root.is_dir() {
            bail!("--root {} is not a directory", cli.root.display());
        }
        if cli.generate {
            let mut entries =
                fs::read_dir(&cli.root).with_context(|| format!("read {}", cli.root.display()))?;
            if entries.next().transpose()?.is_some() {
                bail!(
                    "--gen requires an empty or nonexistent root; {} is not empty. \
                     Refusing to remove existing data",
                    cli.root.display()
                );
            }
        }
    } else if cli.generate {
        fs::create_dir_all(&cli.root).with_context(|| format!("create {}", cli.root.display()))?;
    } else {
        bail!(
            "--root {} does not exist (use --gen to create a corpus)",
            cli.root.display()
        );
    }
    Ok(())
}

fn generate_corpus(root: &Path) -> Result<()> {
    for directory in ["invoices", "ledgers", "exports", "csv", "notes"] {
        fs::create_dir_all(root.join(directory))?;
    }
    for index in 0..INVOICES {
        let path = root.join(format!("invoices/invoice-{index:04}.xlsx"));
        write_workbook(WorkbookKind::Invoice, &path, index, None)?;
        if (index + 1) % 200 == 0 {
            eprintln!("generated {}/1000 invoices", index + 1);
        }
    }
    for index in 0..LEDGERS {
        let path = root.join(format!("ledgers/ledger-{index:03}.xlsx"));
        write_workbook(WorkbookKind::Ledger, &path, index, None)?;
    }
    eprintln!("generated 40 ledgers");
    for index in 0..EXPORTS {
        let path = root.join(format!("exports/export-{index:03}.xlsx"));
        write_workbook(WorkbookKind::Export, &path, index, None)?;
    }
    eprintln!("generated 2 exports");
    for index in 0..CSVS {
        let path = root.join(format!("csv/csv-{index:03}.csv"));
        write_csv(&path, index, None, u32::MAX)?;
    }
    for index in 0..NOTES {
        let path = root.join(format!("notes/note-{index:03}.md"));
        write_note(&path, index, None)?;
    }
    eprintln!("generated 100 CSVs and 100 Markdown notes");
    Ok(())
}

struct TokenFactory {
    prefix: String,
    sequence: u64,
}

impl TokenFactory {
    fn new() -> Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock is before the Unix epoch")?
            .as_nanos();
        Ok(Self {
            prefix: format!("CATNAPBENCH-{:X}-{:X}", std::process::id(), nanos),
            sequence: 0,
        })
    }

    fn next(&mut self, label: &str) -> String {
        self.sequence += 1;
        // Fixed-width sequence numbers also prevent an old token being a prefix of a new one.
        format!("{}-{}-{:08}", self.prefix, label, self.sequence)
    }

    fn run_id(&self) -> String {
        self.prefix.clone()
    }
}

fn elapsed_ms(elapsed: Duration) -> f64 {
    elapsed.as_secs_f64() * 1_000.0
}

fn token_query(token: &str) -> Result<Query> {
    Query::new(token, true, None, 16).context("compile token query")
}

fn assert_token_absent(index: &Index, query: &Query, token: &str) -> Result<()> {
    let reply = index.search(query);
    if reply.files != 0 {
        bail!(
            "unique update token {token:?} was already present in {} file(s); refusing a false instant timing",
            reply.files
        );
    }
    Ok(())
}

fn wait_for_token(index: &Index, query: &Query, started: Instant, target: &Path) -> Result<f64> {
    loop {
        let reply = index.search(query);
        if reply.files == 1 {
            return Ok(elapsed_ms(started.elapsed()));
        }
        if reply.files != 0 {
            bail!("update token unexpectedly matched {} files", reply.files);
        }
        if started.elapsed() >= UPDATE_TIMEOUT {
            bail!(
                "timed out after {:?} waiting for token in {}",
                UPDATE_TIMEOUT,
                target.display()
            );
        }
        thread::sleep(POLL_INTERVAL);
    }
}

fn measure_save(
    index: &Index,
    temp: &Path,
    target: &Path,
    token: &str,
    old_token: Option<&str>,
) -> Result<f64> {
    let query = token_query(token)?;
    assert_token_absent(index, &query, token)?;
    let old_query = old_token.map(token_query).transpose()?;

    // Keep this Instant immediately adjacent to rename. Starting it afterwards can miss the
    // entire update on a one-CPU host (design pitfall 5).
    let started = Instant::now();
    fs::rename(temp, target)
        .with_context(|| format!("rename {} over {}", temp.display(), target.display()))?;
    let elapsed = wait_for_token(index, &query, started, target)?;

    if let Some(old_query) = old_query {
        let old = index.search(&old_query);
        if old.files != 0 {
            bail!(
                "previous token {:?} remains indexed after rewriting {}",
                old_token.unwrap_or(""),
                target.display()
            );
        }
    }
    Ok(elapsed)
}

fn save_without_timing(index: &Index, temp: &Path, target: &Path, token: &str) -> Result<()> {
    let query = token_query(token)?;
    assert_token_absent(index, &query, token)?;
    let started = Instant::now();
    fs::rename(temp, target)
        .with_context(|| format!("rename {} over {}", temp.display(), target.display()))?;
    wait_for_token(index, &query, started, target)?;
    Ok(())
}

fn temporary_path(target: &Path, sequence: u64) -> Result<PathBuf> {
    let name = target
        .file_name()
        .with_context(|| format!("{} has no file name", target.display()))?
        .to_string_lossy();
    // Hidden + .tmp means the watcher ignores the unfinished workbook/file itself.
    Ok(target.with_file_name(format!(".{name}.catnap-bench-{sequence}.tmp")))
}

#[derive(Serialize)]
struct UpdateSummary {
    operation: String,
    rounds: usize,
    p50_ms: f64,
    p95_ms: f64,
    samples_ms: Vec<f64>,
}

fn percentile(sorted: &[f64], percentile: usize) -> f64 {
    debug_assert!(!sorted.is_empty());
    let rank = (percentile * sorted.len()).div_ceil(100);
    sorted[rank.saturating_sub(1).min(sorted.len() - 1)]
}

fn update_summary(operation: &str, samples_ms: Vec<f64>) -> UpdateSummary {
    let mut sorted = samples_ms.clone();
    sorted.sort_by(f64::total_cmp);
    UpdateSummary {
        operation: operation.to_owned(),
        rounds: samples_ms.len(),
        p50_ms: percentile(&sorted, 50),
        p95_ms: percentile(&sorted, 95),
        samples_ms,
    }
}

fn run_workbook_updates(
    root: &Path,
    index: &Index,
    tokens: &mut TokenFactory,
    kind: WorkbookKind,
    file_index: usize,
    rounds: usize,
) -> Result<UpdateSummary> {
    let target = match kind {
        WorkbookKind::Invoice => root.join(format!("invoices/invoice-{file_index:04}.xlsx")),
        WorkbookKind::Ledger => root.join(format!("ledgers/ledger-{file_index:03}.xlsx")),
        WorkbookKind::Export => root.join(format!("exports/export-{file_index:03}.xlsx")),
    };
    let token_label = match kind {
        WorkbookKind::Invoice => "INVOICE",
        WorkbookKind::Ledger => "LEDGER",
        WorkbookKind::Export => "EXPORT",
    };
    let mut placement_rng = Rng::new(kind.seed(file_index) ^ 0xaaaa_5555_aaaa_5555);
    let mut samples = Vec::with_capacity(rounds);
    let mut old_token = None;
    for _ in 0..rounds {
        let token = tokens.next(token_label);
        let sheet = if matches!(kind, WorkbookKind::Ledger) {
            placement_rng.below(2) as usize
        } else {
            0
        };
        let rows_in_sheet = if matches!(kind, WorkbookKind::Ledger) {
            LEDGER_ROWS
        } else {
            kind.rows()
        };
        let row = 1 + placement_rng.below(rows_in_sheet - 1);
        let temp = temporary_path(&target, tokens.sequence)?;
        write_workbook(
            kind,
            &temp,
            file_index,
            Some(TokenCell {
                sheet,
                row,
                col: 3,
                text: &token,
            }),
        )?;
        let elapsed = measure_save(index, &temp, &target, &token, old_token.as_deref())?;
        samples.push(elapsed);
        old_token = Some(token);
    }
    Ok(update_summary(kind.label(), samples))
}

fn run_csv_updates(root: &Path, index: &Index, tokens: &mut TokenFactory) -> Result<UpdateSummary> {
    let target = root.join("csv/csv-000.csv");
    let mut placement_rng = Rng::new(SEED ^ 0xcccc_3333_cccc_3333);
    let mut samples = Vec::with_capacity(UPDATE_ROUNDS);
    let mut old_token = None;
    for _ in 0..UPDATE_ROUNDS {
        let token = tokens.next("CSV");
        let row = 1 + placement_rng.below(CSV_ROWS - 1);
        let temp = temporary_path(&target, tokens.sequence)?;
        write_csv(&temp, 0, Some(&token), row)?;
        samples.push(measure_save(
            index,
            &temp,
            &target,
            &token,
            old_token.as_deref(),
        )?);
        old_token = Some(token);
    }
    Ok(update_summary("CSV rewritten", samples))
}

fn run_markdown_updates(
    root: &Path,
    index: &Index,
    tokens: &mut TokenFactory,
) -> Result<UpdateSummary> {
    let target = root.join("notes/note-000.md");
    let mut samples = Vec::with_capacity(UPDATE_ROUNDS);
    let mut old_token = None;
    for _ in 0..UPDATE_ROUNDS {
        let token = tokens.next("MARKDOWN");
        let temp = temporary_path(&target, tokens.sequence)?;
        // Recreate the deterministic base note and append the token. Thus a rewrite has the
        // same shape and the preceding round's token is removed rather than accumulating.
        write_note(&temp, 0, Some(&token))?;
        samples.push(measure_save(
            index,
            &temp,
            &target,
            &token,
            old_token.as_deref(),
        )?);
        old_token = Some(token);
    }
    Ok(update_summary("Markdown appended (atomic save)", samples))
}

fn run_deletes(root: &Path, index: &Index, tokens: &mut TokenFactory) -> Result<UpdateSummary> {
    let target = root.join("notes/note-099.md");
    let relative = "notes/note-099.md";
    let mut samples = Vec::with_capacity(UPDATE_ROUNDS);
    let mut previous_recreation: Option<String> = None;
    for _ in 0..UPDATE_ROUNDS {
        if !index.contains_path(relative) {
            bail!("{} is not indexed before delete round", target.display());
        }
        let started = Instant::now();
        fs::remove_file(&target).with_context(|| format!("delete {}", target.display()))?;
        loop {
            if !index.contains_path(relative) {
                break;
            }
            if started.elapsed() >= UPDATE_TIMEOUT {
                bail!("timed out waiting for deletion of {}", target.display());
            }
            thread::sleep(POLL_INTERVAL);
        }
        samples.push(elapsed_ms(started.elapsed()));

        if let Some(old) = &previous_recreation {
            let query = token_query(old)?;
            assert_token_absent(index, &query, old)?;
        }

        // Recreation is intentionally not part of delete latency. Wait for its unique token so
        // the next delete cannot race a pending create and so the final corpus still has 1,242 files.
        let token = tokens.next("RECREATE");
        let temp = temporary_path(&target, tokens.sequence)?;
        write_note(&temp, 99, Some(&token))?;
        save_without_timing(index, &temp, &target, &token)?;
        previous_recreation = Some(token);
    }
    Ok(update_summary(
        "File deleted (recreated outside timing)",
        samples,
    ))
}

#[derive(Serialize)]
struct ModeSummary {
    p50_ms: f64,
    p95_ms: f64,
    samples_ms: Vec<f64>,
    internal_took_us: Vec<u64>,
    files: usize,
    xlsx_files: usize,
    candidates: usize,
    chunks: usize,
    docs: usize,
    truncated: bool,
}

#[derive(Serialize)]
struct SearchSummary {
    name: String,
    pattern: String,
    fixed: bool,
    expected_files: usize,
    indexed: ModeSummary,
    all_chunks: ModeSummary,
}

fn validate_reply(
    name: &str,
    reply: &SearchReply,
    expected_files: usize,
    expected_xlsx: usize,
) -> Result<()> {
    if reply.files != expected_files {
        bail!(
            "{name}: expected {expected_files} files, got {}",
            reply.files
        );
    }
    if reply.hits.len() != expected_files {
        bail!(
            "{name}: expected one hit in each of {expected_files} files, got {} hits",
            reply.hits.len()
        );
    }
    let xlsx = reply
        .hits
        .iter()
        .filter(|hit| hit.path.ends_with(".xlsx"))
        .count();
    if xlsx != expected_xlsx {
        bail!("{name}: expected {expected_xlsx} xlsx hits, got {xlsx}");
    }
    if reply.truncated {
        bail!("{name}: results were unexpectedly truncated");
    }
    Ok(())
}

fn measure_search_mode(
    index: &Index,
    query: &Query,
    name: &str,
    expected_files: usize,
    expected_xlsx: usize,
    all_chunks: bool,
) -> Result<ModeSummary> {
    let mut samples = Vec::with_capacity(SEARCH_RUNS);
    let mut internal = Vec::with_capacity(SEARCH_RUNS);
    let mut last = None;
    // The first iteration is an unrecorded warmup for this query and planning mode.
    for run in 0..=SEARCH_RUNS {
        let started = Instant::now();
        let reply = if all_chunks {
            index.search_with_plan(query, &Plan::All)
        } else {
            index.search(query)
        };
        let elapsed = elapsed_ms(started.elapsed());
        validate_reply(name, &reply, expected_files, expected_xlsx)?;
        if run != 0 {
            samples.push(elapsed);
            internal.push(reply.took_us);
        }
        last = Some(reply);
    }
    let last = last.expect("at least one search run");
    let xlsx_files = last
        .hits
        .iter()
        .filter(|hit| hit.path.ends_with(".xlsx"))
        .count();
    let mut sorted = samples.clone();
    sorted.sort_by(f64::total_cmp);
    Ok(ModeSummary {
        p50_ms: percentile(&sorted, 50),
        p95_ms: percentile(&sorted, 95),
        samples_ms: samples,
        internal_took_us: internal,
        files: last.files,
        xlsx_files,
        candidates: last.candidates,
        chunks: last.chunks,
        docs: last.docs,
        truncated: last.truncated,
    })
}

fn run_searches(index: &Index) -> Result<Vec<SearchSummary>> {
    // The design's six rows are these five index queries plus grep -rlF Overdue below.
    let specs = [
        ("INV-2023-00042 (literal)", "INV-2023-00042", true, 1, 1),
        (r"INV-2024-0\d{3}7", r"INV-2024-0\d{3}7", false, 25, 25),
        (
            r"ledger-01\d\.xlsx (name)",
            r"ledger-01\d\.xlsx",
            false,
            10,
            10,
        ),
        ("disputed refund (literal)", "disputed refund", true, 0, 0),
        (
            "Overdue (literal)",
            "Overdue",
            true,
            OVERDUE_FILES,
            OVERDUE_XLSX,
        ),
    ];
    let mut results = Vec::with_capacity(specs.len());
    for (name, pattern, fixed, expected_files, expected_xlsx) in specs {
        let query = Query::new(pattern, fixed, None, SEARCH_LIMIT)
            .with_context(|| format!("compile benchmark query {pattern:?}"))?;
        let indexed =
            measure_search_mode(index, &query, name, expected_files, expected_xlsx, false)?;
        let all_chunks =
            measure_search_mode(index, &query, name, expected_files, expected_xlsx, true)?;
        results.push(SearchSummary {
            name: name.to_owned(),
            pattern: pattern.to_owned(),
            fixed,
            expected_files,
            indexed,
            all_chunks,
        });
    }
    Ok(results)
}

#[derive(Serialize)]
struct GrepSummary {
    command: String,
    files: usize,
    xlsx_files: usize,
    p50_ms: f64,
    p95_ms: f64,
    samples_ms: Vec<f64>,
}

fn run_grep(root: &Path) -> Result<GrepSummary> {
    let mut samples = Vec::with_capacity(SEARCH_RUNS);
    for run in 0..=SEARCH_RUNS {
        let started = Instant::now();
        let output = Command::new("grep")
            .arg("-rlF")
            .arg("Overdue")
            .arg(root)
            .output()
            .context("run grep -rlF Overdue")?;
        let elapsed = elapsed_ms(started.elapsed());
        if !output.status.success() {
            bail!("grep -rlF Overdue failed with {}", output.status);
        }
        let paths: Vec<&[u8]> = output
            .stdout
            .split(|byte| *byte == b'\n')
            .filter(|path| !path.is_empty())
            .collect();
        let xlsx_files = paths.iter().filter(|path| path.ends_with(b".xlsx")).count();
        if paths.len() != CSVS || xlsx_files != 0 {
            bail!(
                "grep -rlF Overdue: expected {CSVS} files and no xlsx, got {} files and {xlsx_files} xlsx",
                paths.len()
            );
        }
        if run != 0 {
            samples.push(elapsed);
        }
    }
    let mut sorted = samples.clone();
    sorted.sort_by(f64::total_cmp);
    Ok(GrepSummary {
        command: format!("grep -rlF Overdue {}", root.display()),
        files: CSVS,
        xlsx_files: 0,
        p50_ms: percentile(&sorted, 50),
        p95_ms: percentile(&sorted, 95),
        samples_ms: samples,
    })
}

#[derive(Serialize)]
struct Platform {
    os: String,
    arch: String,
    logical_cpus: usize,
    watcher_threads: usize,
    note: String,
}

#[derive(Serialize)]
struct CorpusSummary {
    files: usize,
    invoices: usize,
    ledgers: usize,
    exports: usize,
    csvs: usize,
    markdown_notes: usize,
    seed: u64,
    generated: bool,
    invoice_bytes: u64,
    ledger_bytes: u64,
    export_bytes: u64,
}

fn corpus_summary(root: &Path, generated: bool) -> Result<CorpusSummary> {
    let size = |path: &str| -> Result<u64> {
        Ok(fs::metadata(root.join(path))
            .with_context(|| format!("stat {}", root.join(path).display()))?
            .len())
    };
    Ok(CorpusSummary {
        files: FILES,
        invoices: INVOICES,
        ledgers: LEDGERS,
        exports: EXPORTS,
        csvs: CSVS,
        markdown_notes: NOTES,
        seed: SEED,
        generated,
        invoice_bytes: size("invoices/invoice-0000.xlsx")?,
        ledger_bytes: size("ledgers/ledger-000.xlsx")?,
        export_bytes: size("exports/export-000.xlsx")?,
    })
}

#[derive(Serialize)]
struct Report {
    schema_version: u32,
    root: String,
    token_run_id: String,
    platform: Platform,
    corpus: CorpusSummary,
    generation_ms: Option<f64>,
    first_build_ms: f64,
    initial_compaction_wait_ms: f64,
    update_poll_interval_ms: f64,
    search_runs_per_mode: usize,
    updates: Vec<UpdateSummary>,
    searches: Vec<SearchSummary>,
    grep: GrepSummary,
    stats: Value,
}

fn stats_json(index: &Index) -> Result<Value> {
    serde_json::to_value(index.stats()).context("serialize index stats")
}

fn require_file_count(stats: &Value) -> Result<()> {
    let files = stats
        .get("files")
        .and_then(Value::as_u64)
        .with_context(|| format!("index stats have no numeric files field: {stats}"))?;
    if files != FILES as u64 {
        bail!("expected {FILES} live files in index stats, got {files}: {stats}");
    }
    Ok(())
}

fn print_report(report: &Report) {
    println!("\nPlatform");
    println!("========");
    println!(
        "{} / {} | logical CPUs: {} | watcher scan threads: {}",
        report.platform.os,
        report.platform.arch,
        report.platform.logical_cpus,
        report.platform.watcher_threads
    );
    println!("Note: {}", report.platform.note);
    if let Some(generation_ms) = report.generation_ms {
        println!("Corpus generation (not part of first build): {generation_ms:.3} ms");
    }
    println!(
        "Corpus: {} files (1000 invoices, 40 ledgers, 2 exports, 100 CSVs, 100 notes)",
        report.corpus.files
    );
    println!(
        "Representative xlsx sizes: invoice {} bytes, ledger {} bytes, export {} bytes",
        report.corpus.invoice_bytes, report.corpus.ledger_bytes, report.corpus.export_bytes
    );
    println!(
        "First build (Watcher::start initial scan): {:.3} ms; initial compaction wait: {:.3} ms",
        report.first_build_ms, report.initial_compaction_wait_ms
    );

    println!("\nWatcher update latency (rename/delete -> observable in index)");
    println!("| Change | Rounds | p50 ms | p95 ms |");
    println!("|---|---:|---:|---:|");
    for update in &report.updates {
        println!(
            "| {} | {} | {:.3} | {:.3} |",
            update.operation, update.rounds, update.p50_ms, update.p95_ms
        );
    }

    println!(
        "\nSearch latency (one warmup + {} measured runs per mode)",
        SEARCH_RUNS
    );
    println!("| Search | Plan | p50 ms | p95 ms | Files | xlsx | Candidates | Chunks | Docs |");
    println!("|---|---|---:|---:|---:|---:|---:|---:|---:|");
    for search in &report.searches {
        for (plan, mode) in [("Indexed", &search.indexed), ("All", &search.all_chunks)] {
            println!(
                "| {} | {} | {:.3} | {:.3} | {} | {} | {} | {} | {} |",
                search.name,
                plan,
                mode.p50_ms,
                mode.p95_ms,
                mode.files,
                mode.xlsx_files,
                mode.candidates,
                mode.chunks,
                mode.docs
            );
        }
    }
    println!(
        "| grep -rlF Overdue | filesystem | {:.3} | {:.3} | {} | {} | - | - | - |",
        report.grep.p50_ms, report.grep.p95_ms, report.grep.files, report.grep.xlsx_files
    );

    println!("\nIndex stats after updates, recreation, and compaction");
    match serde_json::to_string_pretty(&report.stats) {
        Ok(stats) => println!("{stats}"),
        Err(error) => println!("<failed to format stats: {error}>"),
    }
}

fn run(cli: Cli) -> Result<()> {
    prepare_root(&cli)?;
    let generation_started = Instant::now();
    if cli.generate {
        generate_corpus(&cli.root)?;
    }
    let generation_ms = cli
        .generate
        .then(|| elapsed_ms(generation_started.elapsed()));

    let index = Index::new();
    let options = Options {
        debounce: Duration::from_millis(30),
        threads: cli.threads,
    };
    let build_started = Instant::now();
    let _watcher = Watcher::start(cli.root.clone(), index.clone(), options)?;
    let first_build_ms = elapsed_ms(build_started.elapsed());
    let compaction_started = Instant::now();
    index.wait_for_compaction();
    let initial_compaction_wait_ms = elapsed_ms(compaction_started.elapsed());
    require_file_count(&stats_json(&index)?)?;

    let mut tokens = TokenFactory::new()?;
    // Avoid the special invoice and the 25 regex invoices as rewrite targets.
    let updates = vec![
        run_workbook_updates(
            &cli.root,
            &index,
            &mut tokens,
            WorkbookKind::Invoice,
            500,
            UPDATE_ROUNDS,
        )?,
        run_workbook_updates(
            &cli.root,
            &index,
            &mut tokens,
            WorkbookKind::Ledger,
            25,
            UPDATE_ROUNDS,
        )?,
        run_workbook_updates(
            &cli.root,
            &index,
            &mut tokens,
            WorkbookKind::Export,
            0,
            EXPORT_UPDATE_ROUNDS,
        )?,
        run_csv_updates(&cli.root, &index, &mut tokens)?,
        run_markdown_updates(&cli.root, &index, &mut tokens)?,
        run_deletes(&cli.root, &index, &mut tokens)?,
    ];

    // Do not benchmark searches against a moving compaction baseline.
    index.wait_for_compaction();
    index.compact();
    index.wait_for_compaction();
    let stats = stats_json(&index)?;
    require_file_count(&stats)?;

    let searches = run_searches(&index)?;
    let grep = run_grep(&cli.root)?;
    let logical_cpus = thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    let report = Report {
        schema_version: 1,
        root: cli.root.display().to_string(),
        token_run_id: tokens.run_id(),
        platform: Platform {
            os: env::consts::OS.to_owned(),
            arch: env::consts::ARCH.to_owned(),
            logical_cpus,
            watcher_threads: cli.threads,
            note: "No CPU pinning or FUSE setup/detection is performed; the root is benchmarked as supplied. Host results are not the design's pinned one-vCPU rclone/FUSE results.".to_owned(),
        },
        corpus: corpus_summary(&cli.root, cli.generate)?,
        generation_ms,
        first_build_ms,
        initial_compaction_wait_ms,
        update_poll_interval_ms: POLL_INTERVAL.as_secs_f64() * 1_000.0,
        search_runs_per_mode: SEARCH_RUNS,
        updates,
        searches,
        grep,
        stats,
    };
    print_report(&report);
    if let Some(path) = &cli.json {
        let encoded = serde_json::to_vec_pretty(&report).context("encode JSON report")?;
        fs::write(path, encoded)
            .with_context(|| format!("write JSON report {}", path.display()))?;
        println!("\nFull JSON results written to {}", path.display());
    }
    Ok(())
}

fn main() -> Result<()> {
    match parse_args()? {
        Some(cli) => run(cli),
        None => Ok(()),
    }
}
