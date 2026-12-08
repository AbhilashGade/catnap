//! A line-oriented trigram index for live directories of text and spreadsheets.
//!
//! Extraction and query planning are separate from the index so callers can do
//! the expensive work without holding the index lock. See the repository's
//! `docs/catnap-index.md` for the data layout and correctness invariants.

pub mod extract;
pub mod index;
pub mod plan;
pub mod server;
pub mod trigram;
pub mod watch;

pub use extract::{Extracted, Kind, Sheet};
pub use index::{Doc, Hit, Index, Limits, PreparedDoc, SearchReply, Stats};
pub use plan::{Plan, Query};
pub use trigram::Collector;
