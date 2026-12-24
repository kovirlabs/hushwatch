//! hushwatch-index-store: documents on Tantivy with OpenSearch-style
//! mappings, queries, aggregations and ingest pipelines.
#![forbid(unsafe_code)]

pub mod aggs;
pub mod bits;
pub mod column;
pub mod dates;
pub mod dir;
pub mod error;
pub mod eval;
pub mod highlight;
pub mod index;
mod kept;
pub mod mapping;
pub mod pipeline;
pub mod platform;
pub mod qs;
pub mod query;
pub mod search;
pub mod shares;
mod source;
pub mod store;
pub mod summaries;
mod tally;
pub mod templates;
pub mod text;
pub mod wal;
pub mod zones;

pub use error::{Error, Result};
