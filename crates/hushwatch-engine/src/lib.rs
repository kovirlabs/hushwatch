//! hushwatch-engine: events in, detections out.
//!
//! ```text
//! files ─► read ─► parse ─► detect ─► output ─► hushwatch-index
//! ```
//!
//! Each arrow between stages is a `stagelanes` link. The sources are files
//! other programs append to. A place in a file is only recorded as done
//! once every detection from before it is stored in the index, so a stop,
//! a crash or an index that is down loses nothing: the files wait.
//!
//! This version only writes detections. It takes no action.

#![forbid(unsafe_code)]

pub mod catalogue;
pub mod config;
pub mod days;
pub mod index;
pub mod keep;
pub mod page;
pub mod platform;
pub mod rhythms;
pub mod run;
pub mod series;
pub mod tail;
pub mod watch;
