//! What a kind of device should do and never does, as plain lists of rules.
//!
//! **A label, not a guess.** The owner says what a device is: one kind or several,
//! with a maker and a model if he likes. Nothing here works that out from traffic.
//!
//! **One rule, one connection.** Each rule is held against a single connection, or
//! against a single finding of another detector. Nothing is added up, compared
//! with other devices or learned.
//!
//! **Layers.** Kind, then maker, then model, then the owner's own file. A shipped
//! layer can add rules to those above it, and is refused if it allows what one above
//! it forbids. Only the owner's file can do that, with a reason, and it always wins.
//!
//! **Several kinds.** What one kind of a device allows is allowed for the device.
//!
//! **A notice is all there is.** [`Notice`] says which rule and why. It has no place for
//! a vote, an action or a limit of something else.
//!
//! `hushwatch-engine` holds connections against it if `[profiles]` is switched on. This
//! crate writes no file, and never the owner's.

#![forbid(unsafe_code)]

mod check;
mod contact;
mod file;
mod load;
mod plan;
mod rule;
mod text;

pub use check::check;
pub use contact::{Contact, Place, Proof, Side, Site};
pub use load::{Kind, Profiles, SHIPPED, Status, Text, folder, kind, kinds, owner_file};
pub use plan::{Counts, Device, Notice, Plan, Role, Strength};
pub use rule::{Layer, Origin, Rule, Says, Source, State, When};

use serde::Deserialize;

/// The settings. The limits are for files that somebody else wrote.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    /// Sources whose rules are all left out, whatever they say.
    pub leave_out: Vec<Origin>,
    /// Bytes of one file.
    pub file_bytes: usize,
    /// Files in the folder of the shipped profiles.
    pub files: usize,
    /// Rules in one file, and changes to rules in the owner's.
    pub rules_in_file: usize,
    /// Rules of all files together.
    pub rules: usize,
    /// Tables and lists within each other. The reader itself ends at 80.
    pub depth: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            leave_out: vec![],
            file_bytes: 256 << 10,
            files: 2_000,
            rules_in_file: 200,
            rules: 20_000,
            depth: 8,
        }
    }
}

/// Everything that is wrong, in words. Never empty.
#[derive(Clone, Debug, PartialEq)]
pub struct Problems(pub Vec<String>);

/// Problems that are named. The rest is a number.
const NAMED: usize = 100;

impl Problems {
    pub(crate) fn from(mut all: Vec<String>) -> Result<(), Problems> {
        if all.len() > NAMED {
            let more = all.len() - NAMED;
            all.truncate(NAMED);
            all.push(format!("and {more} more"));
        }
        // Whatever a file holds, no order for a terminal comes out of here.
        for l in &mut all {
            *l = tw_event::clean(l, 1_000);
        }
        if all.is_empty() {
            Ok(())
        } else {
            Err(Problems(all))
        }
    }
}

impl std::fmt::Display for Problems {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0.join("\n"))
    }
}

impl std::error::Error for Problems {}
