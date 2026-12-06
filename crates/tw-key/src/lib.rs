//! Join keys for normalised events.
//!
//! - **Community ID v1**, computed here from each event's 5-tuple and
//!   checked against the specification's own vectors
//!   (`tests/community_id_spec.rs`). The value the source reported, if
//!   any, is compared with the computed one ([`Keys::reported_matches`]).
//! - **Fingerprints** (JA4 TLS client, JA3S, HASSH, HASSHServer,
//!   X.509 hashes) are taken from the source's fields by `tw-ingest`, never
//!   recomputed. JA3S becomes an entity only paired with the client JA4
//!   of the same flow. No FoxIO-licensed JA4+ method is used (see
//!   `docs/landscape.md`).
//! - **Entity IDs** for hosts, accounts, addresses, domains and
//!   fingerprints ([`EntityId`]).

#![forbid(unsafe_code)]

pub mod community_id;
pub mod entity;

pub use community_id::{Config, NoId, community_id, community_id_with};
pub use entity::{EntityId, entities};

use serde::Serialize;
use tw_event::Event;

/// The keys of one event.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Keys {
    /// Computed from the event's flow; `None` when the event has no flow or
    /// the flow cannot be hashed.
    pub community_id: Option<String>,
    /// Whether the source's own Community ID equals the computed one;
    /// `None` when the source wrote none or nothing was computed.
    pub reported_matches: Option<bool>,
    pub entities: Vec<EntityId>,
}

/// Computes the keys of an event.
pub fn keys(e: &Event, cfg: Config) -> Keys {
    let community_id = e.flow.as_ref().and_then(|f| community_id_with(f, cfg).ok());
    let reported_matches = match (&community_id, &e.reported_community_id) {
        (Some(c), Some(r)) => Some(c == r),
        _ => None,
    };
    Keys {
        community_id,
        reported_matches,
        entities: entities(e),
    }
}
