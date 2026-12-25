//! `tw-respond`: blocks one outside address for a limited time.
//!
//! ```text
//! engine ── request ──► local socket ─► decide ─► state.json ─► worker ─► firewall
//! owner  ── undo, stop, list ─────────────────────────┴──────────────────────┘
//! ```
//!
//! A program of its own, with its own credentials. The engine can ask; it holds
//! no key and has no way to the firewall. Nothing in a request is trusted: the
//! address, the tier, the list of what is never touched, the rate and the end
//! are all judged here, against settings that no request can change.
//!
//! # The life of an action
//!
//! ```text
//!           accepted          firewall has it
//! (nothing) ───────► Planned ───────────────► Active
//!                       │                        │  time is up, undone, stopped,
//!                       └──────────┬─────────────┘  now on the never-touch list
//!                                  ▼
//!                               Lifting ───────► Ended
//!                                       firewall no longer has it
//! ```
//!
//! Each arrow is one replacement of `state.json`, on the disk before anything
//! else happens. An action has a number of its own, which the firewall stores
//! with the block. What a crash leaves behind, and what the next start does:
//!
//! | Crash | Left behind | Next start |
//! | --- | --- | --- |
//! | before `Planned` is on the disk | nothing; whoever asked got no answer | the request comes again |
//! | after `Planned`, before the firewall is asked | a plan | the firewall has no such number: it is made |
//! | after the firewall did it, before `Active` | a block with a number | the firewall has that number: it is only noted |
//! | after `Active` | a block | it goes on, for the time that is left |
//! | after `Lifting`, before the firewall is asked | a block that has to go | it is lifted |
//! | after the firewall lifted it, before `Ended` | nothing | the firewall has no such number: it is noted |
//!
//! So a block is asked for only after looking whether it is there, and one that
//! nobody has on record is lifted. The time counts from the moment of the plan
//! and only runs down; see [`clock`].

#![forbid(unsafe_code)]

pub mod address;
pub mod clock;
pub mod config;
pub mod core;
pub mod crowdsec;
pub mod firewall;
pub mod http;
pub mod log;
pub mod never;
pub mod pin;
pub mod planted;
pub mod platform;
pub mod request;
pub mod serve;
pub mod state;
pub mod unifi;
