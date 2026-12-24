//! hushwatch-feed: brings a sensor's logs to hushwatch-engine.
//!
//! ```text
//! sensor                              engine's machine
//! logs ─► serve ─► sshd ═══ SSH ═══► ssh ─► pull ─► spool files ─► engine
//! ```
//!
//! The engine's side connects. The sensor reads hostile traffic and so holds
//! no key and no address of anything else; its side of this program can only
//! read the logs below one folder and write to the connection.
//!
//! No line is lost or doubled by a rotation, a restart or a broken connection:
//! a spool file is a copy, byte for byte, of the sensor's files one after the
//! other, so its length says how far the copy has come. What is not in the
//! length, which file that is and where in the spool it begins, is recorded
//! before the first byte of a new file is written.
//!
//! All that comes from the sensor is untrusted: names of files never cross the
//! connection, sizes are limited, and the content is only copied.

#![forbid(unsafe_code)]

pub mod platform;
pub mod proto;
pub mod pull;
pub mod serve;
