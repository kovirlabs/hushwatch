//! What differs between operating systems.

use std::fs::Metadata;

/// Numbers that stay with a file when it is renamed.
#[cfg(unix)]
pub fn file_id(m: &Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (m.dev(), m.ino())
}

/// Bytes on disk. Less than the length when parts have been given back.
#[cfg(unix)]
pub fn on_disk(m: &Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::blocks(m) * 512
}

// Both ends run on Linux. Elsewhere this only has to build.
#[cfg(not(unix))]
pub fn file_id(_: &Metadata) -> (u64, u64) {
    (0, 0)
}

#[cfg(not(unix))]
pub fn on_disk(m: &Metadata) -> u64 {
    m.len()
}
