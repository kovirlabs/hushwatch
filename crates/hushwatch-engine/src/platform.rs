//! What differs between operating systems.

use std::fs::{File, Metadata};

/// A number that stays with a file when it is renamed; 0 when the system
/// does not give one.
#[cfg(unix)]
pub fn file_id(m: &Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::ino(m)
}

#[cfg(not(unix))]
pub fn file_id(_: &Metadata) -> u64 {
    0
}

/// The start of a file, which is kept: it tells the file from another one.
#[cfg(target_os = "linux")]
const START: u64 = 4096;

/// Frees the disk space of the first `to` bytes, but for the very start.
/// Offsets do not change, and a program appending to the file does not notice.
#[cfg(target_os = "linux")]
pub fn free_before(f: &File, to: u64) -> std::io::Result<()> {
    use rustix::fs::{FallocateFlags, fallocate};
    if to <= START {
        return Ok(());
    }
    let how = FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE;
    fallocate(f, how, START, to - START).map_err(Into::into)
}

#[cfg(not(target_os = "linux"))]
pub fn free_before(_: &File, _: u64) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}
