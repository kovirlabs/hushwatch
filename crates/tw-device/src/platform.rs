//! What differs between operating systems.

use std::fs::File;
use std::path::Path;

/// Opens a file for reading, if it is a plain one. Checked on what was opened;
/// a link is not followed, and a pipe does not make it wait.
#[cfg(target_os = "linux")]
pub fn open_plain(p: &Path) -> std::io::Result<File> {
    use rustix::fs::{Mode, OFlags, open};
    let how = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let f = File::from(open(p, how | OFlags::NOCTTY, Mode::empty())?);
    if !f.metadata()?.is_file() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    Ok(f)
}

#[cfg(not(target_os = "linux"))]
pub fn open_plain(p: &Path) -> std::io::Result<File> {
    if !std::fs::symlink_metadata(p)?.is_file() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    File::open(p)
}
