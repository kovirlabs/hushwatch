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

/// Opens a file to lock it, and makes it if it is not there. As with [`open_plain`], only a
/// plain one: nothing is made through a link, and a pipe does not make it wait.
#[cfg(target_os = "linux")]
pub fn open_lock(p: &Path) -> std::io::Result<File> {
    use rustix::fs::{Mode, OFlags, open};
    let how = OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let how = how | OFlags::CLOEXEC | OFlags::NOCTTY;
    let f = File::from(open(p, how, Mode::from_raw_mode(0o666))?);
    if !f.metadata()?.is_file() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    Ok(f)
}

#[cfg(not(target_os = "linux"))]
pub fn open_lock(p: &Path) -> std::io::Result<File> {
    match std::fs::symlink_metadata(p) {
        Ok(m) if !m.is_file() => return Err(std::io::ErrorKind::InvalidInput.into()),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut o = File::options();
    o.create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(p)
}
