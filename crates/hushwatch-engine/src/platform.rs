//! What differs between operating systems.

use std::fs::{File, Metadata};
use std::path::Path;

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

/// Says one line on a socket of this machine and returns the line that comes
/// back.
#[cfg(unix)]
pub fn say(socket: &Path, line: &str, patience: std::time::Duration) -> std::io::Result<String> {
    use std::io::{BufRead, BufReader, Read, Write};
    let mut c = std::os::unix::net::UnixStream::connect(socket)?;
    c.set_write_timeout(Some(patience))?;
    c.set_read_timeout(Some(patience))?;
    c.write_all(line.as_bytes())?;
    c.write_all(b"\n")?;
    let mut back = String::new();
    BufReader::new(c.take(4096)).read_line(&mut back)?;
    Ok(back)
}

#[cfg(not(unix))]
pub fn say(_: &Path, _: &str, _: std::time::Duration) -> std::io::Result<String> {
    Err(std::io::ErrorKind::Unsupported.into())
}
