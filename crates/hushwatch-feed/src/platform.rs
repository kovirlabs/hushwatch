//! What differs between operating systems.

use std::fs::{File, Metadata};
use std::io;
use std::path::Path;

/// Opens a file for reading, if it is a plain one. Checked on what was opened,
/// so that nothing can be put in its place in between; a link is not followed,
/// and a pipe does not make it wait.
#[cfg(unix)]
pub fn open_plain(p: &Path) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags, open};
    let how = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let f = File::from(open(p, how | OFlags::NOCTTY, Mode::empty())?);
    if !f.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(f)
}

// Both ends run on Linux. Elsewhere this only has to build.
#[cfg(not(unix))]
pub fn open_plain(_: &Path) -> io::Result<File> {
    Err(io::ErrorKind::Unsupported.into())
}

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

#[cfg(not(unix))]
pub fn file_id(_: &Metadata) -> (u64, u64) {
    (0, 0)
}

#[cfg(not(unix))]
pub fn on_disk(m: &Metadata) -> u64 {
    m.len()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn only_plain_files_are_opened() {
        let d = tempfile::tempdir().unwrap();
        let p = |n: &str| d.path().join(n);
        std::fs::write(p("file"), "x").unwrap();
        std::os::unix::fs::symlink(p("file"), p("link")).unwrap();
        std::os::unix::fs::symlink(p("none"), p("dangling")).unwrap();
        let made = std::process::Command::new("mkfifo").arg(p("pipe")).status();
        assert!(made.unwrap().success());
        assert!(open_plain(&p("file")).is_ok());
        // The pipe has no writer: opening it the usual way would wait for one.
        for n in ["link", "dangling", "pipe", "", "none", "/dev/null"] {
            assert!(open_plain(&p(n)).is_err(), "{n}");
        }
    }
}
