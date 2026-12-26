//! What differs between operating systems.

use std::io;
use std::path::Path;
pub use tw_device::{open_lock, open_plain};

/// Makes new and renamed files in a directory durable.
#[cfg(unix)]
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

/// Windows has no sync of a directory; its journal covers names.
#[cfg(not(unix))]
pub fn sync_dir(_: &Path) -> io::Result<()> {
    Ok(())
}
