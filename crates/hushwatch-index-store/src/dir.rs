//! The directory Tantivy writes a segment to, without waiting for the disk.
//!
//! Tantivy syncs every file of every commit. Here a commit is only what
//! makes documents searchable; the log is what makes them safe. So files are
//! written without a sync, and once in a while a *hard commit* syncs the
//! files of one state and records that state in `hard.json`. After a crash
//! the index goes back to that state and the log supplies the rest.
//!
//! Files that `hard.json` names must outlive Tantivy's own clean-up, so
//! their deletion waits until the next hard commit.

use crate::platform::sync_dir;
use crate::wal::write_durable;
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tantivy::Directory;
use tantivy::directory::error::{DeleteError, LockError, OpenReadError, OpenWriteError};
use tantivy::directory::{
    AntiCallToken, DirectoryLock, FileHandle, Lock, MmapDirectory, TerminatingWrite, WatchCallback,
    WatchHandle, WritePtr,
};

#[derive(Default, Debug)]
struct Held {
    /// Files that `hard.json` names.
    keep: BTreeSet<PathBuf>,
    /// Files Tantivy is done with that are still in `keep`.
    later: BTreeSet<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct SoftDirectory {
    inner: MmapDirectory,
    root: PathBuf,
    held: Arc<Mutex<Held>>,
}

struct Out(BufWriter<File>);

impl Write for Out {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl TerminatingWrite for Out {
    fn terminate_ref(&mut self, _: AntiCallToken) -> io::Result<()> {
        self.0.flush()
    }
}

impl SoftDirectory {
    /// Opens the directory in the state of its last hard commit; `true` if
    /// there was one.
    pub fn open(root: &Path) -> io::Result<(SoftDirectory, bool)> {
        fs::create_dir_all(root)?;
        let hard = root.join("hard.json");
        let had = hard.exists();
        let mut keep = BTreeSet::new();
        if had {
            let meta = fs::read(&hard)?;
            keep = files_of(&meta)?
                .into_iter()
                .filter(|p| root.join(p).exists())
                .collect();
            // Tantivy opens `meta.json`; the list tells it which files are its own.
            let mut managed: Vec<&Path> = keep.iter().map(PathBuf::as_path).collect();
            managed.push(Path::new("meta.json"));
            fs::write(root.join(".managed.json"), serde_json::to_vec(&managed)?)?;
            fs::write(root.join("meta.json"), &meta)?;
        }
        for e in fs::read_dir(root)? {
            let name = PathBuf::from(e?.file_name());
            let known = ["hard.json", "meta.json", ".managed.json"];
            let ours = keep.contains(&name) || had && known.iter().any(|k| name == Path::new(k));
            if !ours {
                fs::remove_file(root.join(&name))?;
            }
        }
        let inner = MmapDirectory::open(root).map_err(io::Error::other)?;
        let held = Arc::new(Mutex::new(Held {
            keep,
            later: BTreeSet::new(),
        }));
        let root = root.to_path_buf();
        Ok((SoftDirectory { inner, root, held }, had))
    }

    fn held(&self) -> std::sync::MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Syncs the files of the index's current commit and makes that commit
    /// the one a crash goes back to.
    pub fn hard_commit(&self) -> tantivy::Result<()> {
        let (meta, files) = loop {
            let meta = fs::read(self.root.join("meta.json"))?;
            let files: BTreeSet<PathBuf> = files_of(&meta)?.into_iter().collect();
            let mut held = self.held();
            let before = held.keep.clone();
            held.keep.extend(files.iter().cloned());
            drop(held);
            // A merge may have replaced the commit and removed files before
            // they were marked; then this state is gone, so take the new one.
            if meta == fs::read(self.root.join("meta.json"))? {
                break (meta, files);
            }
            self.held().keep = before;
        };
        let old: BTreeSet<PathBuf> = match fs::read(self.root.join("hard.json")) {
            Ok(m) => files_of(&m)?.into_iter().collect(),
            Err(_) => BTreeSet::new(),
        };
        let mut on_disk = BTreeSet::new();
        for f in files {
            match File::open(self.root.join(&f)) {
                Ok(h) => {
                    if !old.contains(&f) {
                        h.sync_all()?;
                    }
                    on_disk.insert(f);
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        sync_dir(&self.root)?;
        write_durable(&self.root.join("hard.json"), &meta)?;
        let mut held = self.held();
        held.keep = on_disk;
        let gone: Vec<PathBuf> = held.later.difference(&held.keep).cloned().collect();
        for f in gone {
            held.later.remove(&f);
            let _ = fs::remove_file(self.root.join(f));
        }
        Ok(())
    }
}

/// The files a `meta.json` may refer to: every component of each segment,
/// and its deletes. Not all of them need exist.
fn files_of(meta: &[u8]) -> io::Result<Vec<PathBuf>> {
    let v: serde_json::Value = serde_json::from_slice(meta)?;
    let mut out = Vec::new();
    for s in v["segments"].as_array().into_iter().flatten() {
        let id = s["segment_id"]
            .as_str()
            .unwrap_or_default()
            .replace('-', "");
        for ext in [
            "idx",
            "pos",
            "term",
            "store",
            "store.temp",
            "fast",
            "fieldnorm",
        ] {
            out.push(PathBuf::from(format!("{id}.{ext}")));
        }
        if let Some(op) = s["deletes"]["opstamp"].as_u64() {
            out.push(PathBuf::from(format!("{id}.{op}.del")));
        }
    }
    Ok(out)
}

impl Directory for SoftDirectory {
    fn get_file_handle(&self, path: &Path) -> Result<Arc<dyn FileHandle>, OpenReadError> {
        self.inner.get_file_handle(path)
    }
    fn delete(&self, path: &Path) -> Result<(), DeleteError> {
        let mut held = self.held();
        if held.keep.contains(path) {
            held.later.insert(path.to_path_buf());
            return Ok(());
        }
        self.inner.delete(path)
    }
    fn exists(&self, path: &Path) -> Result<bool, OpenReadError> {
        self.inner.exists(path)
    }
    fn open_write(&self, path: &Path) -> Result<WritePtr, OpenWriteError> {
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.root.join(path))
            .map_err(|e| match e.kind() {
                io::ErrorKind::AlreadyExists => {
                    OpenWriteError::FileAlreadyExists(path.to_path_buf())
                }
                _ => OpenWriteError::wrap_io_error(e, path.to_path_buf()),
            })?;
        let out: Box<dyn TerminatingWrite + Send + Sync> =
            Box::new(Out(BufWriter::with_capacity(1 << 16, f)));
        Ok(BufWriter::new(out))
    }
    fn atomic_read(&self, path: &Path) -> Result<Vec<u8>, OpenReadError> {
        self.inner.atomic_read(path)
    }
    fn atomic_write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        let tmp = self.root.join(format!("{}.new", path.display()));
        fs::write(&tmp, data)?;
        fs::rename(tmp, self.root.join(path))
    }
    fn sync_directory(&self) -> io::Result<()> {
        Ok(())
    }
    fn acquire_lock(&self, lock: &Lock) -> Result<DirectoryLock, LockError> {
        self.inner.acquire_lock(lock)
    }
    fn watch(&self, _: WatchCallback) -> tantivy::Result<WatchHandle> {
        // Readers are reloaded by the store after each commit.
        Ok(WatchHandle::empty())
    }
}
