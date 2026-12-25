//! The running program: a thread that works on the firewall, and a socket on
//! which requests come in. The socket takes requests and nothing else: it
//! cannot undo, stop, resume or change a setting.

use crate::core::{Answer, Core};
use crate::request::MOST;
use serde_json::json;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::time::{Duration, Instant};

pub const NO_NAMES: &str = "NO PLANTED ACCOUNT NAMES ARE SET (planted_names), so nothing is ever \
     proven and nobody is blocked";

/// Whoever asks gets this long to say it.
const PATIENCE: Duration = Duration::from_secs(3);
/// Requests at the same time.
const AT_ONCE: usize = 8;

/// Runs until it is killed, which is safe at any moment.
pub fn run(core: Arc<Core>) -> Result<(), String> {
    let _only = (core.store().only_one()?).ok_or("tw-respond is running already")?;
    let listener = bind(&core.cfg().socket)?;
    let (wake, woken) = sync_channel(1);
    let c = core.clone();
    let worker = std::thread::spawn(move || work(&c, &woken));
    let busy = Arc::new(AtomicUsize::new(0));
    let (mode, socket) = (core.cfg().mode.name(), core.cfg().socket.display());
    eprintln!("tw-respond: running, mode {mode}, listening on {socket}");
    if core.cfg().planted_names.is_empty() {
        eprintln!("tw-respond: {NO_NAMES}");
    }
    for conn in listener.incoming() {
        if worker.is_finished() {
            // Ending lets it be started again from what is on the disk.
            return Err("the part that works on the firewall has failed".into());
        }
        let Ok(conn) = conn else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        if busy.fetch_add(1, SeqCst) >= AT_ONCE {
            busy.fetch_sub(1, SeqCst);
            continue;
        }
        let (core, busy, wake) = (core.clone(), busy.clone(), wake.clone());
        std::thread::spawn(move || {
            let _ = answer(&core, conn, &wake);
            busy.fetch_sub(1, SeqCst);
        });
    }
    Ok(())
}

fn bind(p: &Path) -> Result<UnixListener, String> {
    let named = |e: std::io::Error| format!("{}: {e}", p.display());
    match std::fs::symlink_metadata(p) {
        // Left by the one before, which is gone: this one holds the lock.
        Ok(m) if m.file_type().is_socket() => std::fs::remove_file(p).map_err(named)?,
        Ok(_) => return Err(format!("{}: is something else than a socket", p.display())),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(named(e)),
    }
    let l = UnixListener::bind(p).map_err(named)?;
    std::fs::set_permissions(p, PermissionsExt::from_mode(0o660)).map_err(named)?;
    Ok(l)
}

fn work(core: &Core, woken: &Receiver<()>) {
    let mut told: Option<Instant> = None;
    loop {
        core.tick();
        if told.is_none_or(|t| t.elapsed() >= Duration::from_secs(5)) {
            told = Some(Instant::now());
            alive(core);
        }
        if let Err(RecvTimeoutError::Disconnected) = woken.recv_timeout(Duration::from_secs(1)) {
            return;
        }
    }
}

/// For `list` and `health`: when this was last here, and what is wrong.
fn alive(core: &Core) {
    let v = json!({"at": core.now(), "mode": core.cfg().mode.name(), "problem": core.problem()});
    let (new, p) = (
        core.cfg().state.join("alive.new"),
        core.cfg().state.join("alive.json"),
    );
    let _ = std::fs::write(&new, v.to_string()).and_then(|()| std::fs::rename(new, p));
}

fn answer(core: &Core, mut conn: UnixStream, wake: &SyncSender<()>) -> std::io::Result<()> {
    let end = Instant::now() + PATIENCE;
    let left = || {
        let d = end.saturating_duration_since(Instant::now());
        (!d.is_zero()).then_some(d).ok_or(ErrorKind::TimedOut)
    };
    let mut said = Vec::new();
    let mut part = [0; 4096];
    // One line, or all until the other side has no more.
    while !said.contains(&b'\n') && said.len() <= MOST {
        conn.set_read_timeout(Some(left()?))?;
        match conn.read(&mut part)? {
            0 => break,
            n => said.extend_from_slice(&part[..n]),
        }
    }
    let a = if said.len() > MOST {
        Answer::Refused("it is too long".into())
    } else {
        let line = said.split(|b| *b == b'\n').next().unwrap_or(&[]);
        core.ask(line)
    };
    if matches!(a, Answer::Planned(_)) {
        let _ = wake.try_send(());
    }
    conn.set_write_timeout(Some(PATIENCE))?;
    conn.write_all(format!("{}\n", a.json()).as_bytes())
}
