//! The hushwatch-index server. It is set up by environment variables; run
//! it with `--help` for the list.
#![forbid(unsafe_code)]

use axum_server::Handle;
use axum_server::accept::NoDelayAcceptor;
use axum_server::tls_rustls::RustlsConfig;
use hushwatch_index_server::auth::Users;
use hushwatch_index_server::{App, http};
use hushwatch_index_store::shares::Limits;
use hushwatch_index_store::store::{Config, Store};
use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

const HELP: &str = "hushwatch-index: search and indexer for Wazuh

  hushwatch-index           run the server
  hushwatch-index health    ask the server at HUSHWATCH_INDEX_UI_LISTEN if it is up

Environment (default):
  HUSHWATCH_INDEX_DATA         folder for all data (./data)
  HUSHWATCH_INDEX_USERS        file of name:role:password lines (required). Roles: reader searches and sees
                               devices; owner also names, confirms and deletes devices; admin writes to
                               indices and sees no devices; engine is for hushwatch-engine
  HUSHWATCH_INDEX_LISTEN       address of the HTTPS API (127.0.0.1:9200)
  HUSHWATCH_INDEX_TLS_CERT     certificate chain, PEM (required unless PLAIN is set)
  HUSHWATCH_INDEX_TLS_KEY      private key, PEM (required unless PLAIN is set)
  HUSHWATCH_INDEX_PLAIN        1: serve LISTEN without TLS; only for a loopback address
  HUSHWATCH_INDEX_UI_LISTEN    a second address without TLS, for the search page over localhost (off)
  HUSHWATCH_INDEX_KEEP_DAYS    days to keep dated indices, 0 for ever (14)
  HUSHWATCH_INDEX_MAX_GB       most disk to use; the oldest days go first, 0 for no limit (20)
  HUSHWATCH_INDEX_MIN_FREE_GB  refuse writes when the disk has less free (5)
  HUSHWATCH_INDEX_THREADS      indexing threads per index (2)
  HUSHWATCH_INDEX_THREAD_MB    memory of each before it writes a segment (64)
  HUSHWATCH_INDEX_ALL          0: do not index the words of every value for searches that name no field (1)
  HUSHWATCH_INDEX_TEMPLATES    different message templates to keep in one index of alerts, 0 for none (20000)
  HUSHWATCH_INDEX_TEMPLATE_SOURCES  sources (agent and location) with a share of their own; together they get four
                               fifths of TEMPLATES and all other sources the rest; 0: one limit for all (64)
";

fn var(k: &str) -> Option<String> {
    std::env::var(format!("HUSHWATCH_INDEX_{k}"))
        .ok()
        .filter(|v| !v.is_empty())
}

fn num(k: &str, default: u64) -> Result<u64, String> {
    var(k).map_or(Ok(default), |v| {
        v.parse()
            .map_err(|_| format!("HUSHWATCH_INDEX_{k} must be a whole number, not {v:?}"))
    })
}

fn address(k: &str, default: Option<&str>) -> Result<Option<SocketAddr>, String> {
    var(k)
        .or(default.map(Into::into))
        .map(|v| {
            v.parse()
                .map_err(|_| format!("HUSHWATCH_INDEX_{k} must be an address and port, not {v:?}"))
        })
        .transpose()
}

fn main() -> std::process::ExitCode {
    let r = match std::env::args().nth(1).as_deref() {
        None => serve(),
        Some("health") => health(),
        _ => {
            print!("{HELP}");
            Ok(())
        }
    };
    match r {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hushwatch-index: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn health() -> Result<(), String> {
    let mut a = address("UI_LISTEN", Some("127.0.0.1:5601"))?.ok_or("no address")?;
    if a.ip().is_unspecified() {
        a.set_ip([127, 0, 0, 1].into());
    }
    let wait = Some(Duration::from_secs(3));
    let ask = || -> std::io::Result<String> {
        let mut s = TcpStream::connect_timeout(&a, Duration::from_secs(3))?;
        s.set_read_timeout(wait)?;
        s.write_all(
            b"GET /_hushwatch/live HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )?;
        let mut t = String::new();
        s.read_to_string(&mut t)?;
        Ok(t)
    };
    match ask() {
        Ok(t) if t.starts_with("HTTP/1.1 200") => Ok(()),
        Ok(t) => Err(t.lines().next().unwrap_or("no answer").to_string()),
        Err(e) => Err(e.to_string()),
    }
}

fn serve() -> Result<(), String> {
    let users = var("USERS").ok_or("HUSHWATCH_INDEX_USERS is not set; see --help")?;
    let users =
        std::fs::read_to_string(&users).map_err(|e| format!("cannot read the users file: {e}"))?;
    let users = Users::parse(&users)?;
    let listen = address("LISTEN", Some("127.0.0.1:9200"))?.ok_or("no address")?;
    let ui = address("UI_LISTEN", None)?;
    let plain = num("PLAIN", 0)? == 1;
    if plain && !listen.ip().is_loopback() {
        return Err("HUSHWATCH_INDEX_PLAIN is only allowed on a loopback address: passwords would cross the network in the clear".into());
    }
    let tls = if plain { None } else { Some(tls()?) };
    let gb = 1u64 << 30;
    let templates = num("TEMPLATES", 20_000)?.min(1_000_000) as usize;
    let sources = num("TEMPLATE_SOURCES", 64)?.min(1000) as usize;
    if templates > 0 && Limits::new(templates, sources).places < sources {
        return Err("HUSHWATCH_INDEX_TEMPLATES is too small to give each of HUSHWATCH_INDEX_TEMPLATE_SOURCES a share".into());
    }
    let cfg = Config {
        keep_days: num("KEEP_DAYS", 14)? as u32,
        max_bytes: num("MAX_GB", 20)? * gb,
        min_free: num("MIN_FREE_GB", 5)? * gb,
        threads: num("THREADS", 2)?.clamp(1, 32) as usize,
        thread_bytes: num("THREAD_MB", 64)?.clamp(16, 2000) as usize * (1 << 20),
        all: num("ALL", 1)? != 0,
        max_templates: templates,
        max_template_sources: sources,
        ..Config::new(var("DATA").unwrap_or("data".into()))
    };
    let start = std::time::Instant::now();
    let store = Store::open(cfg).map_err(|e| format!("cannot open the store: {}", e.reason))?;
    eprintln!(
        "hushwatch-index: {} indices open after {} ms",
        store.names().len(),
        start.elapsed().as_millis()
    );
    let mut app = App::new(store.clone(), users);
    if let Some(n) = var("NODE") {
        app.node = n;
    }
    if let Some(n) = var("CLUSTER") {
        app.cluster = n;
    }
    app.address = listen.to_string();
    let state = Arc::new(app);
    let app = http::router(state.clone()).into_make_service();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        // Queries nest, so leave room for deep ones.
        .thread_stack_size(8 << 20)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let r = rt.block_on(async move {
        let handle = Handle::new();
        tokio::spawn({
            let h = handle.clone();
            async move {
                stop_signal().await;
                eprintln!("hushwatch-index: stopping");
                h.graceful_shutdown(Some(Duration::from_secs(5)));
            }
        });
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(10)).await;
                let mut l = state.cursors.lock().unwrap_or_else(|e| e.into_inner());
                l.sweep();
            }
        });
        let second = ui.map(|a| {
            tokio::spawn(
                axum_server::bind(a)
                    .acceptor(NoDelayAcceptor)
                    .handle(handle.clone())
                    .serve(app.clone()),
            )
        });
        eprintln!(
            "hushwatch-index: listening on {listen}{}",
            ui.map_or(String::new(), |a| format!(", search page on {a}"))
        );
        let r = match tls {
            Some(t) => {
                axum_server::bind_rustls(listen, t)
                    .map(|a| a.acceptor(NoDelayAcceptor))
                    .handle(handle.clone())
                    .serve(app)
                    .await
            }
            None => {
                axum_server::bind(listen)
                    .acceptor(NoDelayAcceptor)
                    .handle(handle.clone())
                    .serve(app)
                    .await
            }
        };
        handle.shutdown();
        let mut r = r.map_err(|e| format!("cannot serve on {listen}: {e}"));
        if let Some(s) = second
            && let Ok(Err(e)) = s.await
        {
            r = r.and(Err(format!("cannot serve the search page: {e}")));
        }
        r
    });
    store.close().map_err(|e| e.reason)?;
    r
}

async fn stop_signal() {
    hushwatch_index_server::platform::stop_signal().await;
}

// rustls marks `ring` as deprecated because it has no post-quantum key
// exchange. The other provider brings in code under the old OpenSSL licence.
#[allow(deprecated)]
fn tls() -> Result<RustlsConfig, String> {
    let read = |k: &str| {
        let p = var(k).ok_or(format!("HUSHWATCH_INDEX_{k} is not set; see --help"))?;
        std::fs::File::open(p)
            .map(BufReader::new)
            .map_err(|e| format!("cannot read HUSHWATCH_INDEX_{k}: {e}"))
    };
    let certs = rustls_pemfile::certs(&mut read("TLS_CERT")?)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("certificate: {e}"))?;
    let key = rustls_pemfile::private_key(&mut read("TLS_KEY")?)
        .map_err(|e| format!("private key: {e}"))?
        .ok_or("the private key file holds no key")?;
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(|e| format!("certificate and key: {e}"))?;
    Ok(RustlsConfig::from_config(Arc::new(cfg)))
}
