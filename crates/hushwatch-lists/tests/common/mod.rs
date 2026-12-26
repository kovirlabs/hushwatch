//! A source of lists on this machine, which answers as badly as a test wants. Every list is
//! made up.
#![allow(dead_code)]

use rcgen::{CertificateParams, KeyPair};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub type Stream = StreamOwned<ServerConnection, TcpStream>;

/// In memory where that is possible: each note is forced to the disk, and a busy one can take
/// longer for that than a test has.
pub fn folder() -> tempfile::TempDir {
    let d = tempfile::tempdir_in("/dev/shm").or_else(|_| tempfile::tempdir());
    d.unwrap()
}

pub struct Server {
    /// Such as `127.0.0.1:4711`.
    pub at: String,
    pub ca: PathBuf,
    /// The heads of all questions.
    pub asked: Arc<Mutex<Vec<String>>>,
}

impl Server {
    pub fn asked(&self) -> usize {
        self.asked.lock().unwrap().len()
    }

    pub fn last(&self) -> String {
        let last = self.asked.lock().unwrap().last().cloned();
        last.unwrap_or_default().to_lowercase()
    }
}

/// `answer` gets the head of the question, how many came before it, and the connection.
pub fn serve(
    dir: &Path,
    answer: impl Fn(&str, usize, &mut Stream) + Send + Sync + 'static,
) -> Server {
    let key = KeyPair::generate().unwrap();
    let names = vec!["127.0.0.1".to_string(), "localhost".into()];
    let cert = CertificateParams::new(names)
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let ca = dir.join("ca.pem");
    std::fs::write(&ca, cert.pem()).unwrap();
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key.into())
        .unwrap();
    let config = Arc::new(config);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = l.local_addr().unwrap().to_string();
    let asked = Arc::new(Mutex::new(vec![]));
    let (kept, answer) = (asked.clone(), Arc::new(answer));
    std::thread::spawn(move || {
        for c in l.incoming() {
            let (config, kept, answer) = (config.clone(), kept.clone(), answer.clone());
            std::thread::spawn(move || {
                let conn = ServerConnection::new(config).unwrap();
                let mut r = BufReader::new(StreamOwned::new(conn, c.unwrap()));
                let mut head = String::new();
                loop {
                    let mut line = String::new();
                    match r.read_line(&mut line) {
                        Ok(n) if n > 2 => head += &line,
                        Ok(2) => break,
                        // It did not want to talk, such as with a wrong certificate.
                        _ => return,
                    }
                }
                let n = {
                    let mut all = kept.lock().unwrap();
                    all.push(head.clone());
                    all.len() - 1
                };
                answer(&head, n, r.get_mut());
            });
        }
    });
    Server { at, ca, asked }
}

/// Ends the connection as TLS wants it, so that the other side knows that this was all.
pub fn end(s: &mut Stream) {
    s.conn.send_close_notify();
    let _ = s.flush();
}

pub fn say(s: &mut Stream, status: u16, more: &str, body: &str) {
    let n = body.len();
    let _ = write!(
        s,
        "HTTP/1.1 {status} X\r\n{more}content-length: {n}\r\nconnection: close\r\n\r\n{body}"
    );
    end(s);
}

pub fn list(ips: &[&str]) -> String {
    let one = |ip: &&str| {
        format!("\"2026-11-30 10:00:00\",\"{ip}\",\"8443\",\"online\",\"2026-12-01\",\"Made Up\"\n")
    };
    let head =
        "\"first_seen_utc\",\"dst_ip\",\"dst_port\",\"c2_status\",\"last_online\",\"malware\"\n";
    format!("{head}{}", ips.iter().map(one).collect::<String>())
}
