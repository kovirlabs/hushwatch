//! The real engine reads made-up connections and stores its reports in the real
//! index, over TLS, while the real program watches. Then journals are held against
//! that. The engine tells its status every 30 seconds, so this takes minutes.

use hushwatch_engine::config::Config;
use hushwatch_engine::run::Engine;
use hushwatch_index_server::auth::Users;
use hushwatch_index_server::{App, http};
use hushwatch_index_store::store::{self, Store};
use hushwatch_scorecard::index::{Access, Index};
use hushwatch_scorecard::journal::Journal;
use hushwatch_scorecard::judge::{Clock, Line, Settings, Verdict};
use hushwatch_scorecard::record::{self, Record};
use hushwatch_scorecard::time::{SECOND, now};
use hushwatch_scorecard::{Outcome, card, only_reads, read_journal};
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::io::Write as _;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

struct Site {
    dir: tempfile::TempDir,
    at: SocketAddr,
    rt: Option<tokio::runtime::Runtime>,
    stop: Arc<AtomicBool>,
    watcher: Option<std::thread::JoinHandle<()>>,
}

fn certificate(dir: &Path, name: &str) -> (String, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(vec![]).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca.self_signed(&key).unwrap();
    std::fs::write(dir.join(name), ca_cert.pem()).unwrap();
    let own = rcgen::KeyPair::generate().unwrap();
    let c = rcgen::CertificateParams::new(vec!["127.0.0.1".into()]).unwrap();
    let c = c.signed_by(&own, &rcgen::Issuer::new(ca, key)).unwrap();
    (c.pem(), own.serialize_pem())
}

#[allow(deprecated)]
fn tls(cert: &str, key: &str) -> axum_server::tls_rustls::RustlsConfig {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let ring = Arc::new(rustls::crypto::ring::default_provider());
    let c = rustls::ServerConfig::builder_with_provider(ring)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(cert.as_bytes()).unwrap()],
            PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
        )
        .unwrap();
    axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(c))
}

impl Site {
    fn start() -> Site {
        let dir = tempfile::tempdir().unwrap();
        let p = |n: &str| dir.path().join(n);
        let mut c = store::Config::new(p("index"));
        c.min_free = 0;
        let users = "reader:reader:reader-pass-1\nengine:engine:engine-pass-1\nadmin:admin:admin-pass-12\nowner:owner:owner-pass-12\n";
        let app = App::new(Store::open(c).unwrap(), Users::parse(users).unwrap());
        let app = http::router(Arc::new(app)).into_make_service();
        let (cert, key) = certificate(dir.path(), "ca.pem");
        certificate(dir.path(), "other-ca.pem");
        for u in ["reader", "engine", "admin", "owner"] {
            let pw = users
                .lines()
                .find_map(|l| l.strip_prefix(&format!("{u}:{u}:")));
            std::fs::write(p(u), pw.unwrap()).unwrap();
        }
        std::fs::write(p("conn.log"), "").unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let at = l.local_addr().unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let t = tls(&cert, &key);
        rt.spawn(async move { axum_server::from_tcp_rustls(l, t).unwrap().serve(app).await });
        // The program refuses other places in a repository, and this can be in one.
        repo(&p("repo"));
        std::fs::create_dir_all(p(OUT)).unwrap();
        let mut s = Site {
            dir,
            at,
            rt: Some(rt),
            stop: Arc::default(),
            watcher: None,
        };
        let index = s.index("reader");
        let stop = s.stop.clone();
        let mut out = std::fs::File::create(s.path(&format!("{OUT}/watch-1.jsonl"))).unwrap();
        s.watcher = Some(std::thread::spawn(move || {
            let done = || stop.load(Ordering::Relaxed);
            record::watch(&index, &mut out, Duration::from_secs(1), done, |_| ()).unwrap();
        }));
        s
    }

    fn path(&self, n: &str) -> PathBuf {
        self.dir.path().join(n)
    }

    fn index(&self, user: &str) -> Index {
        Index::new(&Access {
            url: format!("https://127.0.0.1:{}", self.at.port()),
            user: user.into(),
            password_file: self.path(user),
            ca_file: self.path("ca.pem"),
            timeout: Duration::from_secs(10),
        })
        .unwrap()
    }

    fn engine(&self) -> Engine {
        let p = |n: &str| self.path(n).display().to_string();
        let toml = format!(
            "state = '{}'\n[index]\nurl = 'https://{}'\nuser = 'engine'\npassword_file = '{}'\nca_file = '{}'\n
            [[input]]\npath = '{}'\nformat = 'zeek-conn'\nsource = 'sensor-zeek'\n
            [rules]\ninternal = ['192.0.2.0/24']\n",
            p("state"), self.at, p("engine"), p("ca.pem"), p("conn.log")
        );
        std::fs::write(p("c.toml"), toml).unwrap();
        Engine::start(Config::read(&self.path("c.toml")).unwrap()).unwrap()
    }

    fn conn(&self, at: i64, from: &str, to: &str, port: u16) {
        let ts = at as f64 / 1e6;
        let l = json!({"ts": ts, "uid": format!("C{at}{port}"), "id.orig_h": from, "id.orig_p": 40000,
            "id.resp_h": to, "id.resp_p": port, "proto": "tcp",
            "orig_l2_addr": card_of(from), "resp_l2_addr": card_of(to)});
        let mut f = std::fs::File::options()
            .append(true)
            .open(self.path("conn.log"))
            .unwrap();
        writeln!(f, "{l}").unwrap();
    }

    fn scan(&self, at: i64, from: &str, to: &str, ports: u16) {
        (0..ports).for_each(|p| self.conn(at + i64::from(p) * 10_000, from, to, 1000 + p));
    }

    /// Lets the network go on for so long: without it, nothing shows that the sensor works.
    fn go_on(&self, secs: u64) {
        let end = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < end {
            self.conn(now(), "192.0.2.100", "192.0.2.101", 443);
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// Lets the network go on until the engine has told its status after this time, and
    /// once more.
    fn until_told(&self, after: i64) {
        let index = self.index("reader");
        let end = Instant::now() + Duration::from_secs(150);
        let mut told = std::collections::BTreeSet::new();
        while told.len() < 2 {
            assert!(Instant::now() < end, "the engine does not tell its status");
            self.conn(now(), "192.0.2.100", "192.0.2.101", 443);
            told.extend(
                record::status(&index)
                    .ok()
                    .map(|s| s.at)
                    .filter(|t| *t > after),
            );
            std::thread::sleep(Duration::from_millis(500));
        }
        std::thread::sleep(Duration::from_secs(3));
    }

    fn record(&mut self) -> Record {
        self.stop.store(true, Ordering::Relaxed);
        self.watcher.take().unwrap().join().unwrap();
        let mut r = Record::default();
        r.read(&self.path(&format!("{OUT}/watch-1.jsonl"))).unwrap();
        r
    }

    fn table(&self, journal: &str, more: &[&str]) -> Output {
        std::fs::write(self.path("journal"), journal).unwrap();
        let mut c = Command::new(env!("CARGO_BIN_EXE_hushwatch-scorecard"));
        c.arg("table").arg(self.path("journal"));
        c.args(["--url", &format!("https://127.0.0.1:{}", self.at.port())]);
        c.arg("--password-file").arg(self.path("reader"));
        c.arg("--dir").arg(self.path(OUT));
        if !more.contains(&"--ca") {
            c.arg("--ca").arg(self.path("ca.pem"));
        }
        c.args(more).output().unwrap()
    }
}

/// A hardware address for each address.
fn card_of(a: &str) -> String {
    let last: u8 = a.rsplit('.').next().unwrap().parse().unwrap();
    format!("00:00:5e:00:53:{last:02x}")
}

/// A repository that ignores the same folder as hushwatch's own.
fn repo(p: &Path) {
    let o = Command::new("git").args(["init", "-q"]).arg(p).output();
    assert!(o.unwrap().status.success());
    std::fs::write(p.join(".gitignore"), "/deploy/local/\n").unwrap();
}

const OUT: &str = "repo/deploy/local/scorecard";
const SAME: &str =
    "[clock]\nhere = 2026-12-27T10:00:00.0Z\nhushwatch = 2026-12-27T10:00:00.0Z\nwithin = 1\n";

/// A step from `a` to `b`, in microseconds, as it is written down.
fn step(label: &str, kind: &str, a: i64, b: i64, from: &str, to: &str) -> String {
    let t = |t: i64| jiff::Timestamp::from_microsecond(t).unwrap().to_string();
    let t = |x: i64| {
        if t(x).contains('.') {
            t(x)
        } else {
            t(x).replace('Z', ".0Z")
        }
    };
    format!(
        "[step]\nlabel = {label}\nkind = {kind}\nsource = {from}\ntarget = {to}\nstart = {}\nend = {}\n",
        t(a),
        t(b)
    )
}

fn exact() -> Settings {
    Settings {
        sensor: 0,
        wait: Some(SECOND),
        ..Settings::default()
    }
}

fn judged(
    i: Result<&Index, String>,
    journal: &str,
    stated: Option<i64>,
    r: &Record,
    set: &Settings,
) -> Outcome {
    let j = Journal::read(journal.as_bytes(), |r| {
        now() - Clock::new(r, stated).ahead.from
    });
    let clock = Clock::new(&j.clocks, stated);
    card(i, &j, clock, r, set, vec![])
}

fn line<'a>(o: &'a Outcome, label: &str) -> &'a Line {
    let l = o.card.steps.iter().find(|l| l.label == label);
    l.unwrap_or_else(|| panic!("no {label} in {}", o.text))
}

fn is(o: &Outcome, label: &str, v: Verdict, why: &str) {
    let l = line(o, label);
    assert_eq!(l.verdict, v, "{}", o.text);
    assert!(
        why.is_empty() || l.why.iter().any(|w| w.contains(why)),
        "{why}: {}",
        o.text
    );
}

#[test]
fn what_became_of_each_step() {
    use Verdict::*;
    let mut s = Site::start();
    s.conn(now(), "192.0.2.100", "192.0.2.101", 443);
    let engine = s.engine();
    s.until_told(0);
    let s1 = SECOND;
    // Everything below is dated from here on, one after the other.
    let t = now() + s1;
    let to = "192.0.2.10";
    s.go_on(24);
    s.scan(t, "192.0.2.66", to, 45);
    s.scan(t + 5 * s1, "192.0.2.66", to, 45);
    s.scan(t + 10 * s1, "192.0.2.66", "192.0.2.20", 45);
    s.scan(t, "192.0.2.67", to, 20);
    s.scan(t, "192.0.2.68", to, 45);
    // Another computer does it to the target of a step that is too small to be seen.
    s.scan(t, "192.0.2.90", "192.0.2.11", 45);
    s.scan(t, "192.0.2.69", "192.0.2.11", 5);
    // In no journal.
    s.scan(t + 15 * s1, "192.0.2.70", to, 45);
    s.scan(t + 20 * s1, "192.0.2.70", "192.0.2.12", 3);
    s.until_told(now() + 2 * s1);

    let r = s.record();
    let index = s.index("reader");
    let e = |k: i64| (t + k * s1, t + (k + 2) * s1);
    let journal = |shift: i64| {
        let mut j = String::new();
        let mut add = |label: &str, kind, k: i64, from: &str, to: &str| {
            let (a, b) = e(k);
            j.push_str(&step(label, kind, a - shift, b - shift, from, to));
        };
        add("big", "port-scan", 0, "192.0.2.66", to);
        add("again", "port-scan", 5, "192.0.2.66", to);
        add("other target", "port-scan", 10, "192.0.2.66", "192.0.2.20");
        add("small", "port-scan", 0, "192.0.2.67", to);
        add("one", "port-scan", 0, "192.0.2.68", to);
        add("two", "port-scan", 0, "192.0.2.68", to);
        add("beside", "port-scan", 0, "192.0.2.69", "192.0.2.11");
        add("wrong kind", "login-attempts", 0, "192.0.2.66", to);
        add("decoy", "decoy", 0, "192.0.2.67", to);
        add("new", "new-connection", 0, "192.0.2.67", to);
        add("part", "port-scan", 20, "192.0.2.70", "192.0.2.12");
        add("known", "new-device", 0, "192.0.2.100", "");
        add("free", "other", 0, "192.0.2.67", "192.0.2.13");
        add("see", "other", 0, "192.0.2.66", "192.0.2.13");
        j
    };
    let clocks = |ahead: i64| {
        let mut c = String::new();
        let there = jiff::Timestamp::from_second(1_798_365_600 + ahead).unwrap();
        let there = there.to_string().replace('Z', ".0Z");
        let _ = write!(
            c,
            "[clock]\nhere = 2026-12-27T10:00:00.0Z\nhushwatch = {there}\nwithin = 1\n"
        );
        c
    };
    assert_eq!(clocks(0), SAME);
    for ahead in [0, 7200, -7200] {
        let o = judged(
            Ok(&index),
            &(clocks(ahead) + &journal(ahead * s1)),
            None,
            &r,
            &exact(),
        );
        assert!(o.seen, "{}", o.text);
        is(&o, "big", Caught, "");
        let l = line(&o, "big");
        assert_eq!(
            (l.reports.len(), l.reports[0].rule.as_str()),
            (1, "port_sweep")
        );
        // The report says when the 40th port was tried, 0.39 s after the start; the
        // clocks are known to a second. The connections were told 24 s later.
        let d = l.reports[0].event_after_start.unwrap();
        assert_eq!((d.from, d.to), (-1, 2), "{}", o.text);
        let d = l.reports[0].stored_after_event.unwrap();
        assert!(d.from >= 15 && d.to <= 40, "{}", o.text);
        assert!(
            o.text.contains("a time below zero only shows how exactly"),
            "{}",
            o.text
        );
        is(
            &o,
            "again",
            CoveredByEarlier,
            "not reported again for 600 s",
        );
        is(&o, "other target", NotKnown, "another target");
        is(&o, "small", Missed, "");
        assert!(
            line(&o, "small")
                .notes
                .iter()
                .any(|n| n.contains("no trace"))
        );
        is(&o, "one", CaughtOrOther, "");
        assert_eq!(line(&o, "one").reports[0].fits_also, [6]);
        is(&o, "beside", Missed, "");
        assert_eq!(
            line(&o, "beside").something_else[0].about,
            "addr:192.0.2.90"
        );
        is(&o, "wrong kind", NotKnown, "read nothing from wazuh");
        let about: Vec<_> = line(&o, "wrong kind")
            .something_else
            .iter()
            .map(|r| (r.about.as_str(), r.note.contains("another kind")))
            .collect();
        assert_eq!(
            about,
            [("addr:192.0.2.66", true), ("addr:192.0.2.68", false)],
            "{}",
            o.text
        );
        is(&o, "decoy", NotKnown, "read nothing from opencanary");
        is(&o, "part", NotKnown, "another target");
        is(&o, "free", Missed, "");
        is(&o, "see", NotKnown, "see yourself");
        // The record of devices has the red node with its address.
        is(&o, "new", StillLearning, "");
        is(&o, "known", NotKnown, "the device was known already, since");
        // The first scan of .70 is in no step.
        assert_eq!(o.card.without_step.len(), 1, "{}", o.text);
        assert_eq!(o.card.without_step[0].about, "addr:192.0.2.70");
        assert_eq!(o.card.counts["port-scan"][&Missed], 2);
    }

    // The clocks differ, and nobody said so. What fits is still found if they differ
    // little, and nothing is called missed.
    for by in [60, -60, 3000, -3000] {
        let o = judged(Ok(&index), &journal(by * s1), None, &r, &exact());
        assert!(
            o.card.steps.iter().all(|l| l.verdict != Missed),
            "{}",
            o.text
        );
        let v = o.card.steps[0].verdict;
        assert_eq!(v != NotKnown, by.abs() == 60, "{by} {}", o.text);
        let why = if by < -120 {
            "in the future"
        } else {
            "clocks were not compared"
        };
        let l = &o.card.steps[3];
        assert!(l.why.iter().any(|w| w.contains(why)), "{}", o.text);
    }
    // Said, but not compared.
    let o = judged(Ok(&index), &journal(s1), Some(2 * s1), &r, &exact());
    is(&o, "small", Missed, "");

    // Nobody watched.
    let o = judged(
        Ok(&index),
        &(SAME.to_string() + &journal(0)),
        None,
        &Record::default(),
        &exact(),
    );
    is(&o, "big", Caught, "");
    assert!(line(&o, "big").reports[0].stored_after_start.is_none());
    is(&o, "again", CoveredByEarlier, "");
    is(&o, "small", NotKnown, "nobody watched");
    // The report could still come.
    let o = judged(
        Ok(&index),
        &(SAME.to_string() + &journal(0)),
        None,
        &r,
        &Settings::default(),
    );
    is(&o, "small", NotKnown, "ends at");

    // What is expected counts, and not the kind.
    let (a, b) = e(0);
    let mut j = SAME.to_string();
    let _ = writeln!(
        j,
        "{}expect = host_sweep",
        step("expected", "port-scan", a, b, "192.0.2.66", to)
    );
    let o = judged(Ok(&index), &j, None, &r, &exact());
    is(&o, "expected", Missed, "");
    assert_eq!(line(&o, "expected").something_else.len(), 2);

    // An alert of Wazuh that shows the step.
    let agent = s.index("engine");
    let when = jiff::Timestamp::from_microsecond(t + s1)
        .unwrap()
        .strftime("%Y-%m-%dT%H:%M:%S%.3f+0000")
        .to_string();
    let doc = json!({"timestamp": when, "rule": {"id": "5710", "description": "x\u{1b}[2Jy"}, "data": {"srcip": "192.0.2.67"}});
    store_alert(&s, &doc);
    drop(agent);
    let o = judged(
        Ok(&index),
        &(SAME.to_string() + &journal(0)),
        None,
        &r,
        &exact(),
    );
    let l = line(&o, "small");
    assert_eq!(l.alerts.as_ref().unwrap().of_source, 1, "{}", o.text);
    assert!(l.notes.iter().any(|n| n.contains("show the red node")));
    assert!(!o.text.contains('\u{1b}'));

    program(&mut s, &(SAME.to_string() + &journal(0)), engine);
}

fn store_alert(s: &Site, doc: &Value) {
    use base64::Engine as _;
    let ca = std::fs::read(s.path("ca.pem")).unwrap();
    let ca = ureq::tls::Certificate::from_pem(&ca).unwrap();
    #[allow(deprecated)]
    let ring = Arc::new(rustls::crypto::ring::default_provider());
    let tls = ureq::tls::TlsConfig::builder()
        .root_certs(ureq::tls::RootCerts::new_with_certs(&[ca]))
        .unversioned_rustls_crypto_provider(ring)
        .build();
    let a: ureq::Agent = ureq::Agent::config_builder().tls_config(tls).build().into();
    let auth = base64::engine::general_purpose::STANDARD.encode("admin:admin-pass-12");
    let put = |path: &str, v: &Value| {
        let r = a.put(format!("https://{}{path}", s.at));
        let r = r.header("authorization", format!("Basic {auth}"));
        r.header("content-type", "application/json")
            .send(v.to_string())
            .unwrap();
    };
    let word = json!({"type": "keyword"});
    put(
        "/_index_template/w",
        &json!({"index_patterns": ["wazuh-alerts-*"], "template": {"mappings":
        {"properties": {"timestamp": {"type": "date"}, "data": {"properties": {"srcip": word}}}}}}),
    );
    put("/wazuh-alerts-4.x-2026.12.27/_doc/1?refresh=true", doc);
}

/// The program itself: files, users, certificates, and an index that is gone.
fn program(s: &mut Site, journal: &str, engine: Engine) {
    let files = |s: &Site| {
        let all = std::fs::read_dir(s.path(OUT)).unwrap();
        let mut all: Vec<_> = all.map(|f| f.unwrap().path()).collect();
        // Not the whole path: the folder of the sources can be called like that.
        all.retain(|p| p.file_name().unwrap().to_str().unwrap().contains("card-"));
        all.sort();
        all
    };
    let o = s.table(journal, &["--wait", "1", "--sensor-within", "0"]);
    let out = String::from_utf8(o.stdout).unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{out}{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(
        out.contains("Port scan: many ports of one computer: 1 caught, "),
        "{out}"
    );
    assert!(
        !out.contains("reader-pass-1") && !out.contains('%'),
        "{out}"
    );
    let f = files(s);
    assert_eq!(f.len(), 2);
    #[cfg(unix)]
    for p in &f {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(p.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
    let v: Value = serde_json::from_slice(&std::fs::read(&f[0]).unwrap()).unwrap();
    assert_eq!(v["steps"][0]["verdict"], "caught");
    assert_eq!(v["steps"][0]["reports"][0]["rule"], "port_sweep");

    // A user who may write is refused before anything else is asked.
    let e = only_reads(&s.index("admin")).unwrap_err();
    assert!(e.contains("may change"), "{e}");
    // Nor one who may change what is noted of the devices.
    let e = only_reads(&s.index("owner")).unwrap_err();
    assert!(e.contains("may change"), "{e}");
    only_reads(&s.index("reader")).unwrap();
    let admin = s.path("admin").display().to_string();
    let as_admin = ["--user", "admin", "--password-file", &admin];
    // The password file is given twice, which is refused, too.
    assert_eq!(s.table(journal, &as_admin).status.code(), Some(2));

    // Another authority than that of the installation.
    let other = s.path("other-ca.pem").display().to_string();
    let o = s.table(journal, &["--ca", &other]);
    let out = String::from_utf8(o.stdout).unwrap();
    assert_eq!(o.status.code(), Some(3), "{out}");
    assert!(out.contains("the index could not be read"), "{out}");
    assert!(
        !out.contains("MISSED") && !out.contains("1 caught"),
        "{out}"
    );
    assert_eq!(files(s).len(), 4);

    engine.stop();
    s.rt.take()
        .unwrap()
        .shutdown_timeout(Duration::from_secs(1));
    let o = s.table(journal, &["--wait", "1"]);
    let out = String::from_utf8(o.stdout).unwrap();
    assert_eq!(o.status.code(), Some(3), "{out}");
    assert!(
        !out.contains("MISSED") && !out.contains("1 caught"),
        "{out}"
    );
}

#[test]
fn an_engine_that_was_stopped_has_missed_nothing() {
    let mut s = Site::start();
    s.conn(now(), "192.0.2.100", "192.0.2.101", 443);
    let engine = s.engine();
    s.until_told(0);
    engine.stop();
    std::thread::sleep(Duration::from_secs(20));
    let t = now();
    s.scan(t, "192.0.2.66", "192.0.2.10", 20);
    s.scan(t, "192.0.2.67", "192.0.2.10", 45);
    std::thread::sleep(Duration::from_secs(25));
    let engine = s.engine();
    s.until_told(now());
    let r = s.record();
    let mut set = exact();
    set.limits.gap = 40 * SECOND;
    let j = SAME.to_string()
        + &step(
            "small",
            "port-scan",
            t,
            t + SECOND,
            "192.0.2.66",
            "192.0.2.10",
        )
        + &step(
            "big",
            "port-scan",
            t,
            t + SECOND,
            "192.0.2.67",
            "192.0.2.10",
        );
    let o = judged(Ok(&s.index("reader")), &j, None, &r, &set);
    is(&o, "small", Verdict::NotKnown, "wrote no status between");
    // It read later what had piled up.
    is(&o, "big", Verdict::Caught, "");
    let d = line(&o, "big").reports[0].stored_after_start.unwrap();
    assert!(d.from >= 20, "{}", o.text);
    engine.stop();
}

#[test]
fn files_that_are_no_journal_and_places_that_do_not_fit() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("j");
    std::fs::write(&p, vec![b'a'; 5 << 20]).unwrap();
    assert!(
        read_journal(&p, None, now())
            .unwrap_err()
            .contains("too large")
    );
    std::fs::write(&p, [0u8, 0xff, b'\n', b'[', 0x1b, b'\n']).unwrap();
    let (j, c) = read_journal(&p, None, now()).unwrap();
    assert_eq!((j.steps.len(), j.bad_lines, c.known), (0, 2, false));

    let fit = |p: PathBuf| hushwatch_scorecard::fit_folder(&p);
    #[cfg(unix)]
    assert!(fit("/tmp/new/one".into()).is_ok());
    repo(&d.path().join("repo"));
    // Another repository with such a folder does not ignore it.
    repo(&d.path().join("other"));
    std::fs::write(d.path().join("other/.gitignore"), "*.txt\n").unwrap();
    assert!(fit(d.path().join("other/deploy/local/scorecard")).is_err());
    assert!(fit(d.path().join("repo/runs")).unwrap_err().contains("git"));
    assert!(fit(d.path().join("repo/deploy/local/scorecard")).is_ok());
    assert!(fit(d.path().join("repo/deploy/local/../../runs")).is_err());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(d.path().join("repo"), d.path().join("link")).unwrap();
        assert!(fit(d.path().join("link/runs")).is_err());
    }
}
