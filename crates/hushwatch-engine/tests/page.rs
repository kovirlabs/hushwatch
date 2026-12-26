//! The engine and the real index server: what the page gets, and what becomes
//! of the orders given on it. All data is made up.

use base64::Engine as _;
use hushwatch_engine::config::Config;
use hushwatch_engine::run::Engine;
use hushwatch_index_server::auth::Users;
use hushwatch_index_server::{App, http};
use hushwatch_index_store::store::{self, Store};
use serde_json::{Value, json};
use std::io::Write;
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

const LAMP: &str = "00:00:5e:00:53:05";
const PHONE: &str = "02:00:5e:00:53:06";

struct Index {
    at: SocketAddr,
    store: Arc<Store>,
    rt: tokio::runtime::Runtime,
}

impl Index {
    fn start(dir: &Path, at: Option<SocketAddr>, engine_role: &str) -> Index {
        let mut c = store::Config::new(dir);
        c.min_free = 0;
        let store = Store::open(c).unwrap();
        let users = format!(
            "reader:reader:reader-pass-1\nowner:owner:owner-pass-12\nengine:{engine_role}:engine-pass-1\n"
        );
        let app = App::new(store.clone(), Users::parse(&users).unwrap());
        let app = http::router(Arc::new(app)).into_make_service();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let any = "127.0.0.1:0".parse().unwrap();
        let end = Instant::now() + Duration::from_secs(10);
        let l = loop {
            match TcpListener::bind(at.unwrap_or(any)) {
                Ok(l) => break l,
                Err(e) => assert!(Instant::now() < end, "{e}"),
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        l.set_nonblocking(true).unwrap();
        let at = l.local_addr().unwrap();
        rt.spawn(async move { axum_server::from_tcp(l).unwrap().serve(app).await });
        Index { at, store, rt }
    }

    fn stop(self) {
        self.rt.shutdown_timeout(Duration::from_secs(1));
        self.store.close().unwrap();
    }

    fn ask(&self, who: &str, method: &str, path: &str, body: &str) -> (u16, Value) {
        let b = base64::engine::general_purpose::STANDARD.encode(who);
        let r = ureq::http::Request::builder()
            .method(method)
            .uri(format!("http://{}{path}", self.at))
            .header("authorization", format!("Basic {b}"))
            .header("content-type", "application/json")
            .header("x-hushwatch", "change");
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let mut a = agent.run(r.body(body.to_string()).unwrap()).unwrap();
        let t = a.body_mut().read_to_string().unwrap();
        let v = serde_json::from_str(&t).unwrap_or(Value::String(t));
        (a.status().as_u16(), v)
    }

    fn see(&self, path: &str) -> (u16, Value) {
        let p = format!("/_hushwatch/devices{path}");
        self.ask("reader:reader-pass-1", "GET", &p, "")
    }

    /// Gives an order and waits for what becomes of it.
    fn order(&self, path: &str, body: &str) -> Value {
        const OWNER: &str = "owner:owner-pass-12";
        let p = format!("/_hushwatch/devices/{path}");
        let (c, v) = self.ask(OWNER, "POST", &p, body);
        assert_eq!(c, 202, "{v}");
        let p = format!("/_hushwatch/devices/order/{}", v["order"].as_str().unwrap());
        until("an answer", || {
            let v = self.ask(OWNER, "GET", &p, "").1;
            (v["state"] != "waiting").then_some(v)
        })
    }
}

fn until<T>(what: &str, f: impl Fn() -> Option<T>) -> T {
    let end = Instant::now() + Duration::from_secs(40);
    loop {
        if let Some(x) = f() {
            return x;
        }
        assert!(Instant::now() < end, "still no {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn config(dir: &Path, at: SocketAddr) -> Config {
    let p = |n: &str| dir.join(n).display().to_string();
    std::fs::write(p("pw"), "engine-pass-1").unwrap();
    // Read, but not used without TLS.
    let pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    std::fs::write(p("ca"), pem).unwrap();
    let toml = format!(
        "state = '{}'\n[index]\nurl = 'http://{at}'\nuser = 'engine'\npassword_file = '{}'\nca_file = '{}'\n
        [[input]]\npath = '{}'\nformat = 'zeek-dhcp'\nsource = 'sensor'\n
        [[input]]\npath = '{}'\nformat = 'opencanary'\nsource = 'trap'\n",
        p("state"), p("pw"), p("ca"), p("dhcp.log"), p("trap.json")
    );
    std::fs::write(p("c.toml"), toml).unwrap();
    Config::read(&dir.join("c.toml")).unwrap()
}

fn say(dir: &Path) {
    let mut f = std::fs::File::create(dir.join("dhcp.log")).unwrap();
    for (mac, ip, name) in [(LAMP, "10.0.0.5", "lamp"), (PHONE, "10.0.0.6", "phone")] {
        let ts = jiff::Timestamp::now().as_microsecond() as f64 / 1e6;
        let l = json!({"ts": ts, "uids": ["C"], "mac": mac, "host_name": name,
            "assigned_addr": ip, "msg_types": ["REQUEST", "ACK"]});
        writeln!(f, "{l}").unwrap();
    }
    std::fs::write(dir.join("trap.json"), "").unwrap();
}

#[test]
fn the_page_shows_the_record_and_its_orders_change_it() {
    let d = tempfile::tempdir().unwrap();
    let i = Index::start(&d.path().join("index"), None, "engine");
    say(d.path());
    let e = Engine::start(config(d.path(), i.at)).unwrap();
    let rows = |i: &Index, n: usize| {
        until("list", || {
            let v = i.see("").1;
            (v["list"]["devices"].as_array()?.len() == n).then_some(v)
        })
    };
    until("engine", || i.see("").1["list"].is_object().then_some(()));
    // The first list can be from before the lines were read.
    let r = i.order(&format!("{LAMP}/confirm"), r#"{"name":"Hall"}"#);
    let r = if r["state"] == "done" {
        r
    } else {
        i.order(&format!("{LAMP}/confirm"), r#"{"name":"Hall"}"#)
    };
    assert_eq!(r["state"], "done", "{r}");
    let v = rows(&i, 2);
    assert_eq!(v["list"]["sources"]["sensor"]["state"], "heard", "{v}");
    assert_eq!(v["list"]["sources"]["trap"]["state"], "never_heard", "{v}");
    let (_, one) = i.see(&format!("/{LAMP}"));
    assert_eq!(one["label"], "Hall", "{one}");
    assert_eq!(one["changes"][0]["by"], "owner", "{one}");

    // What kind of device it is. Only the engine knows which there are.
    assert_eq!(v["list"]["kinds"].as_array().unwrap().len(), 12, "{v}");
    assert_eq!(v["list"]["profiles"], "off");
    let r = i.order(&format!("{LAMP}/kind"), r#"{"kind":"boat"}"#);
    assert_eq!(r["state"], "failed", "{r}");
    let r = i.order(&format!("{LAMP}/kind"), r#"{"kind":"light"}"#);
    assert_eq!(r["state"], "done", "{r}");
    assert_eq!(i.see(&format!("/{LAMP}")).1["kind"], "plug");

    // The index starts again and knows nothing: it is told all of it anew.
    let at = i.at;
    i.stop();
    let i = Index::start(&d.path().join("index"), Some(at), "engine");
    assert_eq!(i.see("").1["list"], Value::Null);
    rows(&i, 2);

    // What the command deletes goes from the page as well, and soon.
    let c = config(d.path(), i.at);
    let o = tw_device::Order::Delete {
        mac: PHONE.parse().unwrap(),
    };
    let t = Instant::now();
    tw_device::carry_out(&c.state, &c.devices, &c.rules.internal, &o).unwrap();
    let v = rows(&i, 1);
    assert!(t.elapsed() < Duration::from_secs(30));
    assert!(!v.to_string().contains(PHONE), "{v}");
    assert_eq!(i.see(&format!("/{PHONE}")).0, 404);

    let r = i.order(&format!("{LAMP}/delete"), "");
    assert_eq!(r["state"], "done", "{r}");
    // At once: the answer and the new list come together.
    let v = i.see("").1;
    assert!(
        !v.to_string().contains("Hall") && !v.to_string().contains(LAMP),
        "{v}"
    );
    assert_eq!(i.see(&format!("/{LAMP}")).0, 404);
    let r = i.order(&format!("{LAMP}/delete"), "");
    assert_eq!(r["state"], "failed", "{r}");
    e.stop();
    i.stop();
}

#[test]
fn an_index_that_does_not_take_the_record_stops_nothing_else() {
    let d = tempfile::tempdir().unwrap();
    // As before this step: the engine was an admin.
    let i = Index::start(&d.path().join("index"), None, "admin");
    say(d.path());
    let touch = json!({"dst_host": "10.0.0.9", "dst_port": 22, "src_host": "10.0.0.1", "src_port": 50000,
        "logtype": 4002, "node_id": "c1", "utc_time": "2026-12-24 10:00:00", "logdata": {}});
    std::fs::write(d.path().join("trap.json"), format!("{touch}\n")).unwrap();
    let e = Engine::start(config(d.path(), i.at)).unwrap();
    until("detection", || {
        (e.status()["detections_stored"].as_u64()? > 0).then_some(())
    });
    assert_eq!(e.status()["devices"]["devices"], 1);
    assert_eq!(i.see("").1["list"], Value::Null);
    e.stop();
    i.stop();
}
