//! Stand-ins for the two firewalls, over real HTTP. They take only what the
//! published descriptions of the two APIs allow, and note everything else.
#![allow(dead_code)]

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub struct Asked {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Value,
}

fn read(c: &TcpStream) -> Option<Asked> {
    let mut r = BufReader::new(c.try_clone().ok()?);
    let mut first = String::new();
    r.read_line(&mut first).ok()?;
    let mut w = first.split_whitespace();
    let (method, path) = (w.next()?.to_string(), w.next()?.to_string());
    let mut headers = BTreeMap::new();
    loop {
        let mut h = String::new();
        r.read_line(&mut h).ok()?;
        let Some((k, v)) = h.trim().split_once(':') else {
            break;
        };
        headers.insert(k.to_lowercase(), v.trim().to_string());
    }
    let n = headers.get("content-length").and_then(|n| n.parse().ok());
    let mut body = vec![0; n.unwrap_or(0)];
    r.read_exact(&mut body).ok()?;
    let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
    Some(Asked {
        method,
        path,
        headers,
        body,
    })
}

/// `None` closes the connection without an answer.
pub fn serve(f: impl Fn(Asked) -> Option<(u16, Value)> + Send + Sync + 'static) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let f = Arc::new(f);
    std::thread::spawn(move || {
        for c in l.incoming() {
            let (Ok(mut c), f) = (c, f.clone()) else {
                continue;
            };
            std::thread::spawn(move || {
                let Some((status, v)) = read(&c).and_then(|a| f(a)) else {
                    return;
                };
                let v = v.to_string();
                let _ = write!(
                    c,
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{v}",
                    v.len()
                );
            });
        }
    });
    url
}

/// What to do to the program when it asks for a change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kill {
    BeforeDoing,
    AfterDoing,
}

#[derive(Default)]
pub struct Shelf {
    pub decisions: Vec<Decision>,
    next: i64,
    /// How often each address was blocked, by any request.
    pub made: BTreeMap<String, u32>,
    pub requests: Vec<String>,
    /// What the description does not allow.
    pub wrong: Vec<String>,
    /// Takes requests and never answers.
    pub hang: bool,
    pub kill: Option<(&'static str, Kill)>,
    pub pid: Option<u32>,
    pub killed: u32,
    /// Tokens given out so far, and those of them that have expired. As with the
    /// real one, a new token does not end the older ones.
    pub tokens: u32,
    pub expired: u32,
    // UniFi's.
    pub items: Vec<Value>,
    pub policy: Value,
}

#[derive(Clone)]
pub struct Decision {
    pub id: i64,
    pub message: String,
    pub origin: String,
    pub scenario: String,
    pub address: String,
    pub until: Instant,
}

#[derive(Clone, Default)]
pub struct Stand(Arc<Mutex<Shelf>>);

pub fn kill(pid: u32) {
    let r = std::process::Command::new("kill")
        .args(["-9", &pid.to_string()])
        .status();
    assert!(r.unwrap().success());
}

impl Stand {
    pub fn get(&self) -> MutexGuard<'_, Shelf> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn blocked(&self) -> Vec<String> {
        let now = Instant::now();
        let s = self.get();
        let there = s.decisions.iter().filter(|d| d.until > now);
        let mut v: Vec<String> = there.map(|d| d.address.clone()).collect();
        v.sort();
        v
    }

    /// Ends the program if this is the moment for it.
    fn moment(s: &mut Shelf, method: &str, when: Kill) -> bool {
        if s.kill != Some((leak(method), when)) {
            return false;
        }
        s.kill = None;
        s.killed += 1;
        kill(s.pid.unwrap());
        true
    }

    pub fn crowdsec(&self) -> String {
        let me = self.clone();
        serve(move |a| {
            {
                let mut s = me.get();
                s.requests.push(format!("{} {}", a.method, a.path));
                if s.hang {
                    drop(s);
                    std::thread::sleep(Duration::from_secs(60));
                    return None;
                }
            }
            let mut s = me.get();
            if Stand::moment(&mut s, &a.method, Kill::BeforeDoing) {
                return None;
            }
            let r = s.crowdsec(&a);
            if Stand::moment(&mut s, &a.method, Kill::AfterDoing) {
                return None;
            }
            Some(r)
        })
    }

    pub fn unifi(&self) -> String {
        {
            let mut s = self.get();
            s.items = vec![address("192.0.2.1")];
            s.policy = policy();
        }
        let me = self.clone();
        serve(move |a| {
            let mut s = me.get();
            s.requests.push(format!("{} {}", a.method, a.path));
            if Stand::moment(&mut s, &a.method, Kill::BeforeDoing) {
                return None;
            }
            let r = s.unifi(&a);
            if Stand::moment(&mut s, &a.method, Kill::AfterDoing) {
                return None;
            }
            Some(r)
        })
    }
}

fn leak(m: &str) -> &'static str {
    ["GET", "POST", "PUT", "DELETE"]
        .into_iter()
        .find(|x| *x == m)
        .unwrap_or("?")
}

fn seconds(d: &str) -> Option<u64> {
    d.strip_suffix('s')?.parse().ok()
}

impl Shelf {
    fn bad(&mut self, why: String) -> (u16, Value) {
        self.wrong.push(why.clone());
        (400, json!({"message": why}))
    }

    /// `localapi_swagger.yaml` of CrowdSec 1.8.2.
    fn crowdsec(&mut self, a: &Asked) -> (u16, Value) {
        let b = &a.body;
        let (path, query) = a.path.split_once('?').unwrap_or((&a.path, ""));
        if (a.method.as_str(), path) == ("POST", "/v1/watchers/login") {
            if b["machine_id"] != "tw-respond" || b["password"] != "secret" {
                return (403, json!({"message": "incorrect Username or Password"}));
            }
            self.tokens += 1;
            return (
                200,
                json!({"code": 200, "token": format!("t{}", self.tokens), "expire": "x"}),
            );
        }
        let token = a.headers.get("authorization");
        let token = token.and_then(|t| t.strip_prefix("Bearer t")?.parse().ok());
        if !token.is_some_and(|t: u32| t > self.expired && t <= self.tokens) {
            return (401, json!({"message": "cookie token is empty"}));
        }
        let now = Instant::now();
        match (a.method.as_str(), path) {
            ("POST", "/v1/alerts") => {
                let Some([alert]) = b.as_array().map(Vec::as_slice) else {
                    return self.bad("not one alert".into());
                };
                for k in [
                    "scenario",
                    "scenario_hash",
                    "scenario_version",
                    "message",
                    "events_count",
                    "start_at",
                    "stop_at",
                    "capacity",
                    "leakspeed",
                    "simulated",
                    "events",
                    "source",
                ] {
                    if alert[k].is_null() {
                        return self.bad(format!("alert without {k}"));
                    }
                }
                let Some([d]) = alert["decisions"].as_array().map(Vec::as_slice) else {
                    return self.bad("not one decision".into());
                };
                let text = |k: &str| d[k].as_str().unwrap_or_default().to_string();
                let secs = seconds(&text("duration")).filter(|s| (1..=86_400).contains(s));
                let one = text("value").parse::<IpAddr>().is_ok();
                let (Some(secs), true, "Ip", "ban") = (secs, one, &*text("scope"), &*text("type"))
                else {
                    return self.bad(format!("a decision that is not right: {d}"));
                };
                self.next += 1;
                *self.made.entry(text("value")).or_default() += 1;
                self.decisions.push(Decision {
                    id: self.next,
                    message: alert["message"].as_str().unwrap_or_default().into(),
                    origin: text("origin"),
                    scenario: text("scenario"),
                    address: text("value"),
                    until: now + Duration::from_secs(secs),
                });
                (201, json!([self.next.to_string()]))
            }
            ("GET", "/v1/alerts") => {
                if !query.contains("scenario=hushwatch%2Ftw-respond") || !query.contains("limit=0")
                {
                    return self.bad(format!("it asks for everything: {query}"));
                }
                let all = self
                    .decisions
                    .iter()
                    .filter(|d| d.scenario == "hushwatch/tw-respond");
                let one = |d: &Decision| {
                    let left = d.until.saturating_duration_since(now).as_secs();
                    let left = if left == 0 {
                        "-1s".into()
                    } else {
                        format!("{}m{}s", left / 60, left % 60)
                    };
                    json!({"message": d.message, "scenario": d.scenario, "decisions": [{
                        "id": d.id, "origin": d.origin, "scenario": d.scenario, "type": "ban",
                        "scope": "Ip", "value": d.address, "duration": left}]})
                };
                (200, all.map(one).collect())
            }
            ("DELETE", p) if p.starts_with("/v1/decisions/") => {
                let id = p.rsplit('/').next().and_then(|n| n.parse::<i64>().ok());
                let Some(d) = self.decisions.iter_mut().find(|d| Some(d.id) == id) else {
                    return (404, json!({"message": "object not found"}));
                };
                if d.origin != "hushwatch" {
                    let why = format!("it deletes somebody else's decision {}", d.id);
                    return self.bad(why);
                }
                d.until = now;
                (200, json!({"nbDeleted": "1"}))
            }
            (m, p) => self.bad(format!("no such call: {m} {p}")),
        }
    }

    /// UniFi's `openapi.json`, version 11.1.61.
    fn unifi(&mut self, a: &Asked) -> (u16, Value) {
        if a.headers.get("x-api-key").map(String::as_str) != Some("secret") {
            return (
                401,
                json!({"statusCode": 401, "code": "api.authentication.missing-credentials", "message": "Missing credentials"}),
            );
        }
        let list =
            format!("/proxy/network/integration/v1/sites/{SITE}/traffic-matching-lists/{LIST}");
        let policy =
            format!("/proxy/network/integration/v1/sites/{SITE}/firewall/policies/{POLICY}");
        match a.method.as_str() {
            "GET" if a.path == policy => (200, self.policy.clone()),
            "GET" if a.path == list => (200, self.list()),
            "PUT" if a.path == list => {
                let b = &a.body;
                let keys = b.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>());
                let mut keys = keys.unwrap_or_default();
                keys.sort();
                if keys != ["items", "name", "type"]
                    || b["type"] != "IPV4_ADDRESSES"
                    || b["name"] != "Blocked by hushwatch"
                {
                    return self.bad(format!("not a list: {b}"));
                }
                let items = b["items"].as_array().cloned().unwrap_or_default();
                let fits = |i: &Value| {
                    let v4 = i["value"]
                        .as_str()
                        .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok());
                    i["type"] == "IP_ADDRESS"
                        && v4.is_some()
                        && i.as_object().is_some_and(|o| o.len() == 2)
                };
                if items.is_empty() || !items.iter().all(fits) {
                    return self.bad(format!("items that are not right: {b}"));
                }
                for i in items.iter().filter(|i| !self.items.contains(i)) {
                    *self
                        .made
                        .entry(i["value"].as_str().unwrap().into())
                        .or_default() += 1;
                }
                self.items = items;
                (200, self.list())
            }
            m => self.bad(format!(
                "a call that is not described or not needed: {m} {}",
                a.path
            )),
        }
    }

    fn list(&self) -> Value {
        json!({"type": "IPV4_ADDRESSES", "id": LIST, "name": "Blocked by hushwatch", "items": self.items})
    }

    pub fn listed(&self) -> Vec<&str> {
        self.items
            .iter()
            .filter_map(|i| i["value"].as_str())
            .collect()
    }
}

pub const SITE: &str = "11111111-2222-3333-4444-555555555555";
pub const LIST: &str = "ffcdb32c-6278-4364-8947-df4f77118df8";
pub const POLICY: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

pub fn address(a: &str) -> Value {
    json!({"type": "IP_ADDRESS", "value": a})
}

/// The one the owner makes by hand.
pub fn policy() -> Value {
    json!({"id": POLICY, "index": 1, "name": "hushwatch", "enabled": true, "action": {"type": "BLOCK"},
        "source": {"zoneId": SITE, "trafficFilter": {"type": "IP_ADDRESS", "ipAddressFilter": {
            "type": "TRAFFIC_MATCHING_LIST", "matchOpposite": false, "trafficMatchingListId": LIST}}},
        "destination": {"zoneId": SITE}, "ipProtocolScope": {"ipVersion": "IPV4"},
        "loggingEnabled": true, "reportFlowEnabled": true, "metadata": {"origin": "USER_DEFINED"}})
}
