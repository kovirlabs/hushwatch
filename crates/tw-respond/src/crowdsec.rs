//! CrowdSec's local API, as a machine of its own (not as a bouncer, which can
//! only read). From `localapi_swagger.yaml` of CrowdSec 1.8.2:
//! `POST /v1/watchers/login`, `POST /v1/alerts`, `GET /v1/alerts` and
//! `DELETE /v1/decisions/{id}`.
//!
//! A block is an alert with one decision. The action's number is in the alert's
//! message, so that a block can be found again. Decisions of others, also
//! about the same address, are never touched.

use crate::clock::shown;
use crate::config::{self, secret};
use crate::firewall::{Block, Firewall, Held};
use crate::http::{Http, Trust};
use serde_json::{Value, json};
use std::net::IpAddr;
use std::sync::Mutex;
use tw_event::clean;
use ureq::http::Method;

/// Marks what is made here.
pub const SCENARIO: &str = "hushwatch/tw-respond";
const ORIGIN: &str = "hushwatch";
const MESSAGE: &str = "tw-respond action ";

pub struct Crowdsec {
    http: Http,
    machine: String,
    password: String,
    token: Mutex<Option<String>>,
}

impl Crowdsec {
    pub fn new(c: &config::Crowdsec) -> Result<Crowdsec, String> {
        let trust = Trust::of(
            c.ca_file.as_deref(),
            c.certificate_file.as_deref(),
            c.plain_http,
        )?;
        Ok(Crowdsec {
            http: Http::new(&c.url, trust)?,
            machine: c.machine.clone(),
            password: secret(&c.password_file)?,
            token: Mutex::new(None),
        })
    }

    fn sign_in(&self) -> Result<String, String> {
        let who =
            json!({"machine_id": self.machine, "password": self.password, "scenarios": [SCENARIO]});
        let (status, v) = (self.http).ask(Method::POST, "/v1/watchers/login", None, Some(&who))?;
        let token = v["token"].as_str().filter(|_| status == 200);
        let token = token.ok_or_else(|| format!("CrowdSec refuses the sign-in: {status}"))?;
        Ok(token.to_string())
    }

    fn ask(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Value, String> {
        let mut token = self.token.lock().unwrap_or_else(|e| e.into_inner());
        for fresh in [false, true] {
            if fresh || token.is_none() {
                *token = Some(self.sign_in()?);
            }
            let bearer = format!("Bearer {}", token.as_deref().unwrap_or(""));
            let auth = Some(("authorization", bearer.as_str()));
            let (status, v) = self.http.ask(method.clone(), path, auth, body)?;
            match status {
                200..=299 => return Ok(v),
                401 if !fresh => {}
                _ => {
                    let said = clean(v["message"].as_str().unwrap_or(""), 200);
                    return Err(format!("CrowdSec: {method} {path}: {status} {said}"));
                }
            }
        }
        Err("CrowdSec refuses the sign-in".into())
    }
}

impl Firewall for Crowdsec {
    fn name(&self) -> &'static str {
        "crowdsec"
    }

    fn takes(&self, _: IpAddr) -> Result<(), String> {
        Ok(())
    }

    fn make(&self, b: &Block) -> Result<(), String> {
        let now = shown(jiff::Timestamp::now().as_second());
        let address = b.address.to_string();
        let source = json!({"scope": "Ip", "value": address, "ip": address});
        let decision = json!({"origin": ORIGIN, "type": "ban", "scope": "Ip", "value": address,
            "duration": format!("{}s", b.secs), "scenario": SCENARIO});
        let alert = json!([{
            "scenario": SCENARIO, "scenario_hash": "", "scenario_version": "",
            "message": format!("{MESSAGE}{}", b.id), "events_count": 1,
            "start_at": now, "stop_at": now, "capacity": 0, "leakspeed": "0",
            "simulated": false, "events": [], "remediation": true,
            "source": source, "decisions": [decision],
        }]);
        self.ask(Method::POST, "/v1/alerts", Some(&alert))
            .map(|_| ())
    }

    fn ours(&self) -> Result<Vec<Held>, String> {
        // `limit=0` is all of them; without it only the last 100 come.
        let path = "/v1/alerts?scenario=hushwatch%2Ftw-respond&has_active_decision=true&limit=0";
        let v = self.ask(Method::GET, path, None)?;
        let none = vec![];
        let alerts = match &v {
            Value::Null => &none,
            Value::Array(a) => a,
            _ => return Err("CrowdSec: the answer makes no sense".into()),
        };
        let mut out = vec![];
        for a in alerts {
            let id = a["message"].as_str().and_then(|m| m.strip_prefix(MESSAGE));
            for d in a["decisions"].as_array().into_iter().flatten() {
                // Those that are over are listed too, with less than no time.
                let over = d["duration"].as_str().is_some_and(|s| s.starts_with('-'));
                if over || d["scenario"] != SCENARIO || d["origin"] != ORIGIN {
                    continue;
                }
                let address = d["value"].as_str().and_then(|s| s.parse().ok());
                let (Some(n), Some(address)) = (d["id"].as_i64(), address) else {
                    return Err("CrowdSec: a decision without number or address".into());
                };
                out.push(Held {
                    id: Some(id.unwrap_or("").into()),
                    address,
                    handle: n.to_string(),
                });
            }
        }
        Ok(out)
    }

    fn lift(&self, h: &Held) -> Result<(), String> {
        let path = format!("/v1/decisions/{}", h.handle);
        match self.ask(Method::DELETE, &path, None) {
            Err(e) if e.contains(": 404 ") => Ok(()),
            r => r.map(|_| ()),
        }
    }
}
