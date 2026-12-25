//! UniFi, by its official Network API only (OpenAPI description of version
//! 11.1.61): reads one firewall policy, and reads and writes one traffic
//! matching list.
//!
//! The policy is made by hand and blocks what is in the list. It is looked at
//! before every block, and nothing is added while it is not exactly that. The
//! list belongs to this program: whatever else is in it is taken out. It must
//! not be empty, so one address nobody has stays in it. UniFi does not know
//! when a block is to end; that is up to the record here.

use crate::config::{self, secret};
use crate::firewall::{Block, Firewall, Held};
use crate::http::{Http, Trust};
use serde_json::{Value, json};
use std::net::IpAddr;
use tw_event::clean;
use ureq::http::Method;

pub struct Unifi {
    http: Http,
    key: String,
    list: String,
    policy: String,
    list_id: String,
    placeholder: IpAddr,
}

/// As in `8-4-4-4-12`, so that no other path can be written with it.
fn uuid(s: &str) -> Result<&str, String> {
    let parts: Vec<&str> = s.split('-').collect();
    let hex = |p: &&str| p.chars().all(|c| c.is_ascii_hexdigit());
    let fits = parts.iter().map(|p| p.len()).eq([8, 4, 4, 4, 12]) && parts.iter().all(hex);
    fits.then_some(s).ok_or_else(|| {
        format!(
            "[unifi] {:?} is no number of an object (UUID)",
            clean(s, 60)
        )
    })
}

impl Unifi {
    pub fn new(c: &config::Unifi) -> Result<Unifi, String> {
        let site = format!("/v1/sites/{}", uuid(&c.site)?);
        Ok(Unifi {
            http: Http::new(
                &c.url,
                Trust::of(c.ca_file.as_deref(), c.certificate_file.as_deref(), false)?,
            )?,
            key: secret(&c.key_file)?,
            list: format!("{site}/traffic-matching-lists/{}", uuid(&c.list)?),
            policy: format!("{site}/firewall/policies/{}", uuid(&c.policy)?),
            list_id: c.list.clone(),
            placeholder: c.placeholder.into(),
        })
    }

    fn ask(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Value, String> {
        let key = Some(("x-api-key", self.key.as_str()));
        let (status, v) = self.http.ask(method.clone(), path, key, body)?;
        if status != 200 {
            let said = clean(v["message"].as_str().unwrap_or(""), 200);
            return Err(format!("UniFi: {method} {path}: {status} {said}"));
        }
        Ok(v)
    }

    /// The list's name and its addresses.
    fn read(&self) -> Result<(String, Vec<IpAddr>), String> {
        let v = self.ask(Method::GET, &self.list, None)?;
        if v["type"] != "IPV4_ADDRESSES" {
            return Err("UniFi: the list is not one of IPv4 addresses".into());
        }
        let name = v["name"].as_str().ok_or("UniFi: the list has no name")?;
        let items = v["items"]
            .as_array()
            .ok_or("UniFi: the list has no items")?;
        let read = |i: &Value| {
            let one = i["value"].as_str().filter(|_| i["type"] == "IP_ADDRESS");
            one.and_then(|s| s.parse().ok()).ok_or_else(|| {
                "UniFi: the list holds something that is not a single address, so it was not made by this program".to_string()
            })
        };
        Ok((
            name.into(),
            items.iter().map(read).collect::<Result<_, _>>()?,
        ))
    }

    fn write(&self, name: &str, all: &[IpAddr]) -> Result<(), String> {
        let item = |a: &IpAddr| json!({"type": "IP_ADDRESS", "value": a.to_string()});
        let rest = all.iter().filter(|a| **a != self.placeholder);
        let items: Vec<Value> = std::iter::once(&self.placeholder)
            .chain(rest)
            .map(item)
            .collect();
        let v = json!({"type": "IPV4_ADDRESSES", "name": name, "items": items});
        self.ask(Method::PUT, &self.list, Some(&v)).map(|_| ())
    }

    /// Whether the policy blocks what is in the list, and only that.
    fn policy(&self) -> Result<(), String> {
        let v = self.ask(Method::GET, &self.policy, None)?;
        let from = &v["source"]["trafficFilter"];
        let which = &from["ipAddressFilter"];
        let checks = [
            (v["enabled"] == true, "is not switched on"),
            (v["action"]["type"] == "BLOCK", "does not block"),
            (
                from["type"] == "IP_ADDRESS"
                    && which["type"] == "TRAFFIC_MATCHING_LIST"
                    && which["trafficMatchingListId"] == self.list_id.as_str(),
                "does not go by this list as its source",
            ),
            (
                which["matchOpposite"] == false,
                "blocks everybody who is NOT in the list",
            ),
        ];
        match checks.iter().find(|(good, _)| !good) {
            Some((_, why)) => Err(format!(
                "UniFi: the policy {why}; nothing is added to the list"
            )),
            None => Ok(()),
        }
    }
}

impl Firewall for Unifi {
    fn name(&self) -> &'static str {
        "unifi"
    }

    fn takes(&self, a: IpAddr) -> Result<(), String> {
        if a == self.placeholder {
            return Err("it is the entry that stays in the list".into());
        }
        a.is_ipv4()
            .then_some(())
            .ok_or_else(|| "the UniFi list only holds IPv4 addresses".into())
    }

    fn make(&self, b: &Block) -> Result<(), String> {
        self.policy()?;
        let (name, mut all) = self.read()?;
        if !all.contains(&b.address) {
            all.push(b.address);
            self.write(&name, &all)?;
        }
        Ok(())
    }

    fn ours(&self) -> Result<Vec<Held>, String> {
        let (_, all) = self.read()?;
        let held = |a: IpAddr| Held {
            id: None,
            address: a,
            handle: a.to_string(),
        };
        let mine = all.into_iter().filter(|a| *a != self.placeholder);
        Ok(mine.map(held).collect())
    }

    fn lift(&self, h: &Held) -> Result<(), String> {
        let (name, mut all) = self.read()?;
        let n = all.len();
        all.retain(|a| *a != h.address);
        if all.len() == n {
            return Ok(());
        }
        self.write(&name, &all)
    }
}
