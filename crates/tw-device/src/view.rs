//! The record for the page: what is shown of each device, with everything
//! decided that needs the whole record to decide it.
//!
//! The texts in it come from strangers. They are short and hold no control
//! characters, and are otherwise what the devices said.

use crate::device::{Address, Days, Device, How, NamedBy, To, Whose, day_of, whose};
use crate::list::{day, latest, suggestions};
use crate::register::Change;
use crate::{Settings, Suggestion};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use tw_event::Mac;

/// About how many bytes a report may have before destinations are left out.
/// With the usual limits on devices it is not reached.
const MOST: usize = 32 << 20;

/// A copy of the record at one moment.
pub struct Snapshot {
    /// Another one after each change by the owner; see `Book::version`.
    pub version: u64,
    pub(crate) devices: Vec<Device>,
    pub(crate) watched: i64,
    pub(crate) set: Settings,
    pub(crate) status: Value,
    pub(crate) changes: Vec<Change>,
}

/// The report for the page.
pub struct View {
    /// All devices in short, and what belongs to none.
    pub head: Value,
    /// Everything about each device.
    pub devices: Vec<Value>,
}

/// Milliseconds, which is what a browser counts in.
fn ms(micros: i64) -> i64 {
    micros.div_euclid(1000)
}

fn change(c: &Change) -> Value {
    json!({"at": ms(c.at), "by": c.by, "what": c.what, "mac": c.mac, "kind": c.kind})
}

struct All<'a> {
    of: &'a Snapshot,
    wall: i64,
    routers: HashSet<Mac>,
    /// Who has or had an address, without the routers the settings name.
    users: HashMap<IpAddr, Vec<&'a Device>>,
}

impl All<'_> {
    fn disputed(&self, a: &Address) -> bool {
        let users = self.users.get(&a.addr).map_or(&[][..], |v| v);
        a.live(self.wall) && whose(users.iter().copied(), a.addr, self.wall) == Whose::Disputed
    }

    fn short(&self, d: &Device) -> Value {
        let router = self.routers.contains(&d.mac);
        let own = |a: &&Address| a.how == How::Given || !router;
        let a = d.addresses.iter().filter(own).max_by_key(|a| a.to);
        json!({
            "mac": d.mac,
            "made_up": d.mac.is_local(),
            "label": d.label,
            "confirmed": d.confirmed.map(ms),
            "single": d.single,
            "kind": d.kind,
            "first": ms(d.first),
            "last": ms(d.last),
            "calls_itself": latest(d, NamedBy::Itself),
            "gateway_calls_it": latest(d, NamedBy::Gateway),
            "address": a.map(|a| a.addr),
            "disputed": a.is_some_and(|a| self.disputed(a)),
            "passes_on": router,
        })
    }

    fn whole(&self, d: &Device, may: &[Suggestion]) -> Value {
        let router = self.routers.contains(&d.mac);
        // What was only seen with the hardware address of a router is not its own.
        let days = |mut v: Value, x: &Days| {
            v["first"] = day(x.first).into();
            v["last"] = day(x.last).into();
            v["unsure"] = (router && !x.given).into();
            v
        };
        let mut v = self.short(d);
        let names = d
            .names
            .iter()
            .map(|n| json!({"text": n.text, "by": n.by, "first": ms(n.first), "last": ms(n.last)}));
        v["names"] = names.collect();
        let addresses = d.addresses.iter().map(|a| {
            let how = match a.how {
                How::Given => "given",
                How::Seen if router => "behind",
                How::Seen => "seen",
            };
            json!({"address": a.addr, "how": how, "from": ms(a.from), "to": ms(a.to),
                "until": a.until.map(ms), "disputed": self.disputed(a)})
        });
        v["addresses"] = addresses.collect();
        v["passing"] = d.passing.as_ref().map_or(
            Value::Null,
            |p| json!({"first": ms(p.first), "last": ms(p.last)}),
        );
        v["dhcp"] = d.dhcp.as_ref().map_or(Value::Null, |h| {
            json!({"exchanges": h.exchanges, "last": ms(h.last), "lease_secs": h.lease_secs,
                "server": h.server, "requested": h.requested, "messages": h.messages})
        });
        let vlans = d.vlans.iter();
        v["vlans"] = vlans
            .map(|(id, last)| json!({"id": id, "last": ms(*last)}))
            .collect();
        let services = d.services.iter();
        v["services"] = services
            .map(|o| days(json!({"proto": o.proto, "port": o.port}), &o.days))
            .collect();
        let since = day_of(self.wall) - self.of.set.destination_days as i32;
        let mut talks: Vec<_> = d.talks.iter().filter(|t| t.days.last >= since).collect();
        talks.sort_by_key(|t| (-t.days.last, -t.days.first));
        let talks = talks.into_iter().map(|t| {
            let to = match &t.to {
                To::Name(n) => json!({ "name": n }),
                To::Address(a) => json!({ "address": a }),
                To::Device(m) => json!({"device": m, "behind": self.routers.contains(m)}),
            };
            days(to, &t.days)
        });
        v["talks"] = talks.collect();
        v["not_kept"] = d.not_kept.into();
        let may = may.iter().filter(|s| s.devices.contains(&d.mac));
        v["may_be"] = may.map(suggestion).collect();
        let changes = self.of.changes.iter();
        v["changes"] = changes
            .filter(|c| c.mac == Some(d.mac))
            .map(change)
            .collect();
        v
    }
}

fn suggestion(s: &Suggestion) -> Value {
    json!({"devices": s.devices, "name": s.name, "one_after_the_other": s.one_after_the_other})
}

impl Snapshot {
    /// What the page shows, at `wall`.
    pub fn view(&self, wall: i64) -> View {
        self.within(wall, MOST)
    }

    fn within(&self, wall: i64, most: usize) -> View {
        let set = &self.set;
        let mut users: HashMap<IpAddr, Vec<&Device>> = HashMap::new();
        for d in self
            .devices
            .iter()
            .filter(|d| !set.routers.contains(&d.mac))
        {
            for a in &d.addresses {
                let v = users.entry(a.addr).or_default();
                if !v.iter().any(|x| x.mac == d.mac) {
                    v.push(d);
                }
            }
        }
        let routers = self
            .devices
            .iter()
            .filter(|d| d.passes_on(set, self.watched));
        let all = All {
            of: self,
            wall,
            routers: routers.map(|d| d.mac).collect(),
            users,
        };
        let may = suggestions(&self.devices);
        let mut bytes = 0;
        let whole = self.devices.iter().map(|d| {
            let mut v = all.whole(d, &may);
            bytes += v.to_string().len();
            if bytes > most {
                v["talks"] = json!([]);
                v["left_out"] = true.into();
            }
            v
        });
        let devices = whole.collect();
        let head = json!({
            "made": ms(wall),
            "devices": self.devices.iter().map(|d| all.short(d)).collect::<Vec<_>>(),
            "may_be": may.iter().map(suggestion).collect::<Vec<_>>(),
            "status": self.status,
            "kinds": tw_profile::kinds(),
            "guests_known": !set.guest_networks.is_empty(),
            "destination_days": set.destination_days,
            "made_up_days": set.made_up_days,
            "changes": self.changes.iter().map(change).collect::<Vec<_>>(),
        });
        View { head, devices }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DAY;

    #[test]
    fn a_report_does_not_grow_without_end() {
        let mut d = Device::new(Mac([0, 0, 0x5e, 0, 0x53, 1]), 100 * DAY, 0);
        for i in 0..50 {
            let to = To::Name(format!("{i}.example"));
            d.talks_to(to, 100, true, 100, None);
        }
        let mut other = d.clone();
        other.mac = Mac([0, 0, 0x5e, 0, 0x53, 2]);
        let s = Snapshot {
            version: 0,
            devices: vec![d, other],
            watched: 0,
            set: Settings::default(),
            status: Value::Null,
            changes: vec![],
        };
        let n = |v: &Value| v["talks"].as_array().unwrap().len();
        let v = s.view(100 * DAY);
        assert_eq!((n(&v.devices[0]), n(&v.devices[1])), (50, 50));
        let v = s.within(100 * DAY, v.devices[0].to_string().len());
        assert_eq!((n(&v.devices[0]), n(&v.devices[1])), (50, 0));
        assert_eq!(v.devices[1]["left_out"], true);
        assert_eq!(v.devices[0]["left_out"], Value::Null);
    }
}
