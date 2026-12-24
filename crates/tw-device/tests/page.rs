//! What the page gets, and orders from it.

mod common;

use common::*;
use serde_json::{Value, json};
use tw_device::{Done, Order, Request, Settings};
use tw_event::Mac;
use tw_ingest::Format;

/// An address outside.
const OUT: &str = "203.0.113.80";

fn request(id: &str, order: Order) -> Request {
    let v = json!({"id": id, "by": "owner", "order": order});
    serde_json::from_value(v).unwrap()
}

fn confirm(mac: Mac, name: Option<&str>) -> Order {
    let name = name.map(Into::into);
    Order::Confirm { mac, name }
}

impl Sim {
    fn view(&self) -> tw_device::View {
        let s = self.b().register().snapshot();
        s.view(self.wall())
    }
    fn of(&self, m: Mac) -> Value {
        let v = self.view();
        let mut all = v.devices.into_iter();
        all.find(|d| d["mac"] == json!(m)).unwrap()
    }
    /// Everything in the folder, as one text.
    fn files(&self) -> String {
        let dir = self.dir.path().join("devices");
        let all = std::fs::read_dir(dir).unwrap().map(|f| f.unwrap().path());
        let files = all.filter(|p| p.is_file());
        files
            .map(|p| {
                format!(
                    "{}\n{}\n",
                    p.display(),
                    std::fs::read_to_string(&p).unwrap()
                )
            })
            .collect()
    }
    fn done(&self) -> Vec<Done> {
        let (d, wait) = self.b().done();
        assert!(!wait);
        self.b().told(&d);
        d
    }
}

#[test]
fn a_view_says_what_is_known_and_how() {
    let mut s = Sim::new(Settings::default());
    let (a, b, phone) = (mac(false, 5), mac(false, 6), mac(true, 7));
    s.dhcp(a, "10.20.0.5", "lamp");
    s.tls("10.20.0.5", "a.example");
    s.conn((phone, "10.20.0.7"), (a, "10.20.0.5"), 80, 10);
    s.dhcp(phone, "10.20.0.7", "lamp");
    let v = s.view();
    let rows = v.head["devices"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    // Those with an address from a maker come first.
    assert_eq!(
        (&rows[0]["mac"], &rows[1]["made_up"]),
        (&json!(a), &json!(true))
    );
    assert_eq!(rows[0]["calls_itself"], "lamp");
    assert_eq!(
        (&rows[0]["address"], &rows[0]["disputed"]),
        (&json!("10.20.0.5"), &json!(false))
    );
    assert_eq!(
        (&rows[0]["confirmed"], &rows[0]["label"]),
        (&Value::Null, &Value::Null)
    );
    // The list says nothing about what a device does.
    assert!(!v.head.to_string().contains("a.example"));
    let d = s.of(a);
    assert_eq!(d["talks"][0]["name"], "a.example");
    assert_eq!(
        (&d["services"][0]["port"], &d["services"][0]["unsure"]),
        (&json!(80), &json!(false))
    );
    assert_eq!(d["addresses"][0]["how"], "given");
    assert_eq!(s.of(phone)["talks"][0]["device"], json!(a));
    // Suggested at both, and still two.
    assert_eq!(v.head["may_be"].as_array().unwrap().len(), 1);
    for m in [a, phone] {
        assert_eq!(s.of(m)["may_be"][0]["name"], "lamp");
    }
    // Two that use one address: it is nobody's, and both say so.
    s.conn((b, "10.20.0.5"), (mac(false, 1), OUT), 443, 10);
    for m in [a, b] {
        assert_eq!(s.of(m)["addresses"][0]["disputed"], true, "{}", s.of(m));
    }
    assert_eq!(s.of(phone)["addresses"][0]["disputed"], false);
}

#[test]
fn what_is_behind_a_router_is_not_its_own() {
    let mut s = Sim::new(Settings::default());
    let gw = mac(false, 1);
    s.dhcp(gw, "10.20.0.1", "gateway");
    for i in 0..9 {
        s.conn(
            (gw, &format!("10.30.0.{}", i + 1)),
            (mac(false, 5), "10.20.0.5"),
            80,
            10,
        );
    }
    let d = s.of(gw);
    assert_eq!(d["passes_on"], true);
    assert_eq!(d["address"], "10.20.0.1");
    let how: Vec<&Value> = d["addresses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| &a["how"])
        .collect();
    assert!(
        how.contains(&&json!("behind")) && !how.contains(&&json!("seen")),
        "{d}"
    );
}

#[test]
fn guests_are_numbers_and_nothing_else() {
    let set = Settings {
        guest_networks: vec!["10.50.0.0/24".parse().unwrap()],
        ..Settings::default()
    };
    let mut s = Sim::new(set);
    s.dhcp(mac(false, 5), "10.20.0.5", "lamp");
    for i in 0..3 {
        s.dhcp(mac(true, i), &format!("10.50.0.{}", i + 1), "private-name");
        s.tls(&format!("10.50.0.{}", i + 1), "private.example");
    }
    let v = s.view();
    assert_eq!(
        (&v.head["status"]["guests_today"], &v.head["guests_known"]),
        (&json!(3), &json!(true))
    );
    let text = v.head.to_string() + &json!(v.devices).to_string();
    for no in ["private", "10.50.", &mac(true, 1).to_string()] {
        assert!(!text.contains(no), "{no}");
    }
}

#[test]
fn a_change_leaves_a_trace_of_who_and_when() {
    let mut s = Sim::new(Settings::default());
    let a = mac(false, 5);
    s.dhcp(a, "10.20.0.5", "lamp");
    s.b().ask(request("1", confirm(a, None)));
    assert!(s.b().done().1, "it waits");
    s.work(false);
    s.secs += 60;
    s.b().ask(request("2", confirm(a, Some("Hall lamp"))));
    s.work(false);
    let d = s.done();
    assert!(d.len() == 2 && d.iter().all(|d| d.done), "{d:?}");
    assert!(d[1].text.contains("Hall lamp"));
    assert_eq!(s.done(), []);
    s.restart();
    let c = s.of(a)["changes"].clone();
    let at = |i: usize| (c[i]["what"].clone(), c[i]["by"].clone(), c[i]["at"].clone());
    assert_eq!(
        at(0),
        (json!("confirmed"), json!("owner"), json!(WALL / 1000))
    );
    assert_eq!(
        at(1),
        (json!("named"), json!("owner"), json!(WALL / 1000 + 60_000))
    );
    assert_eq!(s.of(a)["confirmed"], json!(WALL / 1000));
}

#[test]
fn nothing_is_left_of_a_deleted_device_but_that_one_was_deleted() {
    let mut s = Sim::new(Settings::default());
    let (a, b) = (mac(false, 5), mac(false, 6));
    s.dhcp(a, "10.20.0.5", "lamp");
    s.dhcp(b, "10.20.0.6", "printer");
    s.tls("10.20.0.5", "a.example");
    s.conn((b, "10.20.0.6"), (a, "10.20.0.5"), 80, 10);
    s.b().ask(request("1", confirm(a, Some("Hall"))));
    s.b().ask(request("2", confirm(b, None)));
    s.b().ask(request("3", Order::Delete { mac: a }));
    s.work(false);
    assert!(s.done().iter().all(|d| d.done));
    let v = s.view();
    let text = v.head.to_string() + &json!(v.devices).to_string() + &s.files();
    let file = a.to_string().replace(':', "");
    for no in [
        "lamp",
        "Hall",
        "a.example",
        "10.20.0.5\"",
        &a.to_string(),
        &file,
    ] {
        assert!(!text.contains(no), "{no}: {text}");
    }
    let c = v.head["changes"].as_array().unwrap();
    let what: Vec<_> = c
        .iter()
        .map(|c| (&c["what"], &c["by"], c["mac"].is_null()))
        .collect();
    let (by, yes) = (&json!("owner"), true);
    let want = [json!("named"), json!("confirmed"), json!("deleted")];
    assert_eq!(
        what,
        [
            (&want[0], by, yes),
            (&want[1], by, false),
            (&want[2], by, yes)
        ]
    );
}

#[test]
fn an_order_is_carried_out_once_however_often_it_comes() {
    let mut s = Sim::new(Settings::default());
    let a = mac(false, 5);
    s.dhcp(a, "10.20.0.5", "lamp");
    let delete = || request("7", Order::Delete { mac: a });
    s.b().ask(delete());
    s.b().ask(delete());
    s.work(false);
    s.b().ask(delete());
    assert_eq!(s.done().len(), 1);
    // The answer got lost, the engine was started again, and the device is back.
    s.restart();
    s.dhcp(a, "10.20.0.5", "lamp");
    s.b().ask(delete());
    s.work(false);
    assert!(s.done()[0].done);
    assert!(s.get(a).is_some());
    assert_eq!(s.view().head["changes"].as_array().unwrap().len(), 1);
    // One that is not there is noted too, or a crash at the wrong moment would
    // hide who deleted a device.
    s.b()
        .ask(request("8", Order::Delete { mac: mac(false, 9) }));
    s.work(false);
    assert!(!s.done()[0].done);
    let v = s.view();
    assert_eq!(v.head["changes"][1]["what"], "missing");
    assert!(!v.head.to_string().contains(&mac(false, 9).to_string()));
}

#[test]
fn the_trace_and_the_queue_have_an_end() {
    let mut s = Sim::new(Settings::default());
    let a = mac(false, 5);
    s.dhcp(a, "10.20.0.5", "lamp");
    for i in 0..700 {
        s.b().ask(request(&i.to_string(), confirm(a, None)));
        if i % 50 == 0 {
            s.work(false);
        }
    }
    s.work(false);
    assert_eq!(s.view().head["changes"].as_array().unwrap().len(), 500);
    for i in 1000..1500 {
        s.b().ask(request(&i.to_string(), confirm(a, None)));
    }
    s.b().told(&s.b().done().0);
    s.work(false);
    assert_eq!(s.done().len(), 100);
}

#[test]
fn an_order_is_not_answered_before_it_is_on_the_disk() {
    let mut s = Sim::new(Settings::default());
    let a = mac(false, 5);
    s.dhcp(a, "10.20.0.5", "lamp");
    s.work(true);
    // A folder where its new file should be.
    let block = format!("devices/{}.json.new", a.to_string().replace(':', ""));
    let block = s.dir.path().join(block);
    std::fs::create_dir(&block).unwrap();
    s.b().ask(request("1", confirm(a, Some("x"))));
    s.work(false);
    assert_eq!(s.b().done(), (vec![], true));
    std::fs::remove_dir(&block).unwrap();
    s.work(false);
    assert!(s.done()[0].done);
    s.restart();
    assert_eq!(s.get(a).unwrap().label.as_deref(), Some("x"));
}

#[test]
fn hostile_names_stay_short_and_are_what_they_claim_only() {
    let mut s = Sim::new(Settings::default());
    let a = mac(false, 5);
    let evil = "\u{202e}<img src=x onerror=alert(1)>\u{0}\u{200b}";
    let long = "x".repeat(5000);
    s.dhcp(a, "10.20.0.5", evil);
    s.dhcp(a, "10.20.0.5", &long);
    s.say(
        Format::ZeekDhcp,
        json!({"ts": s.ts(), "uids": [], "mac": a, "host_name": evil, "msg_types": ["<b>".repeat(999)]}),
    );
    let d = s.of(a);
    assert!(d.to_string().len() < 2000, "{d}");
    for n in d["names"].as_array().unwrap() {
        assert_eq!(n["by"], "itself");
        assert!(n["text"].as_str().unwrap().len() <= 70);
    }
    assert!(!d.to_string().contains('\u{202e}') && !d.to_string().contains('\u{200b}'));
}
