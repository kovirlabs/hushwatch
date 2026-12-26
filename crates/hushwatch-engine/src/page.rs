//! The page about devices is shown by hushwatch-index. The engine is reached by
//! nobody, so it calls there: it hands over what the page shows, and takes and
//! answers the orders that were given on it.

use crate::index::{Client, now_micros};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::thread::sleep;
use std::time::{Duration, Instant};
use tw_device::{Book, Done, Request};

const PATH: &str = "/_hushwatch/devices/report";
/// How often it asks for orders, and hands over the whole record.
const CALL: Duration = Duration::from_secs(2);
const LIST: Duration = Duration::from_secs(60);
/// How often it looks whether an order is carried out.
const LOOK: Duration = Duration::from_millis(250);
/// After an index that knows no such page, or does not let the engine report.
const REFUSED: Duration = Duration::from_secs(60);

#[derive(Deserialize)]
struct Reply {
    #[serde(default)]
    orders: Vec<Request>,
    #[serde(default)]
    have_list: bool,
}

/// What was handed over last: when, and which version.
type Sent = Option<(Instant, u64)>;

/// What to say now: the text, the answers in it, and what is sent with it. The
/// answers only go with a record that shows what was done, so that the page
/// never has a device that it was told is deleted.
fn say(book: &Book, sent: Sent, more: More, wall: i64) -> (String, Vec<Done>, Sent) {
    let (mut done, _) = book.done();
    let due = |(t, v): (Instant, u64)| t.elapsed() >= LIST || v != book.version();
    let list = if !done.is_empty() || sent.is_none_or(due) {
        book.snapshot()
    } else {
        None
    };
    let Some(list) = list else {
        done.clear();
        return (json!({"done": []}).to_string() + "\n", done, sent);
    };
    let mut v = list.view(wall);
    for (name, what) in more {
        v.head[name] = what;
    }
    let mut text = json!({ "done": done }).to_string();
    for l in std::iter::once(&v.head).chain(&v.devices) {
        text += "\n";
        text += &l.to_string();
    }
    (text + "\n", done, Some((Instant::now(), list.version)))
}

/// What the page shows beside the devices, by name.
pub type More = [(&'static str, Value); 2];

/// Runs until `stop`. `more` says when each source was last heard, and whether kinds of
/// devices are used.
pub fn run(book: &Book, client: &Client, more: impl Fn() -> More, stop: &AtomicBool) {
    let mut sent = None;
    let mut next = Instant::now();
    let mut complained = false;
    while !stop.load(Relaxed) {
        let (done, _) = book.done();
        if Instant::now() < next && done.is_empty() {
            sleep(LOOK);
            continue;
        }
        let (text, done, now) = say(book, sent, more(), now_micros());
        let r = client.ask(false, PATH, &text);
        let (wait, why) = match r {
            Ok((200, t)) => match serde_json::from_str::<Reply>(&t) {
                Ok(r) => {
                    book.told(&done);
                    sent = now.filter(|_| r.have_list);
                    r.orders.into_iter().for_each(|o| book.ask(o));
                    (CALL, None)
                }
                Err(_) => (REFUSED, Some("the answer makes no sense".to_string())),
            },
            Ok((s, _)) => {
                let wait = if s < 500 { REFUSED } else { CALL * 5 };
                (wait, Some(format!("it answers {s}")))
            }
            Err(e) => (CALL * 5, Some(e)),
        };
        if let Some(why) = &why {
            // It may be another index by now, with nothing in it.
            sent = None;
            if !complained {
                eprintln!(
                    "hushwatch-engine: the index does not take the record of devices for its page: {why}"
                );
            }
            // Answers wait here, so they must not make this go round at once.
            let until = Instant::now() + wait;
            while Instant::now() < until && !stop.load(Relaxed) {
                sleep(LOOK);
            }
        }
        complained = why.is_some();
        next = Instant::now() + wait;
        // Also when there is an answer that cannot go yet.
        sleep(LOOK);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use tw_device::{Order, Settings};
    use tw_event::Mac;
    use tw_ingest::{Format, read_line};

    const A: Mac = Mac([0, 0, 0x5e, 0, 0x53, 1]);
    const B: Mac = Mac([0, 0, 0x5e, 0, 0x53, 2]);

    fn more() -> More {
        [("sources", json!({})), ("profiles", json!("off"))]
    }

    #[test]
    fn an_answer_only_goes_with_a_list_that_shows_it() {
        let dir = tempfile::tempdir().unwrap();
        let start = Instant::now();
        let wall = now_micros();
        let book = Book::open(dir.path(), Settings::default(), vec![], start).unwrap();
        let mut line = 0;
        let mut seen = |m: Mac| {
            line += 1;
            let l = json!({"ts": wall as f64 / 1e6, "uids": ["C"], "mac": m,
                "assigned_addr": format!("10.0.0.{line}"), "msg_types": ["ACK"]});
            let e = read_line(Format::ZeekDhcp, &l.to_string()).unwrap();
            book.see(("dhcp.log", line), &e, wall, start);
        };
        seen(A);
        seen(B);
        book.work(start, wall, start, true);
        let delete = |id: &str, mac| {
            let (id, by, order) = (id.into(), "owner".into(), Order::Delete { mac });
            book.ask(Request { id, by, order });
            book.work(start, wall, start, true);
        };
        delete("1", A);
        // A folder in the place of the file cannot be removed like one.
        let mut files = std::fs::read_dir(dir.path().join("devices")).unwrap();
        let is_b = |p: &PathBuf| {
            let t = std::fs::read_to_string(p).unwrap_or_default();
            t.contains(&B.to_string()) && !p.ends_with("general.json")
        };
        let file = files.find_map(|f| Some(f.unwrap().path()).filter(is_b));
        let file = file.expect("the file of the other device");
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        delete("2", B);

        // The first is done, but no list can show it without showing the second.
        assert_eq!(book.done().0.len(), 1);
        let (text, done, sent) = say(&book, None, more(), wall);
        assert_eq!(text, "{\"done\":[]}\n");
        assert!(done.is_empty() && sent.is_none());

        std::fs::remove_dir(&file).unwrap();
        book.work(start, wall, start, true);
        let (text, done, sent) = say(&book, None, more(), wall);
        assert_eq!((done.len(), text.lines().count()), (2, 2), "{text}");
        // An answer that got lost is given again, and at once.
        let (text, done, _) = say(&book, sent, more(), wall);
        assert_eq!((done.len(), text.lines().count()), (2, 2), "{text}");
        book.told(&done);
        let (text, ..) = say(&book, sent, more(), wall);
        assert_eq!(text.lines().count(), 1);
    }
}
