//! Writes detections and the engine's own counters to hushwatch-index.

use crate::config;
use crate::keep::{self, Kept};
use base64::Engine as _;
use serde_json::{Value, json};
use sha1::{Digest, Sha1};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;
use tw_rules::Detection;
use ureq::tls::{PemItem, RootCerts, TlsConfig, parse_pem};

pub struct Client {
    agent: ureq::Agent,
    url: String,
    auth: String,
}

/// Most detections, and about how many bytes, in one request.
const MOST: usize = 200;
const MOST_BYTES: usize = 4 << 20;
/// Stored detections looked at in one request, and most bytes of an answer.
const LOOK: usize = 50;
const ANSWER: u64 = 64 << 20;

fn time(ts_micros: i64) -> jiff::Timestamp {
    jiff::Timestamp::from_microsecond(ts_micros).unwrap_or_default()
}

/// The index for a detection written now. The time in an event is whatever
/// its sender says, and must not choose an index that retention would keep
/// for ever or remove at once. Within the last days it is used (see
/// [`Doc::lasting`]), so that a detection found again after a restart gets the
/// same index.
fn index_name(ts_micros: i64, days: i64, now: i64) -> String {
    let recent = (now - days * 86_400_000_000..=now).contains(&ts_micros);
    let day = time(if recent { ts_micros } else { now });
    format!("hushwatch-detections-{}", day.strftime("%Y.%m.%d"))
}

pub fn now_micros() -> i64 {
    jiff::Timestamp::now().as_microsecond()
}

/// The same finding always gets the same id, so writing it twice stores it
/// once.
pub fn id(d: &Detection) -> String {
    let mut h = Sha1::new();
    h.update(format!("{}\n{}\n{}", d.rule, d.entity, d.ts_micros));
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn document(d: &Detection) -> Value {
    let t = time(d.ts_micros).strftime("%Y-%m-%dT%H:%M:%S%.3fZ");
    json!({
        "@timestamp": t.to_string(),
        "rule": d.rule,
        "confidence": d.confidence,
        "entity": d.entity,
        "summary": d.summary,
        "counted": d.counted,
        "observed": d.observed,
        "threshold": d.threshold,
        "window_secs": d.window_secs,
        "weight": d.weight,
        "values": d.values,
        "evidence": d.evidence,
        "mode": "log-only",
    })
}

/// A detection as it is sent.
#[derive(Clone, Debug)]
pub struct Doc {
    id: String,
    ts_micros: i64,
    /// For how many days that chooses the index.
    days: i64,
    pub body: String,
    /// The same without evidence, for when that is refused. Made from the
    /// detection itself, not from `body`: evidence can hold what cannot be
    /// read back.
    bare: Option<String>,
}

impl Doc {
    pub fn new(d: &Detection) -> Doc {
        let mut v = document(d);
        let body = v.to_string();
        v["evidence"] = json!([]);
        v["evidence_refused"] = true.into();
        Doc {
            id: id(d),
            ts_micros: d.ts_micros,
            days: 1,
            body,
            bare: Some(v.to_string()),
        }
    }

    /// One that can still grow after a week. Its time must be one the engine has
    /// checked, not just what an event says. Otherwise a later version would
    /// be another document, in the index of another day.
    pub fn lasting(d: &Detection) -> Doc {
        Doc {
            days: 10,
            ..Doc::new(d)
        }
    }

    /// Bytes it takes in memory.
    pub fn size(&self) -> usize {
        self.body.len() + self.bare.as_ref().map_or(0, String::len)
    }
}

/// What became of the detections handed to [`Client::store`].
#[derive(Debug, Default)]
pub struct Stored {
    pub stored: u64,
    /// Of these, the ones whose evidence the index refused.
    pub without_evidence: u64,
    /// Not written, because the index has it already, or a stronger one.
    pub already: u64,
    /// Written without knowing what the index had.
    pub not_compared: u64,
    /// Refused for good, with the reason.
    pub refused: Vec<(Doc, String)>,
}

/// Whether sending the same again cannot help. A missing index or a wrong
/// password can be put right.
fn for_good(status: u16) -> bool {
    (400..500).contains(&status) && ![401, 403, 404, 408, 429].contains(&status)
}

struct Failed {
    for_good: bool,
    why: String,
}

impl From<String> for Failed {
    fn from(why: String) -> Failed {
        Failed {
            for_good: false,
            why,
        }
    }
}

// `ring` is chosen for its licence; see the index server's `main.rs`.
#[allow(deprecated)]
fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

impl Client {
    pub fn new(c: &config::Index) -> Result<Client, String> {
        let read =
            |p: &std::path::Path| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()));
        let password =
            String::from_utf8(read(&c.password_file)?).map_err(|_| "the password is not UTF-8")?;
        let cas: Vec<_> = parse_pem(&read(&c.ca_file)?)
            .filter_map(|i| match i {
                Ok(PemItem::Certificate(c)) => Some(c),
                _ => None,
            })
            .collect();
        if cas.is_empty() {
            return Err(format!("{} holds no certificate", c.ca_file.display()));
        }
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::new_with_certs(&cas))
            .unversioned_rustls_crypto_provider(Arc::new(provider()))
            .build();
        let agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .timeout_global(Some(Duration::from_secs(60)))
            .http_status_as_error(false)
            .build()
            .into();
        let auth = format!("{}:{}", c.user, password.trim_end());
        Ok(Client {
            agent,
            url: c.url.trim_end_matches('/').to_string(),
            auth: format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(auth)
            ),
        })
    }

    /// The status and the text of an answer.
    pub(crate) fn ask(&self, put: bool, path: &str, body: &str) -> Result<(u16, String), String> {
        let url = format!("{}{path}", self.url);
        let r = if put {
            self.agent.put(url)
        } else {
            self.agent.post(url)
        };
        let mut r = r
            .header("authorization", &self.auth)
            .header("content-type", "application/json")
            .send(body)
            .map_err(|e| e.to_string())?;
        let text = r.body_mut().with_config().limit(ANSWER).read_to_string();
        let text = match text {
            // Asking again would not make it shorter.
            Err(ureq::Error::BodyExceedsLimit(_)) => String::new(),
            t => t.map_err(|e| e.to_string())?,
        };
        Ok((r.status().as_u16(), text))
    }

    fn send(&self, put: bool, path: &str, body: &str) -> Result<Value, Failed> {
        let (status, text) = self.ask(put, path, body)?;
        if !(200..300).contains(&status) {
            return Err(Failed {
                for_good: for_good(status),
                why: format!("{status}: {}", text.chars().take(300).collect::<String>()),
            });
        }
        serde_json::from_str(&text).map_err(|e| Failed::from(e.to_string()))
    }

    /// Tells the index what the fields are. Evidence is kept but not
    /// indexed: it can hold any field of any source.
    pub fn prepare(&self) -> Result<(), String> {
        let word = json!({"type": "keyword"});
        let t = json!({
            "index_patterns": ["hushwatch-detections-*"],
            "template": {"mappings": {"properties": {
                "@timestamp": {"type": "date"}, "rule": word, "confidence": word, "entity": word,
                "summary": {"type": "text"}, "counted": word, "values": word, "mode": word,
                "observed": {"type": "long"}, "threshold": {"type": "long"}, "window_secs": {"type": "long"},
                "weight": {"type": "long"}, "earlier": {"type": "text"},
                "evidence": {"type": "object", "enabled": false}, "evidence_refused": {"type": "boolean"}
            }}}
        });
        self.send(
            true,
            "/_index_template/hushwatch-detections",
            &t.to_string(),
        )
        .map(|_| ())
        .map_err(|e| e.why)
    }

    /// Stores detections from the front of the queue until it is empty or
    /// the index cannot take more now; then the rest stays in the queue. One
    /// that is refused for good is tried without its evidence, and then
    /// handed back, so that it does not hold up the others.
    pub fn store(&self, queue: &mut VecDeque<Doc>, out: &mut Stored) -> Result<(), String> {
        let mut most = MOST;
        while !queue.is_empty() {
            let mut bytes = 0;
            let fits = queue.iter().take(most).take_while(|d| {
                bytes += d.body.len();
                bytes <= MOST_BYTES
            });
            let n = self.compare(queue, fits.count().max(1), out)?;
            if n == 0 {
                continue;
            }
            let answers = match self.write(&queue.make_contiguous()[..n]) {
                Ok(a) => a,
                Err(e) if !e.for_good => return Err(e.why),
                // Something in it is refused: find out what.
                Err(_) if n > 1 => {
                    most = n / 2;
                    continue;
                }
                Err(e) => vec![Err(e)],
            };
            most = (most * 2).min(MOST);
            let mut again = Vec::new();
            let mut later = None;
            for (mut d, a) in queue.drain(..n).zip(answers) {
                match a {
                    Ok(()) => {
                        out.stored += 1;
                        out.without_evidence += u64::from(d.bare.is_none());
                    }
                    Err(e) if !e.for_good => {
                        later = Some(e.why);
                        again.push(d);
                    }
                    Err(e) => match d.bare.take() {
                        Some(bare) => {
                            d.body = bare;
                            again.push(d);
                        }
                        None => out.refused.push((d, e.why)),
                    },
                }
            }
            for d in again.into_iter().rev() {
                queue.push_front(d);
            }
            if let Some(why) = later {
                return Err(why);
            }
        }
        Ok(())
    }

    /// Looks up what the index has of the first `n` detections, so that none is
    /// replaced by a weaker one. Those that it has are taken out, and the
    /// number of the others is returned. Only an index that is away stops this:
    /// one that cannot answer must not keep detections from being stored.
    fn compare(
        &self,
        queue: &mut VecDeque<Doc>,
        n: usize,
        out: &mut Stored,
    ) -> Result<usize, String> {
        let now = now_micros();
        let mut known: HashMap<(String, String), Result<Option<Value>, ()>> = HashMap::new();
        for docs in queue.make_contiguous()[..n].chunks(LOOK) {
            let name =
                |d: &Doc| json!({"_index": index_name(d.ts_micros, d.days, now), "_id": d.id});
            let body = json!({"docs": docs.iter().map(name).collect::<Vec<_>>()});
            let (status, text) = self.ask(false, "/_mget", &body.to_string())?;
            if status >= 500 || [401, 408, 429].contains(&status) {
                let text: String = text.chars().take(300).collect();
                return Err(format!("{status}: {text}"));
            }
            let ids: Vec<&str> = docs.iter().map(|d| d.id.as_str()).collect();
            for (d, s) in docs.iter().zip(keep::stored(&text, &ids)) {
                known.insert((index_name(d.ts_micros, d.days, now), d.id.clone()), s);
            }
        }
        let mut left = Vec::new();
        for mut d in queue.drain(..n) {
            let Some(s) = known.get_mut(&(index_name(d.ts_micros, d.days, now), d.id.clone()))
            else {
                left.push(d);
                continue;
            };
            match s {
                Ok(Some(s)) => match keep::keep(&d.body, s) {
                    Ok(Kept::Stored) => {
                        out.already += 1;
                        continue;
                    }
                    Ok(Kept::New) => {}
                    Ok(Kept::Both(b)) => {
                        d.bare = d.bare.map(|_| keep::bare(&b));
                        d.body = b.to_string();
                    }
                    Err(_) => out.not_compared += 1,
                },
                Ok(None) => {}
                Err(()) => out.not_compared += 1,
            }
            // Another version may follow in the same request.
            *s = serde_json::from_str(&d.body).map(Some).map_err(|_| ());
            left.push(d);
        }
        let n = left.len();
        for d in left.into_iter().rev() {
            queue.push_front(d);
        }
        Ok(n)
    }

    /// One request. Fails as a whole, or says what became of each.
    fn write(&self, docs: &[Doc]) -> Result<Vec<Result<(), Failed>>, Failed> {
        let now = now_micros();
        let mut body = String::new();
        for d in docs {
            let index = index_name(d.ts_micros, d.days, now);
            body += &json!({"index": {"_index": index, "_id": d.id}}).to_string();
            body.push('\n');
            body += &d.body;
            body.push('\n');
        }
        let r = self.send(false, "/_bulk", &body)?;
        let items = r["items"].as_array().filter(|i| i.len() == docs.len());
        let items = items.ok_or_else(|| Failed::from("the answer makes no sense".to_string()))?;
        let one = |i: &Value| {
            let i = &i["index"];
            match i["status"].as_u64().and_then(|s| u16::try_from(s).ok()) {
                Some(200..300) => Ok(()),
                s => Err(Failed {
                    for_good: s.is_some_and(for_good),
                    why: i["error"].to_string().chars().take(300).collect(),
                }),
            }
        };
        Ok(items.iter().map(one).collect())
    }

    pub fn status(&self, v: &Value) -> Result<(), String> {
        self.send(true, "/hushwatch-engine-status/_doc/engine", &v.to_string())
            .map(|_| ())
            .map_err(|e| e.why)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn f11_index_names_stay_near_the_clock() {
        const HOUR: i64 = 3_600_000_000;
        let now = 1_798_032_600_000_000; // 2026-12-23T13:30:00Z
        for (ts, day) in [
            (now, "2026.12.23"),
            (now - 14 * HOUR, "2026.12.22"),
            (now - 25 * HOUR, "2026.12.23"),
            (now + 1, "2026.12.23"),
            (i64::MAX, "2026.12.23"),
            (i64::MIN, "2026.12.23"),
        ] {
            let name = format!("hushwatch-detections-{day}");
            assert_eq!(index_name(ts, 1, now), name, "{ts}");
        }
        // A report about devices goes on for a week.
        let at = |ts| index_name(ts, 10, now);
        assert_eq!(at(now - 9 * 24 * HOUR), "hushwatch-detections-2026.12.14");
        assert_eq!(at(now - 11 * 24 * HOUR), "hushwatch-detections-2026.12.23");
    }
}
