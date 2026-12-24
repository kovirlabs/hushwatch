//! One index: its mapping, the writes not yet searchable, and its Tantivy
//! index.

use crate::dir::SoftDirectory;
use crate::error::{Error, Result};
use crate::mapping::{Mapping, NESTED_PREFIX, Parsed, Val};
use crate::shares::{self, Ledger, Limits, Shares, Source};
use crate::templates::{self, Tag};
use crate::text::Words;
use crate::wal::write_durable;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, Weak};
use std::time::{Duration, Instant};
use tantivy::indexer::UserOperation;
use tantivy::schema::{
    FAST, Field, IndexRecordOption, JsonObjectOptions, OwnedValue, STORED, STRING, Schema,
    TextFieldIndexing, TextOptions, Value as _,
};
use tantivy::store::{Compressor, ZstdCompressor};
use tantivy::tokenizer::TextAnalyzer;
use tantivy::{
    Index, IndexReader, IndexSettings, IndexWriter, ReloadPolicy, Searcher, TantivyDocument, Term,
};

/// The Tantivy fields. They are the same for every index; a document's own
/// fields are paths inside the JSON ones.
#[derive(Clone, Copy, Debug)]
pub struct Fields {
    pub id: Field,
    pub seq: Field,
    pub ver: Field,
    pub src: Field,
    /// Paths with a value but no column: text, objects, nested objects.
    pub present: Field,
    /// Strings matched whole, addresses included.
    pub kw: Field,
    /// Strings split into words.
    pub txt: Field,
    /// Numbers, dates (milliseconds) and booleans (0 and 1), column only.
    pub num: Field,
    /// Words of every value.
    pub all: Field,
}

fn schema() -> (Schema, Fields) {
    let mut b = Schema::builder();
    let words = |o| {
        TextFieldIndexing::default()
            .set_tokenizer("words")
            .set_index_option(o)
    };
    let f = Fields {
        id: b.add_text_field("id", STRING | STORED),
        seq: b.add_u64_field("seq", FAST),
        ver: b.add_u64_field("ver", FAST),
        src: b.add_bytes_field("src", STORED),
        present: b.add_text_field("present", STRING),
        kw: b.add_json_field(
            "kw",
            JsonObjectOptions::default()
                .set_expand_dots_enabled()
                .set_fast("raw")
                .set_indexing_options(
                    TextFieldIndexing::default()
                        .set_tokenizer("raw")
                        .set_fieldnorms(false)
                        .set_index_option(IndexRecordOption::Basic),
                ),
        ),
        txt: b.add_json_field(
            "txt",
            JsonObjectOptions::default()
                .set_expand_dots_enabled()
                .set_indexing_options(
                    words(IndexRecordOption::WithFreqsAndPositions).set_fieldnorms(false),
                ),
        ),
        num: b.add_json_field(
            "num",
            JsonObjectOptions::default()
                .set_expand_dots_enabled()
                .set_fast("raw"),
        ),
        all: b.add_text_field(
            "all",
            TextOptions::default().set_indexing_options(
                words(IndexRecordOption::WithFreqsAndPositions).set_fieldnorms(false),
            ),
        ),
    };
    (b.build(), f)
}

/// What is kept in the index's `index.json`. It cannot be cloned by accident:
/// a Wazuh mapping has thousands of JSON nodes, and copying one for every
/// index took most of the time of a search.
#[derive(Debug, Serialize, Deserialize)]
pub struct Meta {
    pub name: String,
    pub uuid: String,
    pub created_ms: i64,
    /// Flat: `index.refresh_interval` and so on.
    pub settings: BTreeMap<String, Value>,
    pub mapping: Value,
    /// Alias name to its definition.
    pub aliases: BTreeMap<String, Value>,
}

impl Meta {
    fn number(&self, key: &str) -> Option<u64> {
        let v = self.settings.get(key)?;
        v.as_u64().or_else(|| v.as_str()?.parse().ok())
    }

    pub fn field_limit(&self) -> usize {
        self.number("index.mapping.total_fields.limit")
            .unwrap_or(1000) as usize
    }

    /// How long a write may stay unsearchable; `None` when switched off.
    pub fn refresh_interval(&self) -> Option<Duration> {
        let s = match self.settings.get("index.refresh_interval") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            _ => return Some(Duration::from_secs(1)),
        };
        if s.starts_with('-') {
            return None;
        }
        Some(parse_duration(&s).unwrap_or(Duration::from_secs(1)))
    }
}

/// `index.query.default_field`: where a query string looks if it names no
/// field.
fn default_fields(m: &Meta) -> Arc<Vec<String>> {
    Arc::new(match m.settings.get("index.query.default_field") {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|v| Some(v.as_str()?.to_string()))
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => vec![],
    })
}

/// `500ms`, `5s`, `1m`, `2h`, `3d`; a bare number is milliseconds.
pub fn parse_duration(s: &str) -> Option<Duration> {
    let at = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let n: u64 = s[..at].parse().ok()?;
    let ms = match &s[at..] {
        "" | "ms" => 1,
        "s" => 1000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => return None,
    };
    Some(Duration::from_millis(n.checked_mul(ms)?))
}

/// The newest write of a document that is not searchable yet.
#[derive(Clone, Debug)]
pub struct Recent {
    pub seq: u64,
    pub version: u64,
    /// `None` when it was deleted.
    pub source: Option<Arc<Vec<u8>>>,
}

/// A document as `GET` returns it.
#[derive(Clone, Debug)]
pub struct Doc {
    pub id: String,
    pub seq: u64,
    pub version: u64,
    pub source: Arc<Vec<u8>>,
}

struct Pending {
    id: String,
    seq: u64,
    version: u64,
    /// An older copy may be in the index.
    replaces: bool,
    /// `None` for a delete.
    doc: Option<TantivyDocument>,
}

pub struct Writes {
    pub meta: Meta,
    pub mapping: Arc<Mapping>,
    /// From the settings. Every search needs them, and Wazuh's template
    /// names hundreds.
    default_fields: Arc<Vec<String>>,
    next_seq: u64,
    last_lsn: u64,
    pending: Vec<Pending>,
    pending_bytes: usize,
    recent: HashMap<String, Recent>,
    last_refresh: Instant,
    /// `index.json` does not have the mapping as it is now.
    meta_dirty: bool,
    /// The template numbers in the index and who brought them, read from it
    /// when the first alert is written.
    templates: Option<Ledger>,
}

impl Writes {
    fn full_meta(&self) -> Meta {
        Meta {
            name: self.meta.name.clone(),
            uuid: self.meta.uuid.clone(),
            created_ms: self.meta.created_ms,
            settings: self.meta.settings.clone(),
            mapping: self.mapping.json.clone(),
            aliases: self.meta.aliases.clone(),
        }
    }
}

struct Tv {
    index: Index,
    dir: SoftDirectory,
    reader: IndexReader,
    writer: Option<IndexWriter>,
    last_write: Instant,
}

/// Settings for the whole store that an index needs.
#[derive(Clone, Copy, Debug)]
pub struct Tuning {
    pub threads: usize,
    /// Memory of one indexing thread before it writes a segment.
    pub thread_bytes: usize,
    /// Keep the `_all` words of every document.
    pub all: bool,
    /// Room for different message templates in one index; a total of 0 for
    /// none at all.
    pub templates: Limits,
}

pub struct Idx {
    pub uuid: String,
    pub fields: Fields,
    dir: PathBuf,
    tuning: Tuning,
    writes: Mutex<Writes>,
    tv: Mutex<Tv>,
    searcher: RwLock<Searcher>,
    /// Highest log number in the last soft and hard commits.
    soft_lsn: AtomicU64,
    hard_lsn: AtomicU64,
    last_lsn: AtomicU64,
    pub dropped: AtomicBool,
    /// A commit failed. Memory and index no longer agree, so writes are
    /// refused until a restart rebuilds both from the log.
    broken: AtomicBool,
    pub queued_bytes: AtomicU64,
    before: Mutex<Weak<Idx>>,
    no_message: AtomicU64,
    over_limit: AtomicU64,
    text_cut: AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What a write asks for, checked under the index's lock.
#[derive(Clone, Copy, Debug, Default)]
pub struct Condition {
    pub create: bool,
    pub if_seq: Option<u64>,
    /// `version` with `version_type=external`.
    pub external: Option<u64>,
}

/// A write that has been given its place in the order.
#[derive(Clone, Copy, Debug)]
pub struct Placed {
    pub seq: u64,
    pub version: u64,
    pub existed: bool,
    pub lsn: u64,
}

impl Idx {
    pub fn open(dir: &Path, meta: Meta, tuning: Tuning) -> Result<Idx> {
        let mapping = Mapping::new(meta.mapping.clone(), meta.field_limit())?;
        let (schema, fields) = schema();
        let (sdir, had) = SoftDirectory::open(&dir.join("t"))?;
        let index = if had {
            Index::open(sdir.clone())?
        } else {
            let settings = IndexSettings {
                docstore_compression: Compressor::Zstd(ZstdCompressor {
                    compression_level: Some(3),
                }),
                docstore_blocksize: 16_384,
                ..IndexSettings::default()
            };
            Index::create(sdir.clone(), schema, settings)?
        };
        index
            .tokenizers()
            .register("words", TextAnalyzer::from(Words));
        let reader = index
            .reader_builder()
            .reload_policy(ReloadPolicy::Manual)
            .try_into()?;
        // What the last hard commit holds.
        let payload = index.load_metas()?.payload;
        let (lsn, next_seq) = match payload.as_deref().map(serde_json::from_str::<(u64, u64)>) {
            Some(Ok(p)) => p,
            _ => (0, 0),
        };
        let now = Instant::now();
        Ok(Idx {
            uuid: meta.uuid.clone(),
            fields,
            dir: dir.to_path_buf(),
            tuning,
            searcher: RwLock::new(reader.searcher()),
            writes: Mutex::new(Writes {
                mapping: Arc::new(mapping),
                default_fields: default_fields(&meta),
                meta,
                next_seq,
                last_lsn: lsn,
                pending: Vec::new(),
                pending_bytes: 0,
                recent: HashMap::new(),
                last_refresh: now,
                meta_dirty: false,
                templates: None,
            }),
            tv: Mutex::new(Tv {
                index,
                dir: sdir,
                reader,
                writer: None,
                last_write: now,
            }),
            soft_lsn: AtomicU64::new(lsn),
            hard_lsn: AtomicU64::new(lsn),
            last_lsn: AtomicU64::new(lsn),
            dropped: AtomicBool::new(false),
            broken: AtomicBool::new(false),
            queued_bytes: AtomicU64::new(0),
            before: Mutex::new(Weak::new()),
            no_message: AtomicU64::new(0),
            over_limit: AtomicU64::new(0),
            text_cut: AtomicU64::new(0),
        })
    }

    pub fn name(&self) -> String {
        lock(&self.writes).meta.name.clone()
    }

    /// A full copy, with the mapping as it is now. Slow; see `with_meta`.
    pub fn meta(&self) -> Meta {
        lock(&self.writes).full_meta()
    }

    /// Reads names, settings and aliases without a copy. Its `mapping` may
    /// be out of date: use `mapping()`.
    pub fn with_meta<T>(&self, f: impl FnOnce(&Meta) -> T) -> T {
        f(&lock(&self.writes).meta)
    }

    pub fn mapping(&self) -> Arc<Mapping> {
        lock(&self.writes).mapping.clone()
    }

    pub fn default_fields(&self) -> Arc<Vec<String>> {
        lock(&self.writes).default_fields.clone()
    }

    pub fn searcher(&self) -> Searcher {
        self.searcher
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Changes settings, mapping or aliases and makes the change durable.
    pub fn change<T>(&self, f: impl FnOnce(&mut Meta, &mut Mapping) -> Result<T>) -> Result<T> {
        let mut w = lock(&self.writes);
        let mut meta = w.full_meta();
        let mut mapping = (*w.mapping).clone();
        let r = f(&mut meta, &mut mapping)?;
        meta.mapping = mapping.json.clone();
        self.save(&meta)?;
        w.default_fields = default_fields(&meta);
        w.meta = meta;
        w.mapping = Arc::new(mapping);
        w.meta_dirty = false;
        Ok(r)
    }

    fn save(&self, meta: &Meta) -> Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        let data = serde_json::to_vec(meta).map_err(|e| Error::internal(e.to_string()))?;
        readable::<Meta>(&data)?;
        write_durable(&self.dir.join("index.json"), &data)?;
        Ok(())
    }

    /// The newest copy of a document: written but not searchable yet, or
    /// from the index.
    fn current(&self, w: &Writes, id: &str) -> Result<Option<Recent>> {
        if let Some(r) = w.recent.get(id) {
            return Ok(Some(r.clone()));
        }
        Ok(self.indexed(id)?.map(|d| Recent {
            seq: d.seq,
            version: d.version,
            source: Some(d.source),
        }))
    }

    fn indexed(&self, id: &str) -> Result<Option<Doc>> {
        let s = self.searcher();
        let term = Term::from_field_text(self.fields.id, id);
        for (ord, seg) in s.segment_readers().iter().enumerate() {
            let inv = seg.inverted_index(self.fields.id)?;
            let Some(mut p) = inv.read_postings(&term, IndexRecordOption::Basic)? else {
                continue;
            };
            use tantivy::DocSet;
            let mut d = p.doc();
            while d != tantivy::TERMINATED {
                if !seg.is_deleted(d) {
                    let col = |name: &str| -> Result<u64> {
                        Ok(seg.fast_fields().u64(name)?.first(d).unwrap_or(0))
                    };
                    let doc: TantivyDocument = s.doc(tantivy::DocAddress::new(ord as u32, d))?;
                    return Ok(Some(Doc {
                        id: id.to_string(),
                        seq: col("seq")?,
                        version: col("ver")?,
                        source: Arc::new(source_of(&doc, self.fields).to_vec()),
                    }));
                }
                d = p.advance();
            }
        }
        Ok(None)
    }

    /// Reads a document, including one that is not searchable yet.
    pub fn get(&self, id: &str) -> Result<Option<Doc>> {
        let w = lock(&self.writes);
        Ok(self.current(&w, id)?.and_then(|r| {
            Some(Doc {
                id: id.to_string(),
                seq: r.seq,
                version: r.version,
                source: r.source?,
            })
        }))
    }

    /// Queues a write. `log` appends it to the log while the index is
    /// locked, so both see writes in the same order.
    #[allow(clippy::too_many_arguments)]
    pub fn put(
        &self,
        id: &str,
        fresh_id: bool,
        cond: Condition,
        source: Arc<Vec<u8>>,
        value: &Value,
        mut parsed: Option<(Arc<Mapping>, Parsed)>,
        log: impl FnOnce(u64, u64) -> Result<u64>,
    ) -> Result<Placed> {
        let mut w = lock(&self.writes);
        self.alive()?;
        let cur = if fresh_id {
            None
        } else {
            self.current(&w, id)?
        };
        let cur = check(cond, cur, id)?;
        let tag = parsed.as_mut().and_then(|(_, p)| p.template.take());
        let mut parsed = match parsed {
            // Parsed against an older mapping: new fields may exist now.
            Some((m, p))
                if Arc::ptr_eq(&m, &w.mapping)
                    || p.added.is_empty() && m.fields.len() == w.mapping.fields.len() =>
            {
                p
            }
            _ => w.mapping.parse(value)?,
        };
        parsed.template = tag.or_else(|| self.tag_in(&w.meta.name, value));
        self.know_templates(&mut w, &parsed)?;
        if !parsed.added.is_empty() {
            let mut m = (*w.mapping).clone();
            m.apply_added(&parsed.added)?;
            w.mapping = Arc::new(m);
            w.meta_dirty = true;
        }
        let seq = w.next_seq;
        let live = cur.as_ref().is_some_and(|c| c.source.is_some());
        let version = cond
            .external
            .unwrap_or_else(|| cur.as_ref().map_or(1, |c| c.version + 1));
        let lsn = log(seq, version)?;
        w.next_seq += 1;
        w.last_lsn = lsn;
        self.last_lsn.store(lsn, Ordering::Release);
        self.queue(
            &mut w,
            id,
            seq,
            version,
            cur.is_some() || !fresh_id,
            source,
            parsed,
        );
        Ok(Placed {
            seq,
            version,
            existed: live,
            lsn,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn queue(
        &self,
        w: &mut Writes,
        id: &str,
        seq: u64,
        version: u64,
        replaces: bool,
        source: Arc<Vec<u8>>,
        mut parsed: Parsed,
    ) {
        let bytes = source.len() * 3 + 200;
        self.store_template(w, &mut parsed);
        let doc = self.document(id, seq, version, &source, parsed);
        w.pending.push(Pending {
            id: id.to_string(),
            seq,
            version,
            replaces,
            doc: Some(doc),
        });
        w.pending_bytes += bytes;
        self.queued_bytes
            .store(w.pending_bytes as u64, Ordering::Relaxed);
        w.recent.insert(
            id.to_string(),
            Recent {
                seq,
                version,
                source: Some(source),
            },
        );
    }

    /// The template of a document's message, if this index keeps templates.
    pub fn tag(&self, value: &Value) -> Option<Tag> {
        self.tag_in(&self.name(), value)
    }

    fn tag_in(&self, name: &str, value: &Value) -> Option<Tag> {
        (self.tuning.templates.total > 0 && templates::wanted(name)).then(|| templates::tag(value))
    }

    /// The index of alerts before this one, whose sources have their places
    /// here first. It must have a lower name: that index may be locked while
    /// this one is, so never the other way round.
    pub fn follows(&self, before: &Arc<Idx>) {
        *lock(&self.before) = Arc::downgrade(before);
    }

    /// The sources that had a place in this index and sent something.
    fn template_sources(&self) -> Result<Vec<Source>> {
        match &lock(&self.writes).templates {
            Some(l) => Ok(l.seen()),
            // Nothing was written since the start, so the index has it all.
            None => shares::seen_in(&self.searcher()),
        }
    }

    /// Reads which template numbers the index has, before the first alert
    /// is added to it. Alerts that wait to be indexed are always known.
    fn know_templates(&self, w: &mut Writes, p: &Parsed) -> Result<()> {
        if w.templates.is_some() || !matches!(p.template, Some(Tag::Of { .. })) {
            return Ok(());
        }
        let before = lock(&self.before).upgrade();
        let sources = match before.filter(|b| !b.dropped.load(Ordering::Acquire)) {
            // Places for the sources before are a courtesy: that index being
            // damaged must not stop this one.
            Some(b) => b.template_sources().unwrap_or_default(),
            None => vec![],
        };
        w.templates = Some(Ledger::read(
            &self.searcher(),
            self.tuning.templates,
            sources,
        )?);
        Ok(())
    }

    /// Puts the template among the document's values, unless there is no
    /// room for it: then only the version, which shows that one was dropped.
    fn store_template(&self, w: &mut Writes, p: &mut Parsed) {
        let count = |c: &AtomicU64| c.fetch_add(1, Ordering::Relaxed);
        let (version, id, text, cut, source) = match p.template.take() {
            None => return,
            Some(Tag::NoMessage) => {
                count(&self.no_message);
                return;
            }
            Some(Tag::Of {
                version,
                id,
                text,
                cut,
                source,
            }) => (version, id as i64, text, cut, source),
        };
        let mut put = |name: &str, v| p.vals.push((name.to_string(), v));
        put(templates::VERSION, Val::Int(i64::from(version)));
        // Always there: `know_templates` comes before every write.
        let Some(ledger) = &mut w.templates else {
            return;
        };
        let v = ledger.add(id, &source);
        if let Some(m) = v.mark {
            put(shares::MARK, Val::Kw(m));
        }
        if !v.keep {
            count(&self.over_limit);
            return;
        }
        if cut {
            count(&self.text_cut);
        }
        put(templates::FIELD, Val::Int(id));
        put(templates::TEXT, Val::Kw(text));
    }

    pub fn template_counts(&self) -> templates::Counts {
        let read = |c: &AtomicU64| c.load(Ordering::Relaxed);
        templates::Counts {
            no_message: read(&self.no_message),
            over_limit: read(&self.over_limit),
            text_cut: read(&self.text_cut),
            distinct: lock(&self.writes).templates.as_ref().map(Ledger::distinct),
        }
    }

    /// How the room for templates is used; `None` before the first alert
    /// since the start.
    pub fn template_shares(&self) -> Option<Shares> {
        lock(&self.writes).templates.as_ref().map(Ledger::shares)
    }

    /// Queues a delete. `None` if there is no such document.
    pub fn delete(
        &self,
        id: &str,
        cond: Condition,
        log: impl FnOnce(u64, u64) -> Result<u64>,
    ) -> Result<Option<Placed>> {
        let mut w = lock(&self.writes);
        self.alive()?;
        let cur = check(cond, self.current(&w, id)?, id)?;
        let Some(cur) = cur.filter(|c| c.source.is_some()) else {
            return Ok(None);
        };
        let (seq, version) = (w.next_seq, cur.version + 1);
        let lsn = log(seq, version)?;
        w.next_seq += 1;
        w.last_lsn = lsn;
        self.last_lsn.store(lsn, Ordering::Release);
        queue_delete(&mut w, id, seq, version);
        Ok(Some(Placed {
            seq,
            version,
            existed: true,
            lsn,
        }))
    }

    /// Applies a logged write after a restart.
    pub fn replay(&self, r: crate::wal::Record) -> Result<()> {
        let mut w = lock(&self.writes);
        if r.lsn <= w.last_lsn {
            return Ok(());
        }
        w.last_lsn = r.lsn;
        self.last_lsn.store(r.lsn, Ordering::Release);
        w.next_seq = r.seq + 1;
        match r.source {
            None => queue_delete(&mut w, &r.id, r.seq, r.version),
            Some(src) => {
                let v: Value = serde_json::from_slice(&src)
                    .map_err(|e| Error::internal(format!("logged document: {e}")))?;
                let mut parsed = w.mapping.parse_accepted(&v)?;
                parsed.template = self.tag_in(&w.meta.name, &v);
                self.know_templates(&mut w, &parsed)?;
                if !parsed.added.is_empty() {
                    let mut m = (*w.mapping).clone();
                    m.apply_added(&parsed.added)?;
                    w.mapping = Arc::new(m);
                    w.meta_dirty = true;
                }
                self.queue(&mut w, &r.id, r.seq, r.version, true, Arc::new(src), parsed);
            }
        }
        Ok(())
    }

    fn alive(&self) -> Result<()> {
        if self.dropped.load(Ordering::Acquire) {
            return Err(Error::index_not_found(&self.uuid));
        }
        if self.broken.load(Ordering::Acquire) {
            return Err(Error::internal(
                "an earlier commit of this index failed; restart to recover from the log",
            ));
        }
        Ok(())
    }

    fn document(&self, id: &str, seq: u64, ver: u64, src: &[u8], p: Parsed) -> TantivyDocument {
        let f = self.fields;
        let mut d = TantivyDocument::new();
        d.add_text(f.id, id);
        d.add_u64(f.seq, seq);
        d.add_u64(f.ver, ver);
        d.add_bytes(f.src, src);
        // Paths with a column answer `exists` from it.
        let columns: HashSet<&str> = p
            .vals
            .iter()
            .filter(|(k, v)| !matches!(v, Val::Text(_)) && !k.starts_with(NESTED_PREFIX))
            .map(|(k, _)| k.as_str())
            .collect();
        for name in p.present.iter().filter(|n| !columns.contains(&n[..])) {
            d.add_text(f.present, name);
        }
        let (mut kw, mut txt, mut num) = (Vec::new(), Vec::new(), Vec::new());
        for (path, v) in p.vals {
            // Nested values are matched from the source, object by object.
            if path.starts_with(NESTED_PREFIX) {
                continue;
            }
            match v {
                Val::Kw(s) => kw.push((path, OwnedValue::Str(s))),
                Val::Text(s) => txt.push((path, OwnedValue::Str(s))),
                Val::Int(i) => num.push((path, OwnedValue::I64(i))),
                Val::Float(x) => num.push((path, OwnedValue::F64(x))),
            }
        }
        for (field, vals) in [(f.kw, kw), (f.txt, txt), (f.num, num)] {
            if !vals.is_empty() {
                d.add_field_value(field, &OwnedValue::Object(vals));
            }
        }
        if self.tuning.all {
            for s in &p.all {
                d.add_text(f.all, s);
            }
        }
        d
    }

    pub fn needs_refresh(&self, bytes: usize) -> bool {
        let w = lock(&self.writes);
        if w.pending.is_empty() {
            return false;
        }
        w.pending_bytes >= bytes
            || w.meta
                .refresh_interval()
                .is_some_and(|i| w.last_refresh.elapsed() >= i)
    }

    /// Makes every write queued so far searchable.
    pub fn refresh(&self) -> Result<()> {
        self.commit(false)
    }

    /// Makes every write so far part of the state a restart begins from.
    /// The log must already hold them.
    pub fn harden(&self) -> Result<()> {
        self.commit(true)
    }

    fn commit(&self, hard: bool) -> Result<()> {
        let mut tv = lock(&self.tv);
        if self.dropped.load(Ordering::Acquire) || self.broken.load(Ordering::Acquire) {
            return Ok(());
        }
        let r = self.commit_locked(&mut tv, hard);
        if r.is_err() {
            self.broken.store(true, Ordering::Release);
        }
        r
    }

    fn commit_locked(&self, tv: &mut Tv, hard: bool) -> Result<()> {
        let (ops, lsn, next_seq, dirty) = {
            let mut w = lock(&self.writes);
            w.last_refresh = Instant::now();
            w.pending_bytes = 0;
            self.queued_bytes.store(0, Ordering::Relaxed);
            let dirty = hard && std::mem::take(&mut w.meta_dirty);
            let meta = dirty.then(|| w.full_meta());
            let ops = std::mem::take(&mut w.pending);
            (ops, w.last_lsn, w.next_seq, meta)
        };
        if !ops.is_empty() {
            self.apply(tv, ops, lsn, next_seq)?;
        }
        if hard && self.hard_lsn.load(Ordering::Acquire) < lsn {
            // The mapping first: documents in the index cannot be read back
            // as typed fields without it.
            if let Some(m) = &dirty {
                self.save(m)?;
            }
            tv.dir.hard_commit()?;
            self.hard_lsn.store(lsn, Ordering::Release);
        }
        Ok(())
    }

    fn apply(&self, tv: &mut Tv, ops: Vec<Pending>, lsn: u64, next_seq: u64) -> Result<()> {
        if tv.writer.is_none() {
            let w: IndexWriter = tv.index.writer_with_num_threads(
                self.tuning.threads,
                self.tuning.threads * self.tuning.thread_bytes,
            )?;
            tv.writer = Some(w);
        }
        let Some(writer) = tv.writer.as_mut() else {
            return Err(Error::internal("no index writer"));
        };
        let up_to = ops.last().map_or(0, |o| o.seq);
        let mut batch: Vec<UserOperation> = Vec::with_capacity(ops.len());
        let n = ops.len();
        for op in ops {
            let _ = op.version;
            if op.replaces || op.doc.is_none() {
                batch.push(UserOperation::Delete(Term::from_field_text(
                    self.fields.id,
                    &op.id,
                )));
            }
            batch.extend(op.doc.map(UserOperation::Add));
            // One batch goes to one thread and becomes one segment, so a
            // small commit stays one batch.
            if n > 4000 && batch.len() >= 1000 {
                writer.run(std::mem::take(&mut batch))?;
            }
        }
        writer.run(batch)?;
        let mut c = writer.prepare_commit()?;
        c.set_payload(&json!([lsn, next_seq]).to_string());
        c.commit()?;
        tv.last_write = Instant::now();
        tv.reader.reload()?;
        *self.searcher.write().unwrap_or_else(|e| e.into_inner()) = tv.reader.searcher();
        self.soft_lsn.store(lsn, Ordering::Release);
        lock(&self.writes).recent.retain(|_, r| r.seq > up_to);
        Ok(())
    }

    /// Picks up segments merged in the background, and frees the writer of
    /// an index nobody writes to.
    pub fn tidy(&self, idle: Duration) -> Result<()> {
        let mut tv = lock(&self.tv);
        if tv.writer.is_some() && tv.last_write.elapsed() > idle {
            if let Some(w) = tv.writer.take() {
                w.wait_merging_threads()?;
            }
            tv.reader.reload()?;
            *self.searcher.write().unwrap_or_else(|e| e.into_inner()) = tv.reader.searcher();
            tv.dir.hard_commit()?;
        }
        Ok(())
    }

    /// Merges everything into one segment.
    pub fn force_merge(&self) -> Result<()> {
        self.refresh()?;
        let mut tv = lock(&self.tv);
        let ids = tv.index.searchable_segment_ids()?;
        if ids.len() < 2 {
            return Ok(());
        }
        if tv.writer.is_none() {
            tv.writer = Some(
                tv.index
                    .writer_with_num_threads(1, self.tuning.thread_bytes)?,
            );
        }
        if let Some(w) = tv.writer.as_mut() {
            w.merge(&ids).wait()?;
            w.garbage_collect_files().wait()?;
        }
        tv.reader.reload()?;
        *self.searcher.write().unwrap_or_else(|e| e.into_inner()) = tv.reader.searcher();
        tv.dir.hard_commit()?;
        Ok(())
    }

    /// The log number this index still needs records after.
    pub fn log_needed_after(&self) -> u64 {
        let hard = self.hard_lsn.load(Ordering::Acquire);
        if hard >= self.last_lsn.load(Ordering::Acquire) {
            u64::MAX
        } else {
            hard
        }
    }

    /// The highest log number the restart point holds.
    pub fn log_position(&self) -> u64 {
        self.hard_lsn.load(Ordering::Acquire)
    }

    pub fn docs(&self) -> u64 {
        self.searcher().num_docs()
    }

    pub fn next_seq(&self) -> u64 {
        lock(&self.writes).next_seq
    }

    pub fn disk_bytes(&self) -> u64 {
        dir_bytes(&self.dir)
    }

    /// Stops all use and removes the files.
    pub fn remove(&self) -> Result<()> {
        self.dropped.store(true, Ordering::Release);
        let mut tv = lock(&self.tv);
        tv.writer = None;
        drop(tv);
        // Without `index.json` a half-finished removal is not an index.
        let _ = std::fs::remove_file(self.dir.join("index.json"));
        crate::platform::sync_dir(&self.dir)?;
        std::fs::remove_dir_all(&self.dir)?;
        Ok(())
    }
}

/// Checks that what is about to be written can be read back. JSON that nests
/// a little less than the parser allows no longer fits once it is stored
/// inside something else.
pub fn readable<T: serde::de::DeserializeOwned>(data: &[u8]) -> Result<()> {
    serde_json::from_slice::<T>(data).map(|_| ()).map_err(|e| {
        Error::illegal(format!(
            "this could not be read back once stored, so it is refused: {e}"
        ))
    })
}

fn queue_delete(w: &mut Writes, id: &str, seq: u64, version: u64) {
    w.pending.push(Pending {
        id: id.to_string(),
        seq,
        version,
        replaces: true,
        doc: None,
    });
    w.recent.insert(
        id.to_string(),
        Recent {
            seq,
            version,
            source: None,
        },
    );
}

fn check(c: Condition, cur: Option<Recent>, id: &str) -> Result<Option<Recent>> {
    let conflict = |why: String| {
        Err(Error::new(
            409,
            "version_conflict_engine_exception",
            format!("[{id}]: version conflict, {why}"),
        ))
    };
    let live = cur.as_ref().filter(|c| c.source.is_some());
    if let (true, Some(l)) = (c.create, live) {
        return conflict(format!(
            "document already exists (current version [{}])",
            l.version
        ));
    }
    if let Some(want) = c.if_seq {
        match live {
            Some(l) if l.seq == want => {}
            Some(l) => {
                return conflict(format!(
                    "required seqNo [{want}], primary term [1]. current document has seqNo [{}] and primary term [1]",
                    l.seq
                ));
            }
            None => {
                return conflict(format!(
                    "required seqNo [{want}], primary term [1]. but no document was found"
                ));
            }
        }
    }
    if let (Some(v), Some(l)) = (c.external, live)
        && v <= l.version
    {
        return conflict(format!(
            "current version [{}] is higher or equal to the one provided [{v}]",
            l.version
        ));
    }
    Ok(cur)
}

pub fn source_of(d: &TantivyDocument, f: Fields) -> &[u8] {
    d.get_first(f.src)
        .and_then(|v| v.as_bytes())
        .unwrap_or(b"{}")
}

pub fn id_of(d: &TantivyDocument, f: Fields) -> &str {
    d.get_first(f.id).and_then(|v| v.as_str()).unwrap_or("")
}

pub fn dir_bytes(p: &Path) -> u64 {
    let Ok(rd) = std::fs::read_dir(p) else {
        return 0;
    };
    rd.filter_map(|e| {
        let e = e.ok()?;
        let m = e.metadata().ok()?;
        Some(if m.is_dir() {
            dir_bytes(&e.path())
        } else {
            m.len()
        })
    })
    .sum()
}

/// `{"index": {"a": {"b": 1}}}` and `{"a.b": 1}` to `{"index.a.b": 1}`.
pub fn flat_settings(v: &Value) -> BTreeMap<String, Value> {
    fn walk(prefix: &str, m: &Map<String, Value>, out: &mut BTreeMap<String, Value>) {
        for (k, v) in m {
            let full = if prefix.is_empty() {
                k.clone()
            } else {
                format!("{prefix}.{k}")
            };
            match v {
                Value::Object(o) => walk(&full, o, out),
                _ => {
                    let full = if full.starts_with("index.") {
                        full
                    } else {
                        format!("index.{full}")
                    };
                    out.insert(full, v.clone());
                }
            }
        }
    }
    let mut out = BTreeMap::new();
    if let Some(m) = v.as_object() {
        walk("", m, &mut out);
    }
    out
}

/// The nested form that `GET _settings` returns; every value is a string.
pub fn nested_settings(flat: &BTreeMap<String, Value>) -> Value {
    let mut root = json!({});
    for (k, v) in flat {
        let mut cur = &mut root;
        for p in k.split('.') {
            if !cur.is_object() {
                *cur = json!({});
            }
            cur = &mut cur[p];
        }
        *cur = match v {
            Value::Number(_) | Value::Bool(_) => json!(v.to_string()),
            _ => v.clone(),
        };
    }
    root
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_forms() {
        let f = flat_settings(
            &json!({"index": {"number_of_shards": 1}, "refresh_interval": "5s",
            "index.mapping.total_fields.limit": 10000}),
        );
        assert_eq!(f.len(), 3);
        assert_eq!(nested_settings(&f)["index"]["number_of_shards"], "1");
        let m = Meta {
            name: "a".into(),
            uuid: "u".into(),
            created_ms: 0,
            settings: f,
            mapping: json!({}),
            aliases: BTreeMap::new(),
        };
        assert_eq!(m.field_limit(), 10000);
        assert_eq!(m.refresh_interval(), Some(Duration::from_secs(5)));
        assert_eq!(parse_duration("2h"), Some(Duration::from_secs(7200)));
        assert_eq!(parse_duration("x"), None);
    }

    #[test]
    fn writes_survive_a_hard_commit_and_reopen() {
        let d = tempfile::tempdir().unwrap();
        let meta = Meta {
            name: "a".into(),
            uuid: "u".into(),
            created_ms: 0,
            settings: BTreeMap::new(),
            mapping: json!({}),
            aliases: BTreeMap::new(),
        };
        let t = Tuning {
            threads: 1,
            thread_bytes: 20_000_000,
            all: true,
            templates: Limits::new(0, 0),
        };
        let ix = Idx::open(d.path(), meta, t).unwrap();
        let mut lsn = 0;
        let mut put = |ix: &Idx, id: &str, v: Value| {
            lsn += 1;
            let src = Arc::new(serde_json::to_vec(&v).unwrap());
            ix.put(id, false, Condition::default(), src, &v, None, |_, _| {
                Ok(lsn)
            })
        };
        assert_eq!(put(&ix, "1", json!({"a": 1})).unwrap().version, 1);
        // Seen by GET before it is searchable, and by search after.
        assert_eq!(ix.get("1").unwrap().unwrap().version, 1);
        assert_eq!(ix.docs(), 0);
        ix.refresh().unwrap();
        assert_eq!(ix.docs(), 1);
        assert_eq!(put(&ix, "1", json!({"a": 2})).unwrap().version, 2);
        put(&ix, "2", json!({"b": "x"})).unwrap();
        ix.harden().unwrap();
        assert_eq!((ix.docs(), ix.log_needed_after()), (2, u64::MAX));
        // A soft commit after the hard one is not part of the restart state.
        put(&ix, "3", json!({"c": 1})).unwrap();
        ix.refresh().unwrap();
        assert_eq!((ix.docs(), ix.log_needed_after()), (3, 3));
        let conflict = ix.put(
            "3",
            false,
            Condition {
                create: true,
                ..Default::default()
            },
            Arc::new(b"{}".to_vec()),
            &json!({}),
            None,
            |_, _| Ok(9),
        );
        assert_eq!(conflict.unwrap_err().status, 409);
        drop(ix);
        let meta =
            serde_json::from_slice(&std::fs::read(d.path().join("index.json")).unwrap()).unwrap();
        let ix = Idx::open(d.path(), meta, t).unwrap();
        assert_eq!((ix.docs(), ix.next_seq()), (2, 3));
        assert_eq!(
            ix.get("1").unwrap().unwrap().source.as_slice(),
            br#"{"a":2}"#
        );
        assert!(ix.mapping().field("b").is_some() && ix.mapping().field("c").is_none());
        assert!(
            ix.delete("1", Condition::default(), |_, _| Ok(10))
                .unwrap()
                .is_some()
        );
        assert!(ix.get("1").unwrap().is_none());
        assert!(
            ix.delete("1", Condition::default(), |_, _| Ok(11))
                .unwrap()
                .is_none()
        );
        ix.force_merge().unwrap();
        assert_eq!(ix.docs(), 1);
    }
}
