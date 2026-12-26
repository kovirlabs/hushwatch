//! All files together: the layers, names that are never used twice, and the
//! owner's file on top.

use crate::file::{self, For, Names, Owner, Sample, Shipped};
use crate::plan::{Device, Plan, Role};
use crate::rule::{Layer, Origin, Rule, Says};
use crate::{Problems, Settings};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;
use std::sync::{Arc, OnceLock};

/// Name and content of a file.
#[derive(Clone, Debug, PartialEq)]
pub struct Text {
    /// Such as `kind/camera.toml`.
    pub name: String,
    pub text: String,
}

macro_rules! shipped {
    ($($name:literal)*) => {
        &[$(($name, include_str!(concat!("../profiles/", $name)))),*]
    };
}

/// The profiles that come with this version.
pub const SHIPPED: &[(&str, &str)] = shipped! {
    "kind/camera.toml" "kind/hypervisor.toml" "kind/management-port.toml" "kind/nas.toml"
    "kind/plug.toml" "kind/printer.toml" "kind/recorder.toml" "kind/speaker.toml"
    "kind/switch.toml" "kind/thermostat.toml" "kind/tv.toml" "kind/ups.toml" "names.toml"
};

/// The list of all names, beside the folders of the layers.
const NAMES: &str = "names.toml";
/// What problems in the owner's file begin with.
const OWNER: &str = "your own file";

type Key = (String, Option<String>, Option<String>);

/// What was loaded, in numbers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Status {
    pub files: usize,
    pub kinds: usize,
    pub makers: usize,
    pub models: usize,
    /// Shipped rules in use, and how they are divided.
    pub rules: usize,
    pub never: usize,
    pub should: usize,
    pub may: usize,
    pub from_job: usize,
    pub from_maker: usize,
    /// Rules not in use because their source is left out, the owner's too.
    pub left_out: usize,
    pub owner_rules: usize,
    pub owner_off: usize,
    /// Things in the owner's file that no longer fit; see [`Profiles::warnings`].
    pub warnings: usize,
}

/// All profiles, checked.
pub struct Profiles {
    pub(crate) files: Vec<Shipped>,
    rules: BTreeMap<Key, Vec<Arc<Rule>>>,
    /// Other names of kinds.
    also: BTreeMap<String, String>,
    owner: Vec<(Arc<Rule>, For)>,
    off: Vec<(String, For)>,
    /// What in the owner's file no longer has the effect that he wanted, in words. Has to
    /// be shown to him.
    pub warnings: Vec<String>,
    status: Status,
}

/// Reads the files of a folder: `names.toml`, and below `kind`, `maker` and `model`
/// all `.toml`. Anything else there is a problem, so that no file is left out unseen.
pub fn folder(path: &Path, set: &Settings) -> Result<Vec<Text>, Problems> {
    let mut out = vec![];
    let mut wrong = vec![];
    let mut dirs = vec![(path.to_path_buf(), String::new())];
    while let Some((dir, before)) = dirs.pop() {
        let all = match std::fs::read_dir(&dir) {
            Ok(all) => all,
            Err(e) => {
                wrong.push(format!("{}: {e}", shown(&dir)));
                continue;
            }
        };
        for f in all {
            let Ok(f) = f else {
                wrong.push(format!("{}: cannot be read", shown(&dir)));
                continue;
            };
            if out.len() + wrong.len() >= set.files {
                wrong.push(format!("more than {} files", set.files));
                return Err(Problems(wrong));
            }
            let short = f.file_name().to_string_lossy().into_owned();
            let name = format!("{before}{short}");
            // Not through links, and never a pipe, which would wait for ever.
            let kind = f.file_type();
            let is = |x: fn(&std::fs::FileType) -> bool| kind.as_ref().is_ok_and(x);
            let top = before.is_empty();
            if top && is(std::fs::FileType::is_dir) && ["kind", "maker", "model"].contains(&&*short)
            {
                dirs.push((f.path(), format!("{name}/")));
            } else if is(std::fs::FileType::is_file) && good_name(&name) {
                match read(&f.path(), set.file_bytes) {
                    Ok(text) => out.push(Text { name, text }),
                    Err(e) => wrong.push(format!("{}: {e}", tw_event::clean(&name, 90))),
                }
            } else {
                wrong.push(format!(
                    "{}: does not belong here",
                    tw_event::clean(&name, 90)
                ));
            }
        }
    }
    Problems::from(wrong)?;
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Reads the owner's file. What is no plain file, or too large, is a problem like a
/// mistake in it.
pub fn owner_file(path: &Path, set: &Settings) -> Result<String, Problems> {
    let bad = |e: String| Problems(vec![format!("{}: {e}", shown(path))]);
    // First, because opening a pipe would wait for ever.
    let is = std::fs::metadata(path).map_err(|e| bad(e.to_string()))?;
    if !is.is_file() {
        return Err(bad("is no file".into()));
    }
    read(path, set.file_bytes).map_err(bad)
}

/// A kind for which there is a shipped profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Kind {
    pub name: String,
    /// What to call it on a page.
    pub title: String,
    /// Other names for it.
    #[serde(skip)]
    pub also: Vec<String>,
}

/// The kinds that come with this version, by title. A device can be labelled as one of
/// them.
pub fn kinds() -> &'static [Kind] {
    static ALL: OnceLock<Vec<Kind>> = OnceLock::new();
    ALL.get_or_init(|| {
        // The shipped files are tested, so there is nothing to tell here.
        let files = Profiles::shipped(None, &Settings::default()).map(|p| p.files);
        let files = files.unwrap_or_default().into_iter();
        let kinds = files.filter(|f| f.layer == Layer::Kind);
        let mut all: Vec<Kind> = kinds
            .map(|f| Kind {
                name: f.kind,
                title: f.title,
                also: f.also,
            })
            .collect();
        all.sort_by(|a, b| a.title.cmp(&b.title));
        all
    })
}

/// The shipped kind that somebody means, by its name or another one for it, in any case.
pub fn kind(text: &str) -> Option<&'static Kind> {
    let text = crate::text::plain(text);
    let is = |k: &&Kind| k.name == text || k.also.contains(&text);
    kinds().iter().find(is)
}

fn shown(path: &Path) -> String {
    tw_event::clean(&path.to_string_lossy(), 300)
}

/// Whether a file can have this name: that of a layer, and a plain one below it.
fn good_name(name: &str) -> bool {
    let below = name.split_once('/').and_then(|(layer, n)| {
        let known = ["kind", "maker", "model"].contains(&layer);
        n.strip_suffix(".toml").filter(|_| known)
    });
    name == NAMES || below.is_some_and(crate::text::slug)
}

fn read(path: &Path, most: usize) -> Result<String, String> {
    let f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut s = vec![];
    // One byte more shows that it is too large.
    let some = f.take(most as u64 + 1).read_to_end(&mut s);
    some.map_err(|e| e.to_string())?;
    if s.len() > most {
        return Err(format!("is larger than {most} bytes"));
    }
    String::from_utf8(s).map_err(|_| "is not UTF-8".into())
}

fn key(s: &Shipped) -> Key {
    (s.kind.clone(), s.maker.clone(), s.model.clone())
}

/// The layers above a file, as far as they exist, and itself.
fn above(k: &Key) -> Vec<Key> {
    let (kind, maker, model) = k;
    let mut all = vec![(kind.clone(), None, None)];
    if maker.is_some() {
        all.push((kind.clone(), maker.clone(), None));
    }
    if model.is_some() {
        all.push(k.clone());
    }
    all
}

/// Everything about names: no two of the same, and none that is not in the list.
fn check_names(files: &[Shipped], names: &Names, wrong: &mut Vec<String>) {
    let mut seen = BTreeSet::new();
    for f in files {
        for (r, _) in &f.rules {
            if !seen.insert(r.name.as_str()) {
                wrong.push(format!(
                    "{}: {}: there are two of this name",
                    f.file, r.name
                ));
            }
        }
    }
    let mut used = BTreeSet::new();
    for n in names
        .used
        .iter()
        .chain(names.retired.iter().map(|r| &r.name))
    {
        if !used.insert(n.as_str()) {
            wrong.push(format!(
                "{NAMES}: {}: stands there twice",
                tw_event::clean(n, 90)
            ));
        }
    }
    let live: BTreeSet<&str> = names.used.iter().map(String::as_str).collect();
    for r in &names.retired {
        if seen.contains(r.name.as_str()) {
            wrong.push(format!(
                "{}: was used before, and is never used again",
                r.name
            ));
        }
        if let Some(n) = r.now.as_deref().filter(|n| !seen.contains(n)) {
            wrong.push(format!(
                "{NAMES}: {}: there is no rule {}",
                tw_event::clean(&r.name, 90),
                tw_event::clean(n, 90)
            ));
        }
    }
    let retired = |n: &str| names.retired.iter().any(|r| r.name == n);
    for n in seen.difference(&live).filter(|n| !retired(n)) {
        wrong.push(format!("{NAMES}: {n} is missing under `used`"));
    }
    for n in live.difference(&seen) {
        let n = tw_event::clean(n, 90);
        wrong.push(format!(
            "{NAMES}: no rule has the name {n} any more: move it to `retired`"
        ));
    }
}

/// A layer may add to those above it, and allow nothing that they forbid.
fn check_layers(files: &[Shipped], wrong: &mut Vec<String>) {
    let by_key: BTreeMap<Key, &Shipped> = files.iter().map(|f| (key(f), f)).collect();
    for f in files {
        let k = key(f);
        if !by_key.contains_key(&(f.kind.clone(), None, None)) {
            wrong.push(format!("{}: there is no kind {}", f.file, f.kind));
        }
        for (may, _) in f.rules.iter().filter(|(r, _)| !r.forbids()) {
            for up in above(&k).iter().filter_map(|k| by_key.get(k)) {
                for (r, _) in up.rules.iter().filter(|(r, _)| r.forbids()) {
                    if r.when.meets(&may.when) {
                        wrong.push(format!(
                            "{}: {} allows some of what {} forbids; only the owner's file can do that",
                            f.file, may.name, r.name
                        ));
                    }
                }
            }
        }
    }
}

impl Profiles {
    /// The profiles that come with this version, and the owner's file if there is one.
    pub fn shipped(owner: Option<&str>, set: &Settings) -> Result<Profiles, Problems> {
        let text = |(n, t): &(&str, &str)| Text {
            name: (*n).into(),
            text: (*t).into(),
        };
        let all: Vec<Text> = SHIPPED.iter().map(text).collect();
        Profiles::load(&all, owner, set)
    }

    /// Reads and checks everything. One problem anywhere, and nothing is loaded; all of
    /// them are named.
    pub fn load(texts: &[Text], owner: Option<&str>, set: &Settings) -> Result<Profiles, Problems> {
        let mut wrong = vec![];
        if texts.len() > set.files {
            return Err(Problems(vec![format!("more than {} files", set.files)]));
        }
        let mut files: Vec<Shipped> = vec![];
        let mut names = None;
        let mut rules = 0;
        for t in texts {
            if !good_name(&t.name) {
                let name = tw_event::clean(&t.name, 90);
                wrong.push(format!("{name:?} is no name for a file"));
                continue;
            }
            if t.name == NAMES {
                match file::names(NAMES, &t.text, set) {
                    Ok(n) => names = Some(n),
                    Err(p) => wrong.extend(p.0),
                }
                continue;
            }
            match file::shipped(&t.name, &t.text, set) {
                Ok(f) => {
                    rules += f.rules.len();
                    if rules > set.rules {
                        wrong.push(format!("more than {} rules", set.rules));
                        return Err(Problems(wrong));
                    }
                    files.push(f);
                }
                Err(p) => wrong.extend(p.0),
            }
        }
        let own = match owner.map(|t| file::owner(OWNER, t, set)) {
            Some(Err(p)) => {
                wrong.extend(p.0);
                Owner::default()
            }
            Some(Ok(o)) => o,
            None => Owner::default(),
        };
        if names.is_none() && wrong.is_empty() {
            wrong.push(format!("{NAMES} is missing"));
        }
        // What follows compares files, and would only repeat what is wrong in one.
        Problems::from(std::mem::take(&mut wrong))?;
        let names = names.unwrap_or_default();

        let mut also = BTreeMap::new();
        let mut keys = BTreeSet::new();
        for f in &files {
            let folder = match f.layer {
                Layer::Kind => "kind/",
                Layer::Maker => "maker/",
                Layer::Model | Layer::Owner => "model/",
            };
            if !f.file.starts_with(folder) {
                wrong.push(format!("{}: belongs into the folder {folder}", f.file));
            }
            if !keys.insert(key(f)) {
                wrong.push(format!("{}: another file is about the same", f.file));
            }
            if f.layer == Layer::Kind {
                for n in f.also.iter().chain([&f.kind]) {
                    if also.insert(n.clone(), f.kind.clone()).is_some() {
                        wrong.push(format!("{}: the kind {n} is there twice", f.file));
                    }
                }
            }
        }
        check_names(&files, &names, &mut wrong);
        check_layers(&files, &mut wrong);
        let (off, warnings) = settle(&own, &files, &names, &also, &mut wrong);
        Problems::from(wrong)?;

        let out = |r: &Rule| set.leave_out.contains(&r.source.from);
        let mut s = Status {
            files: files.len(),
            ..Status::default()
        };
        let mut by_key: BTreeMap<Key, Vec<Arc<Rule>>> = BTreeMap::new();
        for f in &files {
            *match f.layer {
                Layer::Kind => &mut s.kinds,
                Layer::Maker => &mut s.makers,
                Layer::Model | Layer::Owner => &mut s.models,
            } += 1;
            let mut kept = vec![];
            for (r, _) in &f.rules {
                if out(r) {
                    s.left_out += 1;
                    continue;
                }
                s.rules += 1;
                *match r.says {
                    Says::Never => &mut s.never,
                    Says::Should => &mut s.should,
                    Says::May => &mut s.may,
                } += 1;
                *match r.source.from {
                    Origin::Maker => &mut s.from_maker,
                    _ => &mut s.from_job,
                } += 1;
                kept.push(Arc::new(r.clone()));
            }
            by_key.insert(key(f), kept);
        }
        let kind = |f: &For| For {
            kind: f.kind.as_ref().map(|k| also.get(k).unwrap_or(k).clone()),
            ..f.clone()
        };
        let mut owner = vec![];
        for (r, whom) in &own.rules {
            if out(r) {
                s.left_out += 1;
            } else {
                owner.push((Arc::new(r.clone()), kind(whom)));
            }
        }
        let mut off: Vec<_> = off.into_iter().map(|(n, f)| (n, kind(&f))).collect();
        // Turning a rule off is a word of the owner, too.
        if set.leave_out.contains(&Origin::Owner) {
            s.left_out += off.len();
            off.clear();
        }
        s.owner_rules = owner.len();
        s.owner_off = off.len();
        s.warnings = warnings.len();
        Ok(Profiles {
            files,
            rules: by_key,
            also,
            owner,
            off,
            warnings,
            status: s,
        })
    }

    pub fn status(&self) -> Status {
        self.status
    }

    /// The shipped rules in use, each with its kind.
    pub fn rules(&self) -> impl Iterator<Item = (&str, &Rule)> {
        let all = self.rules.iter();
        all.flat_map(|((kind, ..), all)| all.iter().map(move |r| (kind.as_str(), &**r)))
    }

    /// The rules for a device. Its label may be written in any case.
    pub fn plan(&self, d: &Device) -> Plan {
        let mut roles: Vec<Role> = vec![];
        let mut unknown = vec![];
        for r in d.roles.iter().map(Role::plain) {
            match self.also.get(&r.kind) {
                Some(kind) => {
                    let r = Role {
                        kind: kind.clone(),
                        ..r
                    };
                    if !roles.contains(&r) {
                        roles.push(r);
                    }
                }
                None => {
                    unknown.push(tw_event::clean(&r.kind, 90));
                    // The owner may have rules for a kind of his own.
                    roles.push(r);
                }
            }
        }
        let label = crate::text::plain(&d.label);
        let is = |f: &For| {
            let fits = |want: &Option<String>, has: Option<&String>| {
                want.is_none() || want.as_ref() == has
            };
            let role = |r: &Role| {
                fits(&f.kind, Some(&r.kind))
                    && fits(&f.maker, r.maker.as_ref())
                    && fits(&f.model, r.model.as_ref())
            };
            let any = f.kind.is_none() && f.maker.is_none() && f.model.is_none();
            fits(&f.device, Some(&label)) && (any || roles.iter().any(role))
        };
        let off: BTreeSet<&str> = self
            .off
            .iter()
            .filter(|(_, f)| is(f))
            .map(|(n, _)| n.as_str())
            .collect();
        let shipped = roles
            .iter()
            .filter(|r| self.also.contains_key(&r.kind))
            .map(|r| {
                // A model without its maker is not known: others may use the same number.
                let model = r.model.clone().filter(|_| r.maker.is_some());
                let all = above(&(r.kind.clone(), r.maker.clone(), model));
                let rules = all.iter().filter_map(|k| self.rules.get(k)).flatten();
                let rules = rules.filter(|r| !off.contains(r.name.as_str())).cloned();
                (r.kind.clone(), rules.collect())
            });
        let own = self
            .owner
            .iter()
            .filter(|(_, f)| is(f))
            .map(|(r, _)| r.clone());
        Plan::new(shipped.collect(), own.collect(), unknown)
    }

    /// The rules in the owner's file, his own and those he turned off, that are for a
    /// device with a name that none of these has. After a device got another name, what he
    /// allowed for it no longer holds; he has to be told.
    pub fn for_nobody<'a>(&'a self, labels: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
        let labels: BTreeSet<String> = labels.into_iter().map(crate::text::plain).collect();
        let own = self.owner.iter().map(|(r, f)| (r.name.as_str(), f));
        let off = self.off.iter().map(|(n, f)| (n.as_str(), f));
        let nobody = |f: &For| f.device.as_ref().is_some_and(|d| !labels.contains(d));
        let all: BTreeSet<&str> = own
            .chain(off)
            .filter(|(_, f)| nobody(f))
            .map(|(n, _)| n)
            .collect();
        all.into_iter().collect()
    }

    pub(crate) fn samples(&self) -> impl Iterator<Item = (&Shipped, &Rule, &[Sample])> {
        let all = self.files.iter();
        all.flat_map(|f| f.rules.iter().map(move |(r, s)| (f, r, s.as_slice())))
    }
}

/// Finds the rules that the owner's file turns off. After an update they may have
/// another name, or be gone.
fn settle(
    own: &Owner,
    files: &[Shipped],
    names: &Names,
    kinds: &BTreeMap<String, String>,
    wrong: &mut Vec<String>,
) -> (Vec<(String, For)>, Vec<String>) {
    let live: BTreeMap<&str, &str> = files
        .iter()
        .flat_map(|f| {
            f.rules
                .iter()
                .map(|(r, _)| (r.name.as_str(), f.kind.as_str()))
        })
        .collect();
    let mut off = vec![];
    let mut warnings = vec![];
    for o in &own.off {
        let name = tw_event::clean(&o.rule, 90);
        let old = names.retired.iter().find(|r| r.name == o.rule);
        let now = match (live.contains_key(o.rule.as_str()), old) {
            (true, _) => o.rule.clone(),
            (false, Some(r)) => match &r.now {
                Some(now) => {
                    warnings.push(format!(
                        "{OWNER}: the rule {name} is called {now} since {}, and stays off under that name; please change it ({})",
                        r.date, r.reason
                    ));
                    now.clone()
                }
                None => {
                    warnings.push(format!(
                        "{OWNER}: the rule {name} is gone since {}, so there is nothing to turn off ({})",
                        r.date, r.reason
                    ));
                    continue;
                }
            },
            (false, None) => {
                wrong.push(format!("{OWNER}: there never was a rule {name}"));
                continue;
            }
        };
        let kind = o.whom.kind.as_ref().and_then(|k| kinds.get(k));
        if kind.is_some_and(|k| live.get(now.as_str()) != Some(&k.as_str())) {
            warnings.push(format!(
                "{OWNER}: {name} is no rule of the kind it is turned off for"
            ));
        }
        off.push((now, o.whom.clone()));
    }
    let of_rules = own.rules.iter().map(|(r, f)| (r.name.as_str(), f));
    for (n, f) in of_rules.chain(own.off.iter().map(|o| (o.rule.as_str(), &o.whom))) {
        if let Some(k) = f.kind.as_ref().filter(|k| !kinds.contains_key(*k)) {
            let (n, k) = (tw_event::clean(n, 90), tw_event::clean(k, 90));
            warnings.push(format!("{OWNER}: {n}: no shipped profile has the kind {k}"));
        }
    }
    (off, warnings)
}
