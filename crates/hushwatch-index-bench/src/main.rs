//! Measures hushwatch-index and the stock Wazuh indexer. See
//! docs/index-benchmark.md.
#![forbid(unsafe_code)]

mod client;
mod corpus;
mod counts;
mod docker;
mod queries;

use client::Client;
use docker::{
    INDEXER, Limits, MANAGER, Res, Setup, System, docker, free_disk, has_image, image_id, run,
};
use queries::{SHAPES, differ, essence};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const PIPELINE: &str = "wazuh-alerts";

const IMAGE: &str = "hushwatch/index:local";

const HELP: &str = "hushwatch-index-bench: hushwatch-index against the stock Wazuh indexer

  prepare              fetch and build the images and write the corpora
  preflight            say whether this machine is quiet and large enough
  run --machine NAME   the benchmark (needs a quiet machine)
  counts --machine NAME      what baselines by hour cost; in this process, without containers
  smoke                a very small run that proves the tool works; its times mean nothing

Options:
  --busy-ok            run on a busy machine all the same; the run file says so
  --sizes A,B          alerts in each corpus (100000,1000000)
  --repeats N          times each system is measured at each size (3)
  --cpus N             processors each system may use (8)
  --cpuset LIST        those processors, such as 0-3,8 (the first that Linux spreads work over)
  --memory MB          memory each system may use (8192)
  --heaps A,B          Java heaps of the stock indexer, in MB (1024,4096)
  --image NAME         hushwatch-index image (hushwatch/index:local)
  --compare templates  hushwatch-index with and without template numbers, not the stock indexer
  --work DIR           for corpora and throwaway files (target/index-bench)
  --out DIR            for the run file and summary (runs/NAME)
";

struct Options {
    /// How many processors each system gets, and which, if named.
    cpus: usize,
    machine: String,
    busy_ok: bool,
    smoke: bool,
    sizes: Vec<u64>,
    repeats: u32,
    limits: Limits,
    heaps: Vec<u32>,
    image: String,
    /// With and without the template column, instead of the stock indexer.
    templates: bool,
    work: PathBuf,
    out: Option<PathBuf>,
    samples: u64,
    small_bulks: u64,
}

fn options(a: &[String]) -> Res<Options> {
    let mut o = Options {
        machine: String::new(),
        busy_ok: false,
        smoke: false,
        sizes: vec![100_000, 1_000_000],
        repeats: 3,
        cpus: 8,
        limits: Limits {
            cpus: vec![],
            memory_mb: 8192,
        },
        // The size Wazuh's own single-node compose file sets, and half the
        // memory limit, which is what OpenSearch recommends.
        heaps: vec![1024, 4096],
        image: IMAGE.into(),
        templates: false,
        work: "target/index-bench".into(),
        out: None,
        samples: 100,
        small_bulks: 200,
    };
    let list = |v: &str| {
        v.split(',')
            .map(|n| {
                n.trim()
                    .parse::<u64>()
                    .map_err(|_| format!("not a number: {n}"))
            })
            .collect::<Res<Vec<_>>>()
    };
    let mut i = a.iter();
    while let Some(k) = i.next() {
        if k == "--busy-ok" {
            o.busy_ok = true;
            continue;
        }
        let v = i.next().ok_or(format!("{k} needs a value"))?;
        let n = || v.parse::<u32>().map_err(|_| format!("{k}: not a number"));
        match k.as_str() {
            "--machine" => o.machine = v.clone(),
            "--sizes" => o.sizes = list(v)?,
            "--repeats" => o.repeats = n()?.max(1),
            "--cpus" => o.cpus = n()? as usize,
            "--cpuset" => o.limits.cpus = cpu_list(v).ok_or("--cpuset is a list such as 0-3,8")?,
            "--memory" => o.limits.memory_mb = n()?,
            "--heaps" => o.heaps = list(v)?.into_iter().map(|n| n as u32).collect(),
            "--image" => o.image = v.clone(),
            "--compare" if v == "templates" => {
                o.templates = true;
                docker::use_name("hushwatch-bench-templates");
            }
            "--compare" => return Err("--compare knows only: templates".into()),
            "--work" => o.work = v.into(),
            "--out" => o.out = Some(v.into()),
            _ => return Err(format!("unknown option {k}; see --help")),
        }
    }
    if o.machine.contains(['/', '\\']) {
        return Err("--machine is a name, not a path".into());
    }
    if o.limits.cpus.is_empty() {
        o.limits.cpus = shared_cpus().into_iter().take(o.cpus).collect();
    } else {
        o.cpus = o.limits.cpus.len();
    }
    Ok(o)
}

/// Reads `0-3,8`.
fn cpu_list(s: &str) -> Option<Vec<u32>> {
    let mut out = Vec::new();
    for p in s.trim().split(',').filter(|p| !p.is_empty()) {
        let (a, b) = p.split_once('-').unwrap_or((p, p));
        out.extend(a.trim().parse::<u32>().ok()?..=b.trim().parse().ok()?);
    }
    Some(out)
}

/// The processors Linux spreads threads over. It does not do so over those
/// kept apart with `isolcpus`: a program given them runs all its threads on
/// one, whatever the number.
fn shared_cpus() -> Vec<u32> {
    let read = |f: &str| {
        let s = std::fs::read_to_string(format!("/sys/devices/system/cpu/{f}")).unwrap_or_default();
        cpu_list(&s).unwrap_or_default()
    };
    let isolated = read("isolated");
    let mut v = read("online");
    v.retain(|c| !isolated.contains(c));
    v
}

fn main() -> std::process::ExitCode {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let r = match a.first().map(String::as_str) {
        Some("prepare") => options(&a[1..]).and_then(|o| prepare(&o)),
        Some("preflight") => options(&a[1..]).and_then(|o| preflight(&o).map(drop)),
        Some("run") => options(&a[1..]).and_then(|o| {
            if o.machine.is_empty() {
                return Err("name the machine with --machine; the results go to runs/NAME".into());
            }
            bench(&o)
        }),
        Some("smoke") => options(&a[1..]).and_then(|mut o| {
            (o.smoke, o.busy_ok, o.repeats, o.samples, o.small_bulks) = (true, true, 1, 5, 4);
            o.sizes = vec![3000];
            o.machine = "smoke".into();
            o.cpus = o.limits.cpus.len();
            bench(&o)
        }),
        // Started by the next one.
        Some("counts-memory") if a.len() == 3 => counts::peak(&a[1], &a[2]),
        Some("counts") => options(&a[1..]).and_then(|o| {
            let v = counts::measure(&o.sizes, &o.machine, o.samples, &o.work, o.busy_ok)?;
            let out = o
                .out
                .clone()
                .unwrap_or_else(|| PathBuf::from("runs").join(&o.machine));
            std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
            let day = jiff::Timestamp::now().strftime("%Y-%m-%d");
            let file = out.join(format!("{day}-t4-counts.json"));
            if file.exists() {
                return Err(format!("{} is there already", file.display()));
            }
            std::fs::write(&file, format!("{v:#}\n")).map_err(|e| e.to_string())?;
            println!("{}", file.display());
            Ok(())
        }),
        _ => {
            print!("{HELP}");
            Ok(())
        }
    };
    match r {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hushwatch-index-bench: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn prepare(o: &Options) -> Res<()> {
    for i in [INDEXER, MANAGER] {
        if !has_image(i) {
            println!("fetching {i}");
            docker(&["pull", i])?;
        }
    }
    if !has_image(&o.image) {
        return Err(format!(
            "the image {} is missing; build it as docs/index-benchmark.md says",
            o.image
        ));
    }
    for n in &o.sizes {
        let t = Instant::now();
        let p = corpus::make(&o.work, *n).map_err(|e| e.to_string())?;
        let mb = std::fs::metadata(&p).map_or(0, |m| m.len() >> 20);
        println!("corpus of {n} alerts: {mb} MB, {} s", t.elapsed().as_secs());
    }
    Ok(())
}

fn number(file: &str, key: &str) -> f64 {
    let s = std::fs::read_to_string(file).unwrap_or_default();
    let l = s.lines().find(|l| l.starts_with(key)).unwrap_or("");
    l[key.len().min(l.len())..]
        .split_whitespace()
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or(0.0)
}

fn load() -> f64 {
    number("/proc/loadavg", "")
}

/// Processor use of the containers that are not under test, in percent of
/// one processor.
fn others() -> f64 {
    let o =
        docker(&["stats", "--no-stream", "--format", "{{.Name}} {{.CPUPerc}}"]).unwrap_or_default();
    o.lines()
        .filter(|l| !l.starts_with(docker::name()))
        .filter_map(|l| {
            l.rsplit(' ')
                .next()?
                .trim_end_matches('%')
                .parse::<f64>()
                .ok()
        })
        .sum()
}

fn preflight(o: &Options) -> Res<Value> {
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let load = load();
    let free = number("/proc/meminfo", "MemAvailable:") / 1024.0;
    let dir = o
        .work
        .ancestors()
        .find(|p| p.is_dir())
        .unwrap_or(Path::new("."));
    let disk = free_disk(dir)? >> 30;
    let maps = number("/proc/sys/vm/max_map_count", "");
    let other = others();
    let max_load = cores as f64 / 10.0;
    let need_disk = 10 + o.sizes.iter().max().unwrap_or(&0) / 100_000;
    let mut bad = Vec::new();
    let mut say = |ok: bool, what: String, why: &str| {
        println!("{} {what}", if ok { "ok  " } else { "FAIL" });
        if !ok {
            bad.push(why.to_string());
        }
    };
    say(
        load <= max_load,
        format!("load {load:.1} on {cores} processors (at most {max_load:.1})"),
        "the machine is busy",
    );
    say(
        other <= max_load * 100.0,
        format!(
            "other containers use {other:.0} % of a processor (at most {:.0} %)",
            max_load * 100.0
        ),
        "other containers are busy",
    );
    let mut must = Vec::new();
    let mut need = |ok: bool, what: String| {
        println!("{} {what}", if ok { "ok  " } else { "FAIL" });
        if !ok {
            must.push(what);
        }
    };
    let shared = shared_cpus();
    let own = &o.limits.cpus;
    need(
        own.len() == o.cpus && own.iter().all(|c| shared.contains(c)),
        format!(
            "processors {} for {} asked (Linux spreads work over {} here; the others are set apart with isolcpus)",
            docker::list(own),
            o.cpus,
            shared.len()
        ),
    );
    need(
        free > o.limits.memory_mb as f64 * 1.25,
        format!(
            "{free:.0} MB of memory free (needs {:.0})",
            o.limits.memory_mb as f64 * 1.25
        ),
    );
    need(
        disk > need_disk,
        format!("{disk} GB of disk free (needs {need_disk})"),
    );
    need(
        maps >= 262_144.0,
        format!("vm.max_map_count is {maps} (the stock indexer needs 262144)"),
    );
    for i in [INDEXER, MANAGER, &o.image] {
        need(
            has_image(i),
            format!("image {}", i.split('@').next().unwrap_or(i)),
        );
    }
    for n in &o.sizes {
        need(
            o.smoke || corpus::path(&o.work, *n).exists(),
            format!("corpus of {n} alerts"),
        );
    }
    if !must.is_empty() {
        return Err(format!(
            "not possible here: {}; `prepare` makes images and corpora",
            must.join("; ")
        ));
    }
    if !bad.is_empty() {
        if !o.busy_ok {
            return Err(format!(
                "{}: the times would mean little. --busy-ok runs all the same",
                bad.join(", ")
            ));
        }
        println!("running all the same: {}", bad.join(", "));
    }
    Ok(
        json!({"load_1min": load, "processors": cores, "memory_free_mb": free as u64, "disk_free_gb": disk,
        "other_containers_cpu_percent": other, "quiet": bad.is_empty()}),
    )
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    let i = ((sorted.len() as f64 * p).ceil() as usize).clamp(1, sorted.len().max(1)) - 1;
    sorted.get(i).copied().unwrap_or(0.0)
}

fn round(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

const SEARCH: &str = "/wazuh-alerts-*/_search?ignore_unavailable=true";

/// Loads a file with four writers. Returns alerts per second.
fn fill(c: &Client, file: &Path, n: u64) -> Res<f64> {
    let f = std::fs::File::open(file).map_err(|e| e.to_string())?;
    let f = Mutex::new(BufReader::with_capacity(8 << 20, f));
    let t = Instant::now();
    std::thread::scope(|s| {
        let work = || -> Res<()> {
            loop {
                let (body, k) = {
                    let mut f = f.lock().map_err(|_| "a writer failed")?;
                    corpus::next(&mut f, 1000).map_err(|e| e.to_string())?
                };
                if k == 0 {
                    return Ok(());
                }
                c.bulk(&body)?;
            }
        };
        let h: Vec<_> = (0..4).map(|_| s.spawn(work)).collect();
        h.into_iter()
            .try_for_each(|h| h.join().map_err(|_| "a writer failed".to_string())?)
    })?;
    Ok(n as f64 / t.elapsed().as_secs_f64())
}

/// One system, from an empty start to the last search.
fn measure(
    o: &Options,
    setup: &Setup,
    files: &(String, String),
    s: &System,
    n: u64,
) -> Res<(Value, Vec<Value>)> {
    let t = Instant::now();
    let mut box_ = setup.start(s, &o.image, &o.limits)?;
    let r = (|| {
        let c = Client::new(&box_)?;
        c.wait("/_cluster/health", "", Duration::from_secs(300), |v| {
            v["status"] != "red"
        })
        .map_err(|e| format!("{e}\n{}", box_.log()))?;
        let empty_start = t.elapsed().as_secs_f64();
        // The stock indexer sets up its users a little after it answers.
        c.wait(
            "/_template/none?ignore=404",
            "",
            Duration::from_secs(1),
            |_| true,
        )
        .ok();
        c.json("PUT", "/_template/wazuh", &files.0)?;
        c.json("PUT", &format!("/_ingest/pipeline/{PIPELINE}"), &files.1)?;
        let mut load_seen = vec![load()];

        let rate = fill(&c, &corpus::path(&o.work, n), n)?;
        c.json("POST", "/wazuh-alerts-*/_refresh", "")?;
        let count = c.json("GET", "/wazuh-alerts-*/_count", "")?["count"].as_u64();
        if count != Some(n) {
            return Err(format!(
                "{n} alerts were written, but {count:?} can be found"
            ));
        }
        let small = corpus::small_bulks(o.small_bulks);
        let t = Instant::now();
        small.iter().try_for_each(|b| c.bulk(b))?;
        let small_rate = small.len() as f64 * 50.0 / t.elapsed().as_secs_f64();
        c.json("POST", "/_all/_flush", "")
            .or_else(|_| c.json("POST", "/_flush", ""))?;
        // Merges after the load are part of neither figure.
        std::thread::sleep(Duration::from_secs(if o.smoke { 1 } else { 30 }));
        let loaded = box_.memory()?;
        let disk = box_.disk(s)?;

        box_.stop()?;
        let t = Instant::now();
        box_.start()?;
        let c = Client::new(&box_)?;
        c.wait(
            "/wazuh-alerts-*/_count",
            "",
            Duration::from_secs(600),
            |v| v["count"] == json!(n) && v["_shards"]["failed"] == 0,
        )
        .map_err(|e| format!("{e}\n{}", box_.log()))?;
        let start = t.elapsed().as_secs_f64();

        // Seeds of their own for warming up, for the comparison and for the
        // timed searches, so that nothing timed was asked before.
        for i in 0..o.samples / 2 {
            for q in &SHAPES {
                c.raw("POST", SEARCH, &q.body(1_000_000 + i))?;
            }
        }
        let mut answers = Vec::new();
        for q in &SHAPES {
            for i in 0..if o.smoke { 4 } else { 10 } {
                answers.push(essence(&c.json("POST", SEARCH, &q.body(2_000_000 + i))?));
            }
        }
        let mut shapes = BTreeMap::new();
        for q in &SHAPES {
            let mut ms = Vec::new();
            for i in 0..o.samples {
                ms.push(c.raw("POST", SEARCH, &q.body(i))?.1.as_secs_f64() * 1000.0);
            }
            ms.sort_by(f64::total_cmp);
            shapes.insert(q.name, json!({"p50_ms": round(percentile(&ms, 0.5)), "p95_ms": round(percentile(&ms, 0.95)), "p99_ms": round(percentile(&ms, 0.99))}));
        }
        load_seen.push(load());
        // Eight people at once, all shapes mixed.
        let secs = if o.smoke { 1 } else { 20 };
        let end = Instant::now() + Duration::from_secs(secs);
        let done: Res<Vec<u64>> = std::thread::scope(|sc| {
            let h: Vec<_> = (0..8u64)
                .map(|w| {
                    let c = &c;
                    sc.spawn(move || {
                        let mut k = 0;
                        while Instant::now() < end {
                            let q = &SHAPES[((w + k) % SHAPES.len() as u64) as usize];
                            c.raw("POST", SEARCH, &q.body(3_000_000 + w * 1_000_000 + k))?;
                            k += 1;
                        }
                        Ok(k)
                    })
                })
                .collect();
            h.into_iter()
                .map(|h| h.join().map_err(|_| "a reader failed".to_string())?)
                .collect()
        });
        let searched = box_.memory()?;
        Ok((
            json!({
                "system": s.name(), "alerts": n,
                "start_empty_s": round(empty_start), "start_with_data_s": round(start),
                "bulk_1000_4_writers_alerts_per_s": rate.round(),
                "bulk_50_1_writer_alerts_per_s": small_rate.round(),
                "disk_bytes": disk,
                "memory_after_load_bytes": loaded.0, "memory_peak_load_bytes": loaded.1,
                "memory_after_search_bytes": searched.0, "memory_peak_search_bytes": searched.1,
                "search": shapes,
                "mixed_8_clients_searches_per_s": round(done?.iter().sum::<u64>() as f64 / secs as f64),
                "load_1min_seen": load_seen
            }),
            answers,
        ))
    })();
    r.map_err(|e: String| format!("{}: {e}", s.name()))
}

fn bench(o: &Options) -> Res<()> {
    if o.smoke {
        println!("SMOKE TEST: proves that the tool works; its times mean nothing.");
        prepare(o)?;
    }
    let before = preflight(o)?;
    let began = Instant::now();
    let at = jiff::Timestamp::now();
    let day = at.strftime("%Y-%m-%d").to_string();
    let name = if o.templates {
        format!("{day}-t2-template-column")
    } else {
        format!("{day}-d9-index-bench")
    };
    let out = match (&o.out, o.smoke) {
        (Some(d), _) => d.clone(),
        (None, true) => o.work.join("smoke"),
        (None, false) => Path::new("runs").join(&o.machine),
    };
    std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
    let file = out.join(format!("{name}.json"));
    if file.exists() && !o.smoke {
        return Err(format!(
            "{} exists; run files are never overwritten",
            file.display()
        ));
    }
    // This tool's own eight clients must not share one processor either.
    let me = std::process::id().to_string();
    run(
        "taskset",
        &["-a", "-c", "-p", &docker::list(&shared_cpus()), &me],
    )?;
    let setup = Setup::new(o.work.join("setup"))?;
    let files = setup.stock_files()?;
    let mut systems = vec![System::Hushwatch];
    if o.templates {
        systems.push(System::NoTemplates);
    } else {
        systems.extend(o.heaps.iter().map(|h| System::Stock(*h)));
    }

    let mut results = Vec::new();
    let mut checks = Vec::new();
    let mut same = true;
    for n in &o.sizes {
        let mut answers: BTreeMap<usize, Vec<Value>> = BTreeMap::new();
        for r in 0..o.repeats as usize {
            // Another order each time, so that none always goes first.
            for k in 0..systems.len() {
                let k = (k + r) % systems.len();
                println!(
                    "[{:>5} s] {n} alerts, round {}: {}",
                    began.elapsed().as_secs(),
                    r + 1,
                    systems[k].name()
                );
                let (mut v, a) = measure(o, &setup, &files, &systems[k], *n)?;
                v["round"] = json!(r + 1);
                results.push(v);
                answers.entry(k).or_insert(a);
            }
        }
        let per = answers[&0].len() / SHAPES.len();
        for k in 1..systems.len() {
            let (mut wrong, mut unsure) = (Vec::new(), Vec::new());
            for (i, (a, b)) in answers[&k].iter().zip(&answers[&0]).enumerate() {
                let q = &SHAPES[i / per];
                let mut d = Vec::new();
                differ(a, b, if q.estimate { 0.05 } else { 0.0 }, q.name, &mut d);
                for x in d {
                    if let Some(x) = x.strip_prefix('~') {
                        unsure.push(x.to_string())
                    } else {
                        wrong.push(x)
                    }
                }
            }
            same &= wrong.is_empty();
            checks.push(json!({"alerts": n, "compared_with": systems[k].name(), "searches_compared": answers[&k].len(),
                "same": wrong.is_empty(), "differences": wrong.iter().take(20).collect::<Vec<_>>(),
                "not_comparable": unsure.iter().take(20).collect::<Vec<_>>()}));
        }
    }
    let after = load();
    let line = |c: &str, a: &[&str]| run(c, a).unwrap_or_default();
    let v = json!({
        "what": if o.templates { "hushwatch-index with and without template numbers" } else { "hushwatch-index against the stock Wazuh indexer" },
        "smoke_test": o.smoke,
        "date": at.strftime("%Y-%m-%dT%H:%M:%SZ").to_string(),
        "machine": o.machine,
        "cpu": std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default().lines().find(|l| l.starts_with("model name")).and_then(|l| l.split(": ").nth(1)).unwrap_or(""),
        "kernel": line("uname", &["-srm"]),
        "docker": line("docker", &["version", "--format", "{{.Server.Version}}"]),
        "rust": line("rustc", &["--version"]),
        "commit": line("git", &["rev-parse", "--short", "HEAD"]),
        "images": {"stock": INDEXER, "hushwatch_index": image_id(&o.image)},
        "command": format!("cargo run --release -p hushwatch-index-bench -- run --machine {} --sizes {} --repeats {} --cpuset {} --memory {} --heaps {}{}{}{}",
            o.machine, o.sizes.iter().map(u64::to_string).collect::<Vec<_>>().join(","), o.repeats, docker::list(&o.limits.cpus), o.limits.memory_mb,
            o.heaps.iter().map(u32::to_string).collect::<Vec<_>>().join(","), if o.busy_ok { " --busy-ok" } else { "" },
            if o.templates { " --compare templates" } else { "" }, if o.image == IMAGE { String::new() } else { format!(" --image {}", o.image) }),
        "limits": {"cpus": o.cpus, "cpuset": docker::list(&o.limits.cpus), "memory_mb": o.limits.memory_mb},
        "settings": "index template and pipeline of the stock manager image for both; refresh every 5 s; every bulk write on disk before it is acknowledged",
        "machine_before": before, "load_1min_after": after,
        "seconds": began.elapsed().as_secs(),
        "same_answers": checks,
        "results": results
    });
    std::fs::write(&file, format!("{v:#}\n")).map_err(|e| e.to_string())?;
    let text = summary(&v);
    std::fs::write(file.with_extension("txt"), &text).map_err(|e| e.to_string())?;
    println!("\n{text}\nwritten: {}", file.display());
    if same {
        Ok(())
    } else {
        Err("the systems gave different answers; see same_answers in the run file".into())
    }
}

/// Medians over the rounds, side by side. No verdict: the reader compares.
fn summary(v: &Value) -> String {
    let rs = v["results"].as_array().cloned().unwrap_or_default();
    let mut names: Vec<&str> = Vec::new();
    let mut sizes: Vec<u64> = Vec::new();
    for r in &rs {
        let (n, k) = (
            r["system"].as_str().unwrap_or(""),
            r["alerts"].as_u64().unwrap_or(0),
        );
        if !names.contains(&n) {
            names.push(n)
        }
        if !sizes.contains(&k) {
            sizes.push(k)
        }
    }
    let mut out = format!(
        "{}{}, {}, {} CPUs and {} MB each\n",
        if v["smoke_test"] == true {
            "SMOKE TEST, TIMES MEAN NOTHING. "
        } else {
            ""
        },
        v["date"].as_str().unwrap_or(""),
        v["cpu"].as_str().unwrap_or(""),
        v["limits"]["cpus"],
        v["limits"]["memory_mb"]
    );
    if v["machine_before"]["quiet"] == false {
        out += "The machine was BUSY; do not rely on these times.\n";
    }
    let mb = 1048576.0;
    let mut rows: Vec<(String, String, f64)> = vec![
        (
            "write, bulks of 1000, 4 writers (alerts/s)".into(),
            "/bulk_1000_4_writers_alerts_per_s".into(),
            1.0,
        ),
        (
            "write, bulks of 50, 1 writer (alerts/s)".into(),
            "/bulk_50_1_writer_alerts_per_s".into(),
            1.0,
        ),
        ("disk (MB)".into(), "/disk_bytes".into(), mb),
        (
            "own memory after loading (MB)".into(),
            "/memory_after_load_bytes".into(),
            mb,
        ),
        (
            "own memory after searching (MB)".into(),
            "/memory_after_search_bytes".into(),
            mb,
        ),
        ("start, empty (s)".into(), "/start_empty_s".into(), 1.0),
        (
            "start, with data (s)".into(),
            "/start_with_data_s".into(),
            1.0,
        ),
        (
            "mixed searches, 8 clients (per s)".into(),
            "/mixed_8_clients_searches_per_s".into(),
            1.0,
        ),
    ];
    for q in &SHAPES {
        for p in ["p50", "p95", "p99"] {
            rows.push((
                format!("{} {p} (ms)", q.name),
                format!("/search/{}/{p}_ms", q.name),
                1.0,
            ));
        }
    }
    for n in sizes {
        out += &format!("\n{n} alerts, medians of the rounds\n{:44}", "");
        names.iter().for_each(|s| out += &format!("{s:>30}"));
        out.push('\n');
        for (label, at, by) in &rows {
            out += &format!("{label:44}");
            for s in &names {
                let mut x: Vec<f64> = rs
                    .iter()
                    .filter(|r| r["system"] == **s && r["alerts"] == n)
                    .filter_map(|r| r.pointer(at)?.as_f64())
                    .collect();
                x.sort_by(f64::total_cmp);
                out += &format!("{:>30.2}", percentile(&x, 0.5) / by);
            }
            out.push('\n');
        }
    }
    out += "\nSame answers from both:\n";
    for c in v["same_answers"].as_array().into_iter().flatten() {
        out += &format!(
            "  {} alerts, {}: {} of {} searches compared, {} not comparable\n",
            c["alerts"],
            c["compared_with"].as_str().unwrap_or(""),
            if c["same"] == true {
                "all the same"
            } else {
                "DIFFERENCES FOUND"
            },
            c["searches_compared"],
            c["not_comparable"].as_array().map_or(0, Vec::len)
        );
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn processor_lists() {
        assert_eq!(super::cpu_list("0-2,8\n"), Some(vec![0, 1, 2, 8]));
        assert_eq!(super::cpu_list(""), Some(vec![]));
        assert_eq!(super::cpu_list("a"), None);
    }
}
