//! The systems under test, each in a container of its own that this tool
//! makes and removes again.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

pub const INDEXER: &str = "wazuh/wazuh-indexer:4.14.10@sha256:1d2aeadb9de88c6d17ce12030606425deca5a210cdf5c87008843da38eb629ea";
pub const MANAGER: &str = "wazuh/wazuh-manager:4.14.10@sha256:eabfa7ee4e63acb51c2130fa0583e30f843d030b091cf45a4fbd93d78fa21517";
static NAME: OnceLock<&'static str> = OnceLock::new();

/// The container and volume this tool makes. Runs that may happen side by
/// side need names of their own, or one would remove the other's.
pub fn name() -> &'static str {
    NAME.get_or_init(|| "hushwatch-bench")
}

/// To be called before anything else here.
pub fn use_name(n: &'static str) {
    let _ = NAME.set(n);
}

const LABEL: &str = "hushwatch.bench";

pub type Res<T> = Result<T, String>;

pub fn run(cmd: &str, args: &[&str]) -> Res<String> {
    let o = Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| format!("{cmd}: {e}"))?;
    if !o.status.success() {
        return Err(format!(
            "{cmd} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&o.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
}

pub fn docker(args: &[&str]) -> Res<String> {
    run("docker", args)
}

/// What is measured.
#[derive(Clone, Debug, PartialEq)]
pub enum System {
    Hushwatch,
    /// hushwatch-index without template numbers.
    NoTemplates,
    /// The stock indexer with this much Java heap, in MB.
    Stock(u32),
}

impl System {
    pub fn name(&self) -> String {
        match self {
            System::Hushwatch => "hushwatch-index".into(),
            System::NoTemplates => "without templates".into(),
            System::Stock(mb) => format!("wazuh-indexer, heap {mb} MB"),
        }
    }
}

#[derive(Clone)]
pub struct Limits {
    /// Named, so that both systems get the same ones.
    pub cpus: Vec<u32>,
    pub memory_mb: u32,
}

/// A running system. Dropped, it is removed with its data.
pub struct Container {
    pub url: String,
    pub auth: (&'static str, String),
    pub ca: PathBuf,
}

/// Removes what an earlier run left, and only if this tool made it.
pub fn remove() -> Res<()> {
    let is = |kind: &str| -> Res<Option<bool>> {
        let f = if kind == "volume" {
            ".Labels"
        } else {
            ".Config.Labels"
        };
        let f = format!("{{{{index {f} \"{LABEL}\"}}}}");
        match docker(&[kind, "inspect", "--format", &f, name()]) {
            Ok(l) => Ok(Some(l == "1")),
            Err(e) if e.to_lowercase().contains("no such") => Ok(None),
            Err(e) => Err(e),
        }
    };
    for kind in ["container", "volume"] {
        match is(kind)? {
            Some(true) if kind == "container" => drop(docker(&["container", "rm", "-f", name()])?),
            Some(true) => drop(docker(&["volume", "rm", name()])?),
            Some(false) => {
                return Err(format!(
                    "a {kind} named {} exists that this tool did not make; it was left alone",
                    name()
                ));
            }
            None => {}
        }
    }
    Ok(())
}

impl Drop for Container {
    fn drop(&mut self) {
        if let Err(e) = remove() {
            eprintln!("could not clean up: {e}");
        }
    }
}

/// Certificates and settings for both systems.
pub struct Setup {
    dir: PathBuf,
    password: String,
}

impl Setup {
    pub fn new(dir: PathBuf) -> Res<Setup> {
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        // Docker takes a relative path for the name of a volume.
        let dir = dir.canonicalize().map_err(|e| e.to_string())?;
        let s = Setup {
            password: run("openssl", &["rand", "-hex", "16"])?,
            dir,
        };
        let p = |f: &str| s.file(f);
        run(
            "openssl",
            &[
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "30",
                "-subj",
                "/CN=bench-ca",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-keyout",
                &p("ca.key"),
                "-out",
                &p("ca.pem"),
            ],
        )?;
        for (name, dn) in [("node", "/O=bench/CN=node"), ("admin", "/O=bench/CN=admin")] {
            let (key, csr, pem, ext) = (
                p(&format!("{name}.key")),
                p("csr"),
                p(&format!("{name}.pem")),
                p("ext"),
            );
            std::fs::write(
                &ext,
                "subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n",
            )
            .map_err(|e| e.to_string())?;
            run(
                "openssl",
                &[
                    "req", "-newkey", "rsa:2048", "-nodes", "-subj", dn, "-keyout", &key, "-out",
                    &csr,
                ],
            )?;
            run(
                "openssl",
                &[
                    "x509",
                    "-req",
                    "-in",
                    &csr,
                    "-CA",
                    &p("ca.pem"),
                    "-CAkey",
                    &p("ca.key"),
                    "-CAcreateserial",
                    "-days",
                    "30",
                    "-extfile",
                    &ext,
                    "-out",
                    &pem,
                ],
            )?;
        }
        std::fs::write(p("users"), format!("admin:admin:{}\n", s.password))
            .map_err(|e| e.to_string())?;
        std::fs::write(p("opensearch.yml"), OPENSEARCH_YML).map_err(|e| e.to_string())?;
        // The containers run as other users. These are throwaway.
        for f in [
            "node.key",
            "admin.key",
            "users",
            "opensearch.yml",
            "ca.pem",
            "node.pem",
            "admin.pem",
        ] {
            run("chmod", &["644", &p(f)])?;
        }
        Ok(s)
    }

    fn file(&self, f: &str) -> String {
        self.dir.join(f).display().to_string()
    }

    /// Filebeat's index template and pipeline as the stock manager image
    /// ships them. They are not part of this repo: their licence differs.
    pub fn stock_files(&self) -> Res<(String, String)> {
        let id = docker(&["create", "--label", &format!("{LABEL}=1"), MANAGER])?;
        let r = (|| {
            docker(&[
                "cp",
                &format!("{id}:/var/ossec/data_tmp/exclusion/etc/filebeat/wazuh-template.json"),
                &self.file("template.json"),
            ])?;
            docker(&[
                "cp",
                &format!("{id}:/usr/share/filebeat/module/wazuh/alerts/ingest/pipeline.json"),
                &self.file("pipeline.json"),
            ])?;
            let read = |f: &str| std::fs::read_to_string(self.file(f)).map_err(|e| e.to_string());
            Ok((read("template.json")?, read("pipeline.json")?))
        })();
        docker(&["rm", &id])?;
        r
    }

    /// Starts a system with no data. It listens on a free loopback port.
    pub fn start(&self, s: &System, image: &str, l: &Limits) -> Res<Container> {
        remove()?;
        let label = format!("{LABEL}=1");
        docker(&["volume", "create", "--label", &label, name()])?;
        let (cpus, mem) = (list(&l.cpus), format!("{}m", l.memory_mb));
        let mut a: Vec<String> = [
            "run",
            "-d",
            "--name",
            name(),
            "--label",
            &label,
            "--cpuset-cpus",
            &cpus,
            "--memory",
            &mem,
            "--memory-swap",
            &mem,
            "--ulimit",
            "nofile=65536:65536",
            "--ulimit",
            "memlock=-1:-1",
            "-p",
            "127.0.0.1::9200",
        ]
        .map(String::from)
        .to_vec();
        let mut mount =
            |from: &str, to: &str| a.extend(["-v".into(), format!("{}:{to}:ro", self.file(from))]);
        match s {
            System::Hushwatch | System::NoTemplates => {
                mount("users", "/run/users");
                mount("node.pem", "/run/cert.pem");
                mount("node.key", "/run/key.pem");
                a.extend(["-v".into(), format!("{}:/data", name())]);
                if *s == System::NoTemplates {
                    a.extend(["-e".into(), "HUSHWATCH_INDEX_TEMPLATES=0".into()]);
                }
                for e in [
                    "DATA=/data",
                    "USERS=/run/users",
                    "LISTEN=0.0.0.0:9200",
                    "TLS_CERT=/run/cert.pem",
                    "TLS_KEY=/run/key.pem",
                    "KEEP_DAYS=0",
                    "MAX_GB=0",
                    "MIN_FREE_GB=1",
                ] {
                    a.extend(["-e".into(), format!("HUSHWATCH_INDEX_{e}")]);
                }
                a.push(image.into());
            }
            System::Stock(heap) => {
                let c = "/usr/share/wazuh-indexer/config";
                mount("opensearch.yml", &format!("{c}/opensearch.yml"));
                for f in ["ca.pem", "node.pem", "node.key", "admin.pem"] {
                    mount(f, &format!("{c}/certs/{f}"));
                }
                mount("admin.key", &format!("{c}/certs/admin-key.pem"));
                a.extend([
                    "-v".into(),
                    format!("{}:/var/lib/wazuh-indexer", name()),
                    "-e".into(),
                    format!("OPENSEARCH_JAVA_OPTS=-Xms{heap}m -Xmx{heap}m"),
                    INDEXER.into(),
                ]);
            }
        }
        let a: Vec<&str> = a.iter().map(String::as_str).collect();
        let made = docker(&a);
        let mut c = Container {
            url: String::new(),
            auth: (
                "admin",
                match s {
                    System::Hushwatch | System::NoTemplates => self.password.clone(),
                    // What the image is delivered with; it only listens on loopback.
                    System::Stock(_) => "admin".into(),
                },
            ),
            ca: self.dir.join("ca.pem"),
        };
        made?;
        c.find_port()?;
        Ok(c)
    }
}

impl Container {
    fn find_port(&mut self) -> Res<()> {
        let p = docker(&["port", name(), "9200/tcp"])?;
        let port = p
            .lines()
            .next()
            .and_then(|l| l.rsplit(':').next())
            .ok_or("no port")?;
        self.url = format!("https://localhost:{port}");
        Ok(())
    }

    pub fn stop(&self) -> Res<()> {
        docker(&["stop", "-t", "120", name()]).map(drop)
    }

    pub fn start(&mut self) -> Res<()> {
        docker(&["start", name()])?;
        // The port may be another one now.
        self.find_port()
    }

    pub fn disk(&self, s: &System) -> Res<u64> {
        let dir = match s {
            System::Hushwatch | System::NoTemplates => "/data",
            System::Stock(_) => "/var/lib/wazuh-indexer",
        };
        let o = docker(&["exec", name(), "du", "-s", "--block-size=1", dir])?;
        o.split_whitespace()
            .next()
            .and_then(|n| n.parse().ok())
            .ok_or(format!("du said {o}"))
    }

    /// Memory the processes hold themselves, and the most the container
    /// used with file cache, in bytes.
    pub fn memory(&self) -> Res<(u64, u64)> {
        let stat = docker(&["exec", name(), "cat", "/sys/fs/cgroup/memory.stat"])?;
        let anon = stat
            .lines()
            .find_map(|l| l.strip_prefix("anon "))
            .and_then(|n| n.parse().ok())
            .ok_or("no memory figures")?;
        let peak = docker(&["exec", name(), "cat", "/sys/fs/cgroup/memory.peak"])?
            .parse()
            .map_err(|_| "no memory peak")?;
        Ok((anon, peak))
    }

    pub fn log(&self) -> String {
        docker(&["logs", "--tail", "30", name()]).unwrap_or_default()
    }
}

/// `0,3,4`, as Docker takes it.
pub fn list(cpus: &[u32]) -> String {
    let v: Vec<String> = cpus.iter().map(u32::to_string).collect();
    v.join(",")
}

pub fn has_image(i: &str) -> bool {
    docker(&["image", "inspect", "--format", "{{.Id}}", i]).is_ok()
}

pub fn image_id(i: &str) -> String {
    docker(&["image", "inspect", "--format", "{{.Id}}", i]).unwrap_or_default()
}

pub fn free_disk(p: &Path) -> Res<u64> {
    let o = run("df", &["--output=avail", "-B1", &p.display().to_string()])?;
    o.lines()
        .last()
        .and_then(|l| l.trim().parse().ok())
        .ok_or("df gave no number".into())
}

const OPENSEARCH_YML: &str = r#"network.host: "0.0.0.0"
node.name: node
cluster.name: bench
path.data: /var/lib/wazuh-indexer
path.logs: /var/log/wazuh-indexer
discovery.type: single-node
compatibility.override_main_response_version: true
plugins.security.ssl.http.enabled: true
plugins.security.ssl.http.pemcert_filepath: /usr/share/wazuh-indexer/config/certs/node.pem
plugins.security.ssl.http.pemkey_filepath: /usr/share/wazuh-indexer/config/certs/node.key
plugins.security.ssl.http.pemtrustedcas_filepath: /usr/share/wazuh-indexer/config/certs/ca.pem
plugins.security.ssl.transport.pemcert_filepath: /usr/share/wazuh-indexer/config/certs/node.pem
plugins.security.ssl.transport.pemkey_filepath: /usr/share/wazuh-indexer/config/certs/node.key
plugins.security.ssl.transport.pemtrustedcas_filepath: /usr/share/wazuh-indexer/config/certs/ca.pem
plugins.security.ssl.transport.enforce_hostname_verification: false
plugins.security.authcz.admin_dn: ["CN=admin,O=bench"]
plugins.security.nodes_dn: ["CN=node,O=bench"]
plugins.security.allow_default_init_securityindex: true
cluster.routing.allocation.disk.threshold_enabled: false
"#;
