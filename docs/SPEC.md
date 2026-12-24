# Behavioural detection stack: spec and hosting plan

Dec 5, 2026 · @Evan Gress

The whole stack fits on one 1U server for a home or small-office network, but not on a small firewall box. The recommended split puts sensing and enforcement on the firewall and everything that stores, correlates or thinks on the 1U.

The stack is a lighter Security Onion: Zeek, Suricata, Wazuh and Zabbix feed a Rust correlation engine that builds hashed, graph and vector views of behaviour, flags patterns like those of AI-driven attack frameworks such as ARTEX, and triggers contained, reversible responses. A local or cloud LLM explains and summarises; it never decides or acts. Every component builds for both x86-64 and ARM64, and none needs Java.

## Goals and limits

The threat is autonomous attack tooling that cannot be stopped by blocklists. After ARTEX's developer pulled it from GitHub on 8 Oct 2026, researchers counted 8,427 exposed consoles through 24 Nov, and 7,596 of them appeared after the takedown ([The Hacker News](https://thehackernews.com/), [Intezer](https://intezer.com/blog/artex-self-sealing-security)). Forks rotate user agents and swap blocked IP addresses, so indicator lists go stale within days. In one documented campaign the tool sprayed passwords at up to 2,900 sign-in attempts a minute and abused OAuth.

What success means:

| Attacker behaviour | Target |
| --- | --- |
| Automated scanning, password spraying, fast reconnaissance | Detected and contained within a minute, with no human in the loop |
| Command-and-control beaconing | Detected within one beacon cycle by timing and TLS fingerprint, not by IP address |
| Stolen credentials and normal admin tools | Detected as a new path in the entity graph or an unusual identity event; a human decides the response |
| A slow attacker who studies the stack | Not a detection goal; prevention and segmentation carry this case |

Non-goals:

- **No action outside your own network.** Containment only. Acting against attacker infrastructure is hacking back, which is illegal in the US.
- **No LLM in the decision or action path.** It reads attacker-controlled text and can be prompt-injected.
- **No packet capture retention beyond a short rolling buffer.** Storage stays sized for a 1U.
- **Not a replacement for prevention.** Phishing-resistant MFA, patching and segmentation remain the first line.

## Architecture

&#91;embedded content: data path · 5 sensors, 5 pipeline stages, 3 outputs\]

Every event gets join keys first, then passes through counters, the entity graph, the vector store and the rules in one pinned-core pipeline. The LLM only writes explanations; the response engine acts only through fixed, expiring playbooks.

## Components

Every tool below is open source and already exists, except the three Rust parts marked new.

| Layer | Component | Job | Output |
| --- | --- | --- | --- |
| Network sensing | Zeek | Protocol logs for every connection: DNS, TLS, HTTP, SSH, files | JSON logs with Community ID and JA4 |
| Network sensing | Suricata | Signature detection; inline blocking on the firewall | EVE JSON alerts with Community ID |
| Fingerprints | Community ID, JA4+ (Zeek package) | One hash per flow; client TLS and HTTP fingerprints that survive IP and user-agent rotation | Fields on every network event |
| Host sensing | Wazuh agents, Sysmon on Windows, auditd or Tetragon on Linux | Process, command-line, file and log events | Wazuh events |
| Identity | Microsoft 365 / Entra sign-in and consent logs, router and VPN logins | Who signed in, from where, with what client | Normalised identity events |
| Deception | OpenCanary, canary tokens (fake credentials, shares, DNS names) | Near-zero false-alarm tripwires that autonomous agents tend to touch | High-confidence alerts |
| Health | Zabbix | Resource and service metrics; sensor-down alarms | Metrics and triggers |
| Rules | Sigma rule library, Suricata rule sets | Portable detection rules | Rule hits |
| Storage and search | **hushwatch-index** (new, Rust on Tantivy) | One-process store on embedded Tantivy with the OpenSearch-compatible API Wazuh needs; no Java | Searchable events |
| Correlation | **hushwatch-engine** (new, Rust) | Joins, scores and links events; owns the graph and vector stores | Detections with evidence |
| Response | **hushwatch-engine-respond** (new, Rust) | Runs fixed playbooks through the firewall API and CrowdSec | Logged, expiring actions |
| Enforcement | Firewall (pfSense or OPNsense), CrowdSec bouncer, pfBlockerNG | Blocks addresses, domains and flows; expires decisions | Firewall rules and DNS blocks |
| Forensics | Velociraptor | Pulls evidence from a host on demand | Collections |
| Triage | Local or cloud LLM, read-only | Writes the incident summary and timeline for a human | Text in the alert |

Suricata is chosen over Snort because it is multithreaded and emits JSON that joins cleanly with Zeek through Community ID. Running both adds load and duplicate alerts for little gain.

## Cross-architecture build

The stack recreates every Security Onion function with parts that build for both x86-64 and ARM64, so the same release runs on the R440 and on Raspberry Pi sensors. Security Onion itself supports x86-64 only.

| Function | Security Onion uses | This stack | Language |
| --- | --- | --- | --- |
| Network metadata | Zeek | Zeek | C++ |
| Signature IDS | Suricata | Suricata | C and Rust |
| Packet capture | Suricata pcap or Stenographer | Suricata rolling pcap | C |
| File analysis | Strelka with YARA | YARA-X, ClamAV | Rust, C |
| Host visibility | Elastic Agent | Wazuh agent, osquery | C, C++ |
| Ingest and parsing | Logstash (Java) | `tw-ingest` | Rust |
| Storage and search | Elasticsearch (Java) | `hushwatch-index on embedded Tantivy; Quickwit optional for archives` | Rust |
| Detection rules | Sigma, YARA, Suricata | `tw-rules` with Sigma | Rust |
| Correlation and alerting | ElastAlert, detections | `hushwatch-engine` | Rust |
| Hunting, cases, approvals | SOC web app, Kibana | `tw-console`: Tauri app over the hushwatch-engine API | Rust and web front end |
| Health monitoring | InfluxDB, Telegraf, Grafana | Zabbix | C |
| Honeypots | OpenCanary | OpenCanary, canary tokens | Python |
| Forensics | Elastic Defend, osquery | Velociraptor | Go |
| Deployment | Salt, x86 container images | Multi-arch container images |  |

Avoid anything that brings Java back: the stock Wazuh indexer once `hushwatch-index` is ready, Logstash, Graylog, TheHive and Cortex.

**Tantivy, not Quickwit, as the storage base.** This follows the earlier hushwatch-index design. `hushwatch-index` embeds Tantivy, the Rust search library Quickwit itself is built on, and skips Quickwit's distributed layer. Three reasons: one process keeps the RAM target low on a single node; the Wazuh dashboard's saved objects and its vulnerability-state indices need documents updated in place by ID, which Quickwit's append-only design handles poorly; and Tantivy's aggregation module already accepts most Elasticsearch-style aggregation JSON. Quickwit stays an option later as a second backend for cheap long-term archives.

**Tauri for the console.** `tw-console` is a Tauri app: a Rust back end with a web front end, built for Windows, macOS and Linux on both architectures. It replaces separate Python tools such as DFIR-IRIS for cases, and gives one place for alerts, hunting, case notes and tier-2 and tier-3 approvals. A Tauri app is a desktop program, not a web server, so the same front end is also served read-only by the hushwatch-engine API for viewing from a phone or another machine.

Build rules for every repo:

- CI builds and tests every crate for `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`, and publishes container images for both.
- Architecture-specific code, such as vector instructions, lives in one module with a plain-Rust or NEON fallback tested against the same results.
- The test suite runs on the R440 and on a Pi before each release.
- Upstream tools without ARM packages are built from source in the image build, not installed by hand.

## Detection

Each store answers a different question, and a detection fires on rules, statistics, similarity or a new graph path. Every detection carries the raw events that triggered it.

| Store | Question it answers | Built from |
| --- | --- | --- |
| Hashes | "Is this the same flow, client or file we saw elsewhere?" | Community ID per flow, JA4+ per client, file hashes from Zeek and Wazuh |
| Time-windowed counters | "Is this rate or spread unusual for this entity?" | Per-host and per-account counts in sliding windows: sign-ins, unique destinations, failed logins, DNS names |
| Entity graph | "Is there a path here that did not exist before?" | Nodes for hosts, accounts, addresses, processes, domains; edges for authenticated-to, connected-to, spawned, resolved |
| Vector store | "Does this session look like a past incident or a known tool?" | Embeddings of event sequences per session (for example the first 60 seconds of a host's new outbound activity) |

Initial detections, in order of build:

1. **Canary touched.** Any use of a canary credential, share or DNS name. Highest confidence.
2. **Spraying and stuffing.** One source failing against many accounts, or one account failing from many sources, per window.
3. **Fast reconnaissance.** One internal host reaching many new ports or hosts in a short window.
4. **Beaconing.** Regular outbound intervals with low jitter to a rare destination, grouped by JA4 rather than IP.
5. **New lateral path.** A first-ever authentication edge between two internal hosts, or an account used on a host it has never touched.
6. **Known-tool similarity.** A session close in vector space to a labelled ARTEX-style or C2 session from your own lab captures.
7. **Suricata and Sigma hits** promoted when they coincide with any of the above on the same entity. Suricata's part is built: [D7a](status/D7a.md).

Each rule has a confidence level that sets which response tier it may trigger (next section). Baselines are learned per entity over a burn-in period of two weeks before statistical rules can act automatically.

Slow, deliberate attacks are covered in the [Signal-processing detection companion spec](SPEC-signal.md): per-entity CUSUM, spectrogram and distribution views, long-window and cross-host integration, absence detection, echo-and-absorption signatures, and keyed hopping heartbeats.

## Response policy

Responses are fixed playbooks chosen by rule confidence, never generated on the fly. Every automatic action expires, is logged, and can be undone with one command.

| Tier | Trigger | Allowed actions | Approval |
| --- | --- | --- | --- |
| 0. Record | Any detection | Alert, attach evidence, request LLM summary | None |
| 1. Contain external | High-confidence detection on an external source (canary, spraying, Suricata block-class rule) | Block the external address or JA4 at the firewall for 1 hour, then 24 hours on repeat; add domain to DNS block list | Automatic |
| 2. Contain internal | High-confidence detection on an internal host or account (canary touched from inside, confirmed beaconing) | Move host to quarantine VLAN; disable a local account; revoke sessions | Automatic for hosts and accounts on an opt-in list; otherwise one tap from Evan |
| 3. Wide or lasting | Anything that blocks a subnet, a cloud service, or lasts over 24 hours | As proposed | Always a human |

Guardrails:

- **Never-touch list.** Gateway, DNS servers, the stack's own hosts, Evan's admin accounts and named critical devices are never targets of automatic action.
- **Rate limit.** At most 10 automatic actions per 10 minutes; beyond that the engine stops acting and pages a human, because a flood of triggers is itself a likely attack on the response system.
- **Dry-run first.** Every new playbook runs in log-only mode for two weeks before it may act.
- **LLM limits.** The LLM receives a copy of the evidence marked as untrusted data, returns text only, and has no tool access. Its output never changes a score, a tier or an action.
- **Audit trail.** Every action records rule, evidence, time, expiry and the command to undo it.

## Repos and crates

Two repos of your own plus two you already planned for paralanes. `hushwatch-index` and `hushwatch-engine` are working names from earlier notes and have not had a name check yet.

| Repo | Crate | Owns |
| --- | --- | --- |
| `hushwatch-index` | `hushwatch-index-server` | The subset of the OpenSearch API that Wazuh and its dashboard call, translated to Tantivy queries and aggregations |
|  | `hushwatch-index-store` | Tantivy indexes: daily read-only indices plus a small writable class for dashboard objects and state data, with retention by age |
| `hushwatch-engine` | `tw-ingest` | Readers for Zeek JSON, Suricata EVE, Wazuh alerts, identity logs, canary hits; one normalised event type |
|  | `tw-key` | Community ID, JA4 and entity-ID extraction; the join keys |
|  | `tw-window` | Sliding-window counters and per-entity baselines |
|  | `tw-graph` | Entity graph, embedded; first-seen edge detection |
|  | `tw-vector` | Session embeddings and nearest-neighbour search, embedded |
|  | `tw-rules` | Rule engine: built-in detections plus Sigma rules converted at load |
|  | `tw-triage` | Builds the evidence bundle and requests an LLM summary; text out only |
|  | `tw-respond` | Playbooks, tiers, never-touch list, rate limit, audit log; adapters for pfSense, OPNsense and CrowdSec |
| `stagelanes` | (existing plan) | Pins ingest, keying, windowing, graph and rule stages to cores |
| `bytelanes` | (existing plan) | Batch scoring, embedding distance and checksums on a GPU where one exists |

Design rules carried over from paralanes:

- The graph and vector stores are embedded in the `hushwatch-engine` process at first. An external graph or vector database is added only if one process cannot hold the data, which on one 1U is unlikely for a home or small-office network.
- Every stage of `hushwatch-engine` runs on `stagelanes` with batched handoff; nothing in the hot path waits on the LLM, the disk or the network.
- `tw-respond` is a separate process with its own credentials, so a bug or compromise in ingest cannot act on the firewall directly.

A third repo, `tw-console`, holds the Tauri app. Its front end talks only to the hushwatch-engine HTTP API, so it never touches the stores or the firewall directly.

## Hosting

The split below is the recommendation: the firewall senses and enforces, one 1U server stores, correlates and explains.

### Can it all go on a firewall box?

No, but the firewall should carry more than routing. Small fanless firewall PCs typically have 4 to 8 low-power cores and 8 to 16 GB of RAM, and Security Onion, the closest existing stack, needs at least 24 GB of RAM, 4 cores and 200 GB of storage even as a single standalone box, with 32 GB or more recommended once any real traffic is watched ([Security Onion](https://docs.securityonion.net/en/3/main/hardware/)). The firewall operating systems are also FreeBSD-based, so Linux-only pieces such as Wazuh's manager and the Rust engine's eBPF host sensors do not belong there.

What the firewall does well, using existing packages:

| Job | pfSense | OPNsense |
| --- | --- | --- |
| Inline IDS and IPS | Suricata or Snort packages ([Netgate](https://docs.netgate.com/pfsense/en/latest/packages/index.html)) | Suricata built in |
| IP, country and DNS block lists | pfBlockerNG | Built-in aliases and Unbound block lists |
| Shared block decisions | CrowdSec: confirm pfSense support in M0 | CrowdSec plugin, which can block traffic for the whole network and act as the decision server for other agents ([CrowdSec](https://docs.crowdsec.net/u/getting_started/installation/opnsense)) |
| Traffic visibility | ntopng | ntopng, Zenarmor (free tier) |
| Log export | syslog to the 1U | syslog to the 1U |
| Mirror port for Zeek | Switch SPAN or a spare NIC | Switch SPAN or a spare NIC |

OPNsense is the slightly better fit because its CrowdSec plugin is first-party and it exposes a REST API that `tw-respond` can call. pfSense works too; its API needs a community package.

### Can it all go on one 1U server?

Yes, for a home or small-office network up to about 1 Gbps. Your Dell PowerEdge R440 (2x Xeon Silver, 20 cores) is a reasonable host if it has 64 GB of RAM or more and NVMe storage.

| Service | Cores | RAM | Basis |
| --- | --- | --- | --- |
| Zeek, 1 Gbps or less | 4 | 4 to 8 GB | Estimate; scale with measured traffic |
| Suricata (if not on the firewall) | 2 to 4 | 2 to 4 GB | Estimate |
| Wazuh manager | 2 to 4 | 4 GB | Wazuh suggests 2 GB and 2 cores minimum, 4 GB and 8 cores for up to 500 events per second ([Wazuh list](https://groups.google.com/g/wazuh/c/PgLojZcw-oo)) |
| Index: Wazuh indexer, or hushwatch-index later | 4 | 16 GB | Wazuh recommends 32 GB and 8 cores for its Java indexer ([Wazuh](https://documentation.wazuh.com/5.0-rc/installation-guide/wazuh-indexer/index.html)); hushwatch-index aims to need far less |
| Zabbix server and database | 1 to 2 | 2 to 4 GB | Estimate |
| hushwatch-engine (ingest, windows, graph, vectors) | 4 | 8 to 16 GB | Estimate; to be measured |
| Velociraptor server, canaries, CrowdSec | 1 | 2 GB | Estimate |
| Proxmox host and headroom | 2 | 8 GB |  |
| **Total** | **20 to 24** | **48 to 64 GB** |  |

The R440 has no practical room for a GPU, so a local LLM would run on CPU and be slow. Point triage at a model on the Ryzen desktop or MacBook, or a cloud API, and accept that the summary arrives seconds after the alert. Detection and response never wait for it.

Storage: 2 TB of NVMe holds roughly 30 to 90 days of logs for a home network, depending on how much Zeek you keep; rotate raw packet capture after 24 hours if you keep any.

### Recommended layout

1. **Firewall** (OPNsense preferred): routing, Suricata inline, CrowdSec bouncer, DNS blocking, syslog export, and the API that `tw-respond` calls.
2. **Switch** mirrors the LAN uplink to a spare NIC on the 1U.
3. **1U under Proxmox**, one VM or container per service: Zeek, Wazuh manager, index (hushwatch-index when ready), Zabbix, hushwatch-engine, tw-respond, Velociraptor, canaries.
4. **Triage LLM** on the Ryzen or Mac over the LAN, or a cloud API.

This keeps the firewall simple enough to stay up when the 1U is down. If the 1U fails, the network still routes and Suricata still blocks; only correlation and automatic response stop.

## Milestones

The stack is useful from D1, before any Rust is written. Each later milestone adds one capability with a gate.

| # | Milestone | Gate |
| --- | --- | --- |
| D0 | Name check for `hushwatch-index` and `hushwatch-engine`; repos created; landscape check of existing open-source correlation engines; capture proxy run in front of a stock Wazuh indexer to record the API calls hushwatch-index must answer | Go or no-go written down per repo |
| D1 | Off-the-shelf baseline: firewall with Suricata and CrowdSec, Zeek on a mirror port, Wazuh with the stock indexer, Zabbix, canaries | Every source arrives on the 1U with Community ID; a canary touch raises an alert |
| D2 | `tw-ingest` and `tw-key`: one normalised event stream with join keys | Zeek, Suricata and Wazuh events for the same flow join on Community ID in a test capture |
| D3 | `tw-window` and detections 1 to 3 (canary, spraying, fast recon) in log-only mode | Replayed lab attacks are flagged; false-alarm count on two weeks of real traffic recorded |
| D4 | `tw-respond` tiers 0 and 1 in dry-run, then live against the firewall | Actions expire and undo correctly; rate limit and never-touch list tested |
| D5 | `tw-graph` and detection 5 (new lateral path) | A scripted lateral move in the lab is flagged; real-traffic false alarms recorded |
| D6 | Beaconing by JA4 (detection 4) | A lab C2 beacon with rotating IPs is caught by fingerprint and timing |
| D7 | `tw-vector` and detection 6, from your own red-team captures | A held-out lab session is matched to its labelled family |
| D8 | `tw-triage` with a local or cloud LLM, text only | Summaries written; a prompt-injection test string in a log line changes nothing but the text |
| D9 | `hushwatch-index` on embedded Tantivy replaces the Wazuh indexer | Wazuh dashboard works unchanged against hushwatch-index; RAM use recorded against the Java indexer |
| D10 | tw-console in Tauri: alerts, hunting, cases, approvals | Runs on Windows, macOS and Linux on both architectures; a tier-2 approval made in the console is executed by tw-respond and logged |

Milestones S1 to S6 from the [companion spec](SPEC-signal.md) run between D6 and D7; its late tier, S7 (user behaviour), comes after D10. The [learned models](SPEC-learned.md), L1 to L3 (linfa, then Burn), run after S4 and before D7.

All attack replays happen in an isolated lab segment against your own machines. Your red-team node is the natural source for D3, D5, D6 and D7 test traffic.

## Risks and open questions

Open questions:

- [ ] How much RAM and storage does the R440 have?
- [ ] pfSense or OPNsense on the firewall, and on what hardware?
- [ ] Does your switch support port mirroring, and which uplink should Zeek watch?
- [ ] Which identity logs exist to collect: Microsoft 365, Google Workspace, VPN, UniFi?
- [ ] Which hosts and accounts go on the never-touch list and on the automatic tier-2 list?
- [ ] Local LLM on the Ryzen or Mac, or a cloud API for triage?

Risks:

| Risk | Effect | Mitigation |
| --- | --- | --- |
| False alarms on a small network | Alerts get ignored | Canaries first, two-week burn-in, log-only mode before any action, false-alarm count as a gate metric |
| Attacker triggers your own responses | You block your own services | Never-touch list, rate limit, expiring actions, separate respond process |
| Prompt injection through log content | LLM output misleads a human | LLM is text-only, evidence marked untrusted, summary always shown beside raw evidence |
| Encrypted traffic | Zeek sees fingerprints and metadata only | Host telemetry and identity logs fill the gap |
| One 1U is a single point of failure | Correlation and response stop | Firewall keeps routing and blocking on its own; Zabbix alerts when a sensor or service stops |
| Scope creep across hushwatch-index, hushwatch-engine and paralanes | Nothing ships | D1 delivers value with no new code; each Rust part replaces one stock part at a time |
| Lab attack traffic leaks onto the real network | Self-inflicted incident | Isolated VLAN with no route out for replays |
| Tantivy is maintained by the Quickwit team, now part of Datadog | Upstream slows or stops | Tantivy is open source and can be forked; hushwatch-index's API layer isolates the engine so it can be replaced |
| Packages missing on ARM64 | Pi sensors lag the x86 release | Build from source in the image build; CI fails a release unless both architectures pass |

## Sources

- [The Hacker News: ARTEX Was Taken Down But 7,596 New Consoles Showed Up Anyway](https://thehackernews.com/) — the article that prompted this; read through other coverage because the shared link could not be fetched
- [Intezer: ARTEX AI hacking framework and self-sealing security](https://intezer.com/blog/artex-self-sealing-security)
- [Security Onion hardware requirements](https://docs.securityonion.net/en/3/main/hardware/)
- [Wazuh indexer requirements](https://documentation.wazuh.com/5.0-rc/installation-guide/wazuh-indexer/index.html)
- [Wazuh mailing list on manager sizing](https://groups.google.com/g/wazuh/c/PgLojZcw-oo)
- [Netgate: pfSense packages](https://docs.netgate.com/pfsense/en/latest/packages/index.html)
- [CrowdSec on OPNsense](https://docs.crowdsec.net/u/getting_started/installation/opnsense)
- [Elestio: Quickwit, sub-second log search without Elasticsearch](https://blog.elest.io/quickwit-s3-sub-second-log-search-without-elasticsearch/) — licence and maintenance status
- [Security Onion FAQ](https://docs.securityonion.net/en/3/main/faq/) — x86-64 only

Resource figures marked "estimate" are mine and are to be replaced with measurements from D1. Nothing in this spec has been built or tested.
