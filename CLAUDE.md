# hushwatch

One install that turns one machine into a lighter Security Onion: network
and host sensing (Zeek, Suricata, Wazuh, Zabbix, canaries), a Rust
correlation engine (`hushwatch-engine`) that builds hashed, windowed, graph and
vector views of behaviour, a contained and reversible response engine, a
Java-free search store (`hushwatch-index`), and one console. A local or cloud LLM
explains; it never decides or acts.

Read `docs/SPEC.md` (main spec) and `docs/SPEC-signal.md` (signal-processing
companion) before any change. They are the source of truth, with the
decisions below layered on top. Where this file and the specs disagree,
this file wins and the disagreement is noted in the next status file.

> DRAFT. Items marked TBD are open decisions for Evan.

## Decisions made by Evan (2026-12-06)

- **hushwatch is the whole appliance, in one repo.** `hushwatch-engine` (the
  engine), `hushwatch-index` (the store, D9) and the console (D10) are components
  inside this workspace, not separate repos. The spec's "Repos and crates"
  table is superseded by the layout below.
- **One machine, three size profiles.** Everything must fit on one box:
  | Profile | Hardware | Role |
  | --- | --- | --- |
  | `pi` (minimum) | Raspberry Pi 5, 16 GB RAM, NVMe, ARM64 | Home network |
  | `mini` | NUC or mini PC, x86-64 | Home or small office |
  | `1u` (maximum) | One 1U server, e.g. Dell R440 | Small to mid-size business |
  The spec's 48 to 64 GB budget is the `1u` profile only. The `pi`
  profile cannot hold the stock services (about 18 GB; the Java Wazuh
  indexer alone recommends 16 GB in 4.14 and 32 GB in 5.0), so the `pi`
  profile depends on `hushwatch-index` and a reduced service set. See
  `docs/budget.md`.
- **The `pi` profile is the first target (2026-12-06).** The prototype
  stays light: it must run on a Raspberry Pi 5 16 GB before anything is
  added that only fits on `mini` or `1u`. `hushwatch-index` (spec D9)
  therefore moves up to come straight after D3 (see Milestones). Until it
  exists, the `pi` profile runs the Wazuh manager without the indexer or
  dashboard, and `hushwatch-engine` reads the manager's alerts file
  directly. On the Pi, services run as containers on the host OS, not in
  VMs.
- **Names (2026-12-06).** The correlation engine is `hushwatch-engine`
  (the spec's "tidewatch") and the store is `hushwatch-index` (the spec's
  "tidx"); both old names were taken (`docs/landscape.md`, name check).
  Status files written before this date use the old names.
- **Enforcement is UniFi + CrowdSec, with an OPNsense lab.** The production
  gateway is UniFi and stays the main router. `tw-respond`'s adapters are
  CrowdSec, OPNsense and the UniFi Network API. The official UniFi API has
  no client block, VLAN move or expiry (`docs/respond-survey.md`), so the
  UniFi adapter is limited to firewall groups, and `tw-respond` enforces
  expiry itself; use of UniFi's undocumented legacy API is an open
  question.
- **Lab topology on the R440 (2026-12-06, Evan to build).** Two Proxmox VMs:
  (1) a sensor VM (Ubuntu, Zeek and Suricata in IDS mode) on the R440's
  second embedded port (BCM5720), cabled to a mirror port on the UniFi
  switch, through a bridge with no IP, `bridge-ageing 0` and offloads off
  (passthrough of one port of the embedded dual-port NIC is unlikely to
  work, as both ports usually share an IOMMU group); (2) an OPNsense VM whose
  WAN is a VLAN from the UniFi and whose LAN is an isolated lab VLAN with
  no route out. The OPNsense VM is the development target for `tw-respond`
  (REST API, CrowdSec plugin, inline Suricata) and the lab segment for all
  attack replays. It never routes production traffic.
- **Licence: GPL-3.0-only** (`LICENSE`). `rulelanes` (GPL-3.0-only) may be
  a crate dependency.
- **Reuse the sibling repos rather than rebuild them** (see Repo map).
- **Fingerprints (2026-12-06): JA4 is the only JA4+ method used.** No FoxIO-licensed
  JA4+ method (JA4S, JA4H, JA4X, JA4SSH, JA4T, JA4L, ...) is used or
  reimplemented; FoxIO states they are patent pending. Final set: JA4,
  JA3S keyed on the pair (client JA4, JA3S) and never alone, HASSH and
  HASSHServer, X.509 certificate hashes from Zeek `x509.log` (TLS 1.2 and
  below only: TLS 1.3 encrypts the certificate). Raw ServerHello fields
  (version, cipher, ordered extensions, ALPN, supported_versions, key-share
  group) are kept as structured fields; no JA4S-format string is built.
  JARM: threat-intel feed values only; active probing is an open question.
  Rule: do not settle for a weaker choice. See `docs/landscape.md`.

## Repo map

| Repo | What it is | Used here as |
| --- | --- | --- |
| `hushwatch` (this repo) | The appliance: engine, store, response, console, deployment | — |
| `../rulelanes` | Wazuh decoder/rule engine on stagelanes, checked against `wazuh-logtest`; Sigma planned. GPL-3.0 | The rule-matching core of `tw-rules`. Path dependency, read-only |
| `../flowlanes` | NetFlow/IPFIX collector with detectors; takes live IPFIX from the UniFi gateway. Apache-2.0 | An event source for `tw-ingest` (its JSON events); its detectors are reused, not duplicated. Path dependency or process, read-only |
| `../stagelanes` | Pinned-core stages, rings, block pools. Apache-2.0 | Runs every hot-path stage. Path dependency, read-only |
| `../bytelanes` | Signal ops with CPU reference and wgpu GPU path (FFT etc.). Apache-2.0 | FFT, periodograms, histogram distance for S-milestones. Path dependency, read-only |
| `../diagsteno` | Sensor stream engine sharing the bytelanes signal ops | Reference for the shared ops; no code dependency |
| `../paralanes` | Umbrella: atlas of CPU/GPU crossover measurements, roadmap (§9 "one-box monitor"), appliance image | Read-only background. Its crossover sizes decide when a batch goes to the GPU |
| `../wazuh-unifi-decoder`, `../wazuh-unifi-rules` | Evan's MIT Wazuh decoder and rules for UniFi CEF syslog (rule IDs 100010 to 100399) | Identity and gateway events arrive through these. Pin as git submodules under `third_party/` if needed |

**Never edit a sibling repo from here.** If hushwatch needs a change in
one, write it under "Requests for other repos" in the status file and stop
that task. Rule ID ranges already taken: 100010 to 100399 (UniFi),
100500 to 100599 (flowlanes). hushwatch's own Wazuh rules, if any, use
100600 to 100799.

## Workspace layout (target; create pieces as milestones need them)

```
crates/
  tw-event/     normalised event type shared by everything
  tw-ingest/    readers: Zeek JSON, Suricata EVE, Wazuh alerts, flowlanes events,
                identity logs, OpenCanary/canary tokens
  tw-key/       Community ID, JA4 fields, entity IDs (join keys)
  tw-window/    sliding-window counters, per-entity baselines        (D3)
  tw-device/    the record of which devices are on the network      (R2, R3)
  tw-rules/     built-in detections; rulelanes for Wazuh syntax; Sigma (D3+)
  tw-graph/     embedded entity graph, first-seen edges               (D5)
  tw-signal/    series by hour and minute, baselines by hour of the week     (S1);
                CUSUM, spectrogram, Lomb-Scargle, fusion via bytelanes (S2-S5)
  tw-learn/     small learned models: linfa, then Burn if it wins    (L1-L3)
  tw-vector/    session embeddings, nearest neighbour                 (D7)
  tw-triage/    evidence bundle, LLM summary, text out only           (D8)
  tw-respond/   SEPARATE BINARY: playbooks, tiers, never-touch, rate limit,
                audit; adapters: UniFi, CrowdSec, later OPNsense      (D4)
  tw-beat/      keyed hopping heartbeat agent, no_std core            (S6)
  hushwatch-feed/      fetches a sensor's logs over SSH, every line once (R1)
  hushwatch-engine/    the engine binary wiring the stages on stagelanes
  hushwatch-index-store/, hushwatch-index-server/   Tantivy store + OpenSearch-compatible API (D9)
console/        Tauri app (D10)
deploy/         compose files and multi-arch images, one profile per size
lab/            throwaway lab stacks and replay tooling (never the live stack)
testdata/       generated logs and pcaps only
docs/           SPEC.md, SPEC-signal.md, landscape.md, status/
runs/<machine>/ run files
```

The `tw-*` crate prefix is kept for now (free on crates.io, but no longer
an abbreviation of anything); whether to rename it to `hw-*` before any
publication is an open question.

## Hard rules

- **No action outside Evan's network.** Containment only; no hack-back.
- **No LLM in the decision or action path.** LLM output never changes a
  score, tier or action. Evidence given to it is marked untrusted.
- **`tw-respond` is a separate process with its own credentials.** Ingest
  and correlation can never call the firewall or CrowdSec directly.
- **Every automatic action expires, is logged and is undoable** with one
  command. Never-touch list, 10 actions per 10 minutes rate limit, and
  two weeks of dry-run per new playbook, as in SPEC "Response policy".
- **Do not touch Evan's live stack.** The Docker Desktop containers
  `single-node-wazuh.*` (manager, indexer, dashboard; they receive the
  UniFi syslog on 514/udp) and `rulelanes-oracle-manager` belong to Evan
  and to rulelanes. Never stop, restart, reconfigure or write to them.
  Lab work uses separate containers with their own compose project name
  and ports, removed when the task ends. Reading from the live indexer's
  API is allowed only for D0's API survey and only with Evan's say-so.
- **Never call the live UniFi controller or a real firewall** until D4,
  and then only in dry-run until Evan approves live mode.
- **Data rule.** Tests use generated logs and generated pcaps. Real
  captures, logs, addresses, MACs or host names from Evan's network (or
  any real network) are never committed, never sent to an outside
  service, and never pasted into a status file. `captures/` is ignored.
- **No Wazuh content in this repo.** Wazuh's code, decoders and rules are
  GPL-2.0-only and not compatible with GPL-3.0. Read them from a container
  at run time. Same care for other GPL-2.0-only code (Suricata, Zeek
  scripts): use them as separate programs, never vendor them.
- **Licence compatibility.** Every dependency must be GPL-3.0 compatible:
  MIT, Apache-2.0, BSD, ISC, Zlib, MPL-2.0, LGPL-3.0, GPL-3.0. Not
  GPL-2.0-only, SSPL, BUSL, Elastic License, or proprietary. Check JA4+:
  JA4 (TLS client) is BSD-3, but other JA4+ methods carry the FoxIO
  licence; verify before using any of them.
- **Cross-architecture.** Everything builds for `x86_64-unknown-linux-gnu`
  and `aarch64-unknown-linux-gnu`. Engine crates also build and test on
  Windows for development. Architecture-specific code lives in one module
  with a plain-Rust fallback tested against the same results.
- **`unsafe` is forbidden** (`#![forbid(unsafe_code)]` in every crate of
  this repo). **No `#[cfg(target_os)]`** outside a module named `platform`.
- **No Java** anywhere in the final stack (the stock Wazuh indexer is
  allowed until `hushwatch-index` replaces it).
- **Detections are deterministic and explained.** Every detection names
  the rule, the evidence (raw events, counts, window), the threshold
  crossed and its confidence. Every detection has labelled generated
  scenarios, including ones that must not fire. Thresholds are
  configuration with documented defaults, not constants in code.
- **No silent loss.** Events in = events out + counted rejects, per
  source. Malformed lines are counted, not dropped quietly.
- **No unmeasured numbers.** A performance, memory or detection-rate
  figure appears only with the run file that produced it. Run files record
  machine, OS and build, Rust version, the exact command, and carry no
  local paths or user names. Resource figures in the specs are estimates
  until a run replaces them. A negative result is a result.
- **Look up current docs** (crate APIs, Wazuh, Zeek, Suricata, UniFi API,
  Community ID spec, Docker images) before using them. Do not write them
  from memory. Pin container images by digest.
- **One milestone per session unless Evan says otherwise.** Stop at the
  gate.

## Git

- Remote: `kovirlabs/hushwatch` on GitHub, **public** (added by Evan
  2026-12-06). Everything pushed is public: the data rule above applies to
  every commit.
- **Agents push their own branches and open pull requests without
  asking.** Never push to `main`. Work on `d<n>-<short-topic>` (or
  `s<n>-...` for the signal milestones).
- **Agents merge a pull request only when Evan asks for that merge.** They
  never tag or publish.
- Small commits, one logical change each. Run fmt, clippy and tests
  before each commit. Commit messages end with:
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`

## Candidate methods

`docs/candidates.md` lists methods that are neither decided nor scheduled, and
proposed changes to the specs. Read it at the start of each milestone and
update it when one is adopted or rejected.

## Status files

Each milestone writes `docs/status/D<n>.md` (or `S<n>.md`):

```markdown
# D<n>: <title>
Machine: <name>   Date: <YYYY-MM-DD>
## Built
## Gate results
check | pass/fail | command that produced it
## Corrections to the spec
## Open questions for Evan
## Requests for other repos
```

Run files go in `runs/<machine>/<YYYY-MM-DD>-<name>.json`. Never edit a
run file after it is committed.

## Commands

```
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

D2 (ingest and keys):

```
cargo test -p tw-ingest --test d2_join              # gate; re-runs pinned Zeek and Suricata in Docker
HUSHWATCH_SKIP_LIVE=1 cargo test --workspace         # without Docker (committed outputs only)
cargo run -p tw-testgen -- testdata/d2               # regenerate the pcap and generated events
cargo check --workspace --all-targets --target aarch64-unknown-linux-gnu
cargo check --workspace --all-targets --target x86_64-unknown-linux-gnu
```

The Zeek and Suricata commands that made `testdata/d2/zeek` and
`testdata/d2/suricata` are in `testdata/d2/README.md`.

R1 (sensor feed; needs Docker):

```
cargo test -p hushwatch-feed                          # both ends killed over and over; every line once
cargo test -p tw-rules                                # one connection counts once; ways to hide a scan
cargo run -p tw-testgen -- mirror testdata/r1         # regenerate; then the tools, see testdata/r1/README.md
python3 lab/sensor-feed/run.py                        # end to end with sshd, in throwaway containers
```

D9 (hushwatch-index; the lab checks need Docker and `hushwatch/index:local`):

```
cargo test -p hushwatch-index-store -p hushwatch-index-server
cargo run -p hushwatch-index-server -- --help         # settings, all by environment variable
python3 lab/index/kill.py                             # kill -9 while writing; nothing acknowledged is lost
lab/index/ui.sh                                       # the search page in a real browser, with hostile text
cargo run --release -p hushwatch-index-bench -- smoke # does the benchmark work; not a measurement
cargo run --release -p hushwatch-index-bench -- run --machine NAME   # see docs/index-benchmark.md
cargo run --release -p hushwatch-index-bench -- counts --machine NAME   # T4: baselines by hour; no containers
```

D3 (detections and the prototype):

```
cargo test -p tw-window -p tw-rules -p hushwatch-engine
git submodule update --init     # the UniFi decoder and rules
deploy/start.sh                 # the prototype; see deploy/README.md
deploy/demo.sh                  # generated attacks through the running engine
```

T3 (new and rare messages):

```
cargo test -p hushwatch-engine                        # catalogue: simulated weeks; delivery: the real program, killed
cargo run --release -p hushwatch-engine --example rare -- MACHINE   # settings for rare messages, on generated sources
hushwatch-engine templates CONFIG [TEXT]              # what was learned
```

R2 (record of devices):

```
cargo test -p tw-device                               # generated network, floods, crashes, orders
cargo test -p hushwatch-engine --test delivery the_record   # the real program, killed
cargo run --release -p tw-device --example limits -- MACHINE   # memory and files when all is full
hushwatch-engine devices CONFIG [TEXT]                # the list; also confirm and delete
```

R3 (the page about devices):

```
cargo test -p tw-device --lib --test page             # what the page gets; an order is only done once it is on the disk
cargo test -p hushwatch-index-server --test devices   # who may see and change; other sites; nothing in a file
cargo test -p hushwatch-engine --test page            # engine and index together
UI_BROWSER=firefox lab/index/devices.sh               # in a real browser, with hostile names; also chromium, webkit
```

R4 (reports about devices):

```
cargo test -p tw-device --test reports                # each report once, a quiet home, floods, forged packets, guests
cargo test -p tw-device --test forged                 # forged packets take no report away
SEEDS=300 cargo test -p tw-device --test reports --test forged   # the random ones, for longer
cargo test -p hushwatch-engine --test delivery what_is_new  # the real program, killed, with an index that comes and goes
hushwatch-engine devices CONFIG single ADDRESS [no]   # one purpose: new names it asks for are reported
```

D7a (signature hits as evidence):

```
cargo test -p tw-rules --test signatures              # every match in every order; floods; forged senders
cargo run --release -p tw-rules --example signatures -- MACHINE   # cost of a hit
```

Restarts of the engine:

```
cargo test -p hushwatch-engine --test restart         # the real program: missed days, kill -9, weaker reports
```

S1 (series over time):

```
cargo test -p tw-signal                               # same series in any order and after any crash; unknown is not zero
cargo test -p hushwatch-engine --test series          # the real program, killed with kill -9
cargo run --release -p tw-signal --example limits -- MACHINE   # memory, files and time
hushwatch-engine series CONFIG [TEXT]                 # off unless [series] enabled; for a whole name, every hour
```

(Add milestone-specific commands here as they appear.)

## Machines

| Machine | Use | Limits |
| --- | --- | --- |
| Ryzen 7 5700X desktop, Windows 11, Docker Desktop (WSL2), rustc 1.99.1 | Development; D0 and D2; offline pcap replay through Zeek/Suricata containers | Off 9:30pm to 9am; Docker cannot capture from the physical NIC; Windows cannot isolate a core, so tail-latency figures are provisional |
| Dev VM on the R440 (Ubuntu 24.04, Proxmox) | Main development machine from 2026-12-06; D1 onward; Linux measurements | Setup steps in `docs/lab-setup.md`; sibling repos cloned next to hushwatch |
| Sensor VM and OPNsense VM on the R440 | Mirror-port sensing (D1); lab firewall and isolated lab VLAN for replays and `tw-respond` (D4) | `docs/lab-setup.md` |
| Evan's Ubuntu dev server | Spare Linux host | Available on request |
| Raspberry Pi 5 16 GB + NVMe | `pi` profile target; the first target | Not yet in hand (TBD). One Gigabit port; the single PCIe lane carries the NVMe, so the mirror port needs a USB 3.0 Gigabit adapter. No Proxmox, no VMs: containers on the host OS. OPNsense has no official ARM64 build, so the firewall is never on the Pi |
| Dell PowerEdge R440 (2x Xeon Silver 4214) under Proxmox | `1u` profile target; hushwatch runs as Proxmox VMs or containers | 64 GB RAM, up to 96 GB provisionable through Proxmox; 1.5 TB NVMe plus about 2 TB more on the host (Evan, 2026-12-06) |

## Milestones in this repo

Main spec D0 to D10, with the signal milestones S1 to S6 between D6 and
D7 and S7 after D10. The learned models, L1 to L3 (`docs/SPEC-learned.md`),
come after S4 and before D7. Changes from the spec:

- **D0** adds: a reuse map against `rulelanes` and `flowlanes`; a
  per-profile resource budget (`pi`, `mini`, `1u`); the UniFi Network API
  and CrowdSec survey for `tw-respond` (documentation only). The capture
  proxy runs in front of a **separate lab** Wazuh indexer, not the live
  one.
- **D1** (off-the-shelf baseline) needs a Linux host with a mirror port;
  it is done on the Ubuntu server, not here. D2 does not wait for it:
  D2's gate uses generated pcaps replayed offline through Zeek and
  Suricata containers, plus generated Wazuh events for the same flows.
- **Order changed for the `pi` profile (Evan, 2026-12-06):** D3, then
  **D9 (`hushwatch-index`)**, then D4 onward. D9's gate gains: runs within
  the `pi` budget on ARM64, with RAM measured on a Pi 5 once one is in
  hand. D10 (console) is the `pi` profile's screen in place of the Wazuh
  dashboard.
- **D1** gains a `pi` run: the reduced `pi` service set on a Pi 5 with a
  USB 3.0 Gigabit adapter on the mirror port, RAM and packet loss
  measured.
- **D4** develops against the lab OPNsense VM and CrowdSec, in dry-run
  first; the UniFi adapter covers firewall groups on the production
  gateway.

## Open decisions (TBD)

- ~~GitHub owner and remote~~: decided 2026-12-06: `kovirlabs/hushwatch`, public.
- Crate prefix: keep `tw-*` or rename to `hw-*` before publication.
- UniFi legacy (undocumented) API for client block and VLAN move.
- ~~Number of spare NICs on the R440~~: decided 2026-12-06: embedded
  Broadcom BCM5720, 2 x 1 GbE. Port 1: Proxmox management plus a
  VLAN-aware bridge (production VLAN for OPNsense WAN, lab VLAN for its
  LAN). Port 2: the mirror port, on a bridge with no IP for the sensor VM.
  A PCIe NIC (e.g. Intel i350) is optional later, for passthrough or more
  ports.
- Whether the always-on host for burn-in is the Ubuntu server or a Pi.
- ~~R440 RAM and storage~~: decided 2026-12-06: 64 GB (up to 96 GB via Proxmox), 1.5 TB NVMe + about 2 TB on the host.
- Never-touch list and automatic tier-2 list contents.
- Triage LLM: local (Ryzen, Mac) or cloud API.
- Which identity logs exist beyond UniFi (Microsoft 365, Google, VPN).
