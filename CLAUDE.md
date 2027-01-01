# hushwatch

One install that turns one machine into a lighter Security Onion: network
and host sensing (Zeek, Suricata, Wazuh, Zabbix, canaries), a Rust
correlation engine (`hushwatch-engine`) that builds hashed, windowed, graph and
vector views of behaviour, a contained and reversible response engine, a
Java-free search store (`hushwatch-index`), and one console. A local or cloud LLM
explains; it never decides or acts.

Planning and design are kept outside this public repo, in
`~/Documents/hushwatch-planning/` on the development machine. Read `SPEC.md`
(main spec), `SPEC-signal.md` (signal-processing companion) and
`CLAUDE-planning.md` (decisions, machines, milestones, open decisions) there
before any change, and `candidates.md` at the start of a milestone. This file
wins over `CLAUDE-planning.md`, and that over the specs; note a disagreement in
that folder. If the folder is not there, ask Evan.

**New plans, designs, roadmaps and open questions of direction go into that
folder**, never into this repo, a commit message or a pull request (Evan,
2026-12-24). What is public here says what the code does, how to use it, its
limits and its test results.

## Standing decisions

- **hushwatch is the whole appliance, in one repo.** `hushwatch-engine` (the
  engine) and `hushwatch-index` (the store) are components inside this
  workspace. Older status files use the names "tidewatch" and "tidx".
- **Everything must fit on one box**, down to a Raspberry Pi 5 with 16 GB
  (ARM64). Size profiles: `docs/budget.md`.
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

## Workspace layout

```
crates/
  tw-event/     normalised event type shared by everything
  tw-ingest/    readers: Zeek JSON, Suricata EVE, Wazuh alerts, flowlanes events,
                identity logs, OpenCanary/canary tokens
  tw-key/       Community ID, JA4 fields, entity IDs (join keys)
  tw-window/    sliding-window counters, per-entity baselines        (D3)
  tw-device/    the record of which devices are on the network      (R2, R3)
  tw-rules/     built-in detections; rulelanes for Wazuh syntax
  tw-signal/    series by hour and minute, baselines by hour of the week     (S1); what is missing (S2);
                devices that take no part in ordinary noise (S5);
                habits that are locked (S8)
  tw-rhythm/    finds rhythms in irregular event times; pure, no I/O     (D6)
  tw-reflex/    level per host from named signs that expire; the engine only logs it
  tw-marks/     lists of known bad marks (abuse.ch, the owner's own), kept on the disk; which of them an
                event hits; fetches nothing. The engine only logs hits
  tw-profile/   what a kind of device should do and never does, as rules in files; the engine only logs it
  hushwatch-feed/      fetches a sensor's logs over SSH, every line once (R1)
  hushwatch-lists/     fetches the lists that need no key (Feodo Tracker, SSLBL); off by default
  hushwatch-engine/    the engine binary wiring the stages on stagelanes
  hushwatch-scorecard/ after a test of the own network: which steps were reported, how soon; only reads the index
  hushwatch-index-store/, hushwatch-index-server/   Tantivy store + OpenSearch-compatible API (D9)
deploy/         compose files and multi-arch images, one profile per size
lab/            throwaway lab stacks and replay tooling (never the live stack)
testdata/       generated logs and pcaps only
docs/           landscape.md, benchmark method, API capture, status/
runs/<machine>/ run files
```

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

## Status files

Each milestone writes `docs/status/D<n>.md` (or `S<n>.md`):

```markdown
# D<n>: <title>
Machine: <name>   Date: <YYYY-MM-DD>
## Built
## Gate results
check | pass/fail | command that produced it
## Limits
## Requests for other repos
```

Corrections to the specs and open questions for Evan go into the planning folder.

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

Lists of known bad marks (no test talks to a real source):

```
cargo test -p hushwatch-lists                         # a hostile server on this machine; kill -9 while a list changes
cargo test -p hushwatch-engine --test lists --test lists_run
cargo run --release -p hushwatch-engine --example lists -- MACHINE   # cost of an event, wait while a list is replaced
```

The manager's own decoders and rules, `deploy/manager` (needs Docker):

```
python3 deploy/manager/test.py                        # with those of the submodules, in a throwaway manager
python3 deploy/test_start.py                          # when start.sh makes a new manager; starts no container
```

D4 (tw-respond; the lab needs Docker and two images, see the head of `run.py`):

```
cargo test -p tw-respond                              # kill -9 at every step, clocks, limits, forged senders
ROUNDS=200 cargo test -p tw-respond --test program killed_at_random   # longer
python3 lab/respond/run.py                            # end to end with CrowdSec and nftables, in throwaway containers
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

S8 (locked habits; in the engine as `[habits]`, off unless switched on):

```
cargo test --release -p tw-signal --test habits       # SEEDS=40 for more homes
cargo run --release -p tw-signal --example habits -- MACHINE 400    # false reports, slow growth, work by night
cargo run --release -p tw-signal --example habits -- MACHINE cost   # time and memory; also `tune`, and `wait` for how long an event waits
cargo test -p hushwatch-engine --test habits          # the real program over weeks, killed with kill -9; about 5 minutes
hushwatch-engine habit show|accept|also CONFIG ...    # what is locked, and the only way to move it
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

Reflex (Quiet, Watch or Act per host; log only, off by default):

```
cargo test -p tw-reflex                               # the table, end times, forged evidence, wrong clocks
cargo test -p hushwatch-engine --test reflex --test reflex_run   # what may vote and what not, restarts, kill -9
cargo test -p tw-rules --test single                  # what the rules say about one event to reflex
```

The page "What needs attention" (who is at Watch or Act now, and why):

```
cargo test -p hushwatch-engine --lib attention        # every sign has a text of its own; limits; states of the detectors
cargo test -p hushwatch-engine --test attention       # engine and index together; a sign that ends; an older index
cargo test -p hushwatch-index-server --test attention # who may see it; other sites; nothing in a file
OLD=FOLDER UI_BROWSER=firefox lab/index/attention.sh  # in a real browser; OLD: programs from before the page; also chromium, webkit
```

Threat lists (fetched where hushwatch runs, never put into this repo; `[lists]` in the engine, log only, off by default):

```
cargo test -p tw-marks                                # formats, strength, a week against 1,000,000 entries, kill -9
ROUNDS=400 cargo test -p tw-marks --test store killed # more kills
cargo run --release -p tw-marks --example cost -- MACHINE     # time of an event, memory
cargo run --release -p hushwatch-engine --example lists_memory -- MACHINE   # most memory while all lists are replaced
cargo run -p tw-marks                                 # look at a list, take one, change the own list
```

Device profiles (log only, off by default; format in `crates/tw-profile/README.md`):

```
cargo run -p tw-profile -- check crates/tw-profile/profiles   # the checker; also `own FILE` and `list`
cargo test -p tw-profile                              # layers, refusals, forged connections, generated weeks
cargo test -p hushwatch-engine --test profiles --test profiles_run   # in the engine: folding, limits, kill -9
cargo run --release -p tw-profile --example cost -- MACHINE   # time for an event with 1,000 devices
```

D6 (contacts at regular times):

```
cargo test -p tw-rhythm                               # both kinds of rhythm; chance and people are none
cargo test -p hushwatch-engine --test rhythms --test rhythms_run   # gate, a generated home, forged packets, kill -9
cargo run --release -p tw-rhythm --example power -- MACHINE        # beats needed by period, jitter and company
cargo run --release -p hushwatch-engine --example rhythms -- MACHINE   # the same through the detector; cost when full
hushwatch-engine rhythms CONFIG [TEXT]                # what is regular, usual or new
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

Red tests (journal, watch and table; guide in `deploy/red/README.md`):

```
cargo test -p hushwatch-scorecard                       # about 2 minutes: the engine tells its status every 30 s
cargo test -p hushwatch-scorecard --test kinds          # reports as the real rules make them, no index
cargo test -p hushwatch-scorecard --test proof         # what "missed" needs, one piece at a time
cargo test -p hushwatch-scorecard --test script         # the script for the red node
cargo run -p hushwatch-scorecard -- help
```

Restarts of the engine:

```
cargo test -p hushwatch-engine --test restart         # the real program: missed days, kill -9, weaker reports
cargo test -p hushwatch-engine --test first_start     # ended before the first place; SEED=n for other moments
```

Decoy devices (`deploy/decoys/`; never planted by an agent):

```
cd deploy/decoys && python3 -m unittest discover -s tests   # logic, without Docker
deploy/decoys/tests/smoke.sh                                # the decoys, on a private Docker network of its own
```

S1 (series over time):

```
cargo test -p tw-signal                               # same series in any order and after any crash; unknown is not zero
cargo test -p hushwatch-engine --test series          # the real program, killed with kill -9
cargo run --release -p tw-signal --example limits -- MACHINE   # memory, files and time
hushwatch-engine series CONFIG [TEXT]                 # off unless [series] enabled; for a whole name, every hour
```

S2 (what has gone quiet):

```
cargo test -p tw-signal --test absence                # the gate, ordinary life, a forger, kills; faster with --release
cargo test -p hushwatch-engine --test absence         # the real program, killed with kill -9
cargo run --release -p tw-signal --example absence -- MACHINE   # time and memory
hushwatch-engine absence CONFIG                       # who can be judged, and what is missing now
```

S5 (devices that connect without a lookup, stop announcing, lose their time server; `[quiet_devices]`, off by default):

```
cargo test --release -p tw-signal --test quiet        # each rule, ordinary life, a forger, kills, files of before; SEEDS=n for more homes
cargo test -p hushwatch-engine --test absence without_a_lookup   # the real program, killed with kill -9
cargo run --release -p tw-signal --example quiet -- MACHINE      # time, memory and files, with and without
cargo run --release -p hushwatch-engine --example without_lookup -- FOLDER INSIDE   # shares per device in a folder of Zeek logs; only reads
```

S3 (what leaves slowly):

```
cargo test --release -p tw-signal --test slow         # the gate, ordinary life, a forger, kills; SEEDS=n for more homes
cargo test -p hushwatch-engine --test absence an_engine   # the real program, killed with kill -9
cargo run --release -p tw-signal --example slow -- MACHINE 40    # what is found, at which share, and wrong reports
cargo run --release -p tw-signal --example slow -- MACHINE cost  # time and memory
```

(Add milestone-specific commands here as they appear.)
