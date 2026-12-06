# Landscape, name check and reuse map

D0, checked 2026-12-06. Each fact carries its source (listed at the end).
"Unverified" marks anything not confirmed from a primary source (the
project's own LICENSE file, docs or registry entry). Licence lines were
read from LICENSE/COPYING files or registry metadata, not from memory.

Companion D0 documents: `docs/budget.md` (per-profile resource budget),
`docs/respond-survey.md` (UniFi Network API and CrowdSec for
`tw-respond`), `docs/index-api-capture.md` (OpenSearch calls hushwatch-index must
answer).

## Summary and decisions

**Go** for the hushwatch workspace. No open-source project found joins
Zeek, Suricata and Wazuh on Community ID and adds windowed counters, an
entity graph, session similarity and contained response. The closest in
spirit, Security Onion, is Elastic License 2.0 and x86-64 only. Pieces of
the job exist and are reused rather than rebuilt (table below).

| Component | Decision | Reason |
| --- | --- | --- |
| `tw-event`, `tw-ingest` | **Go, build** | Rust readers for Zeek JSON, Suricata EVE, Wazuh alerts, flowlanes, OpenCanary; nothing reusable in Rust with these sources and a no-silent-loss count. Vector (MPL-2.0) is a possible transport, not needed for D2 |
| `tw-key` Community ID | **Go, build** (small) | The algorithm is SHA-1 over a packed tuple; the spec (BSD-3-Clause) ships baseline vectors. `community-id` crate (MIT/Apache) has one doc-test vector only; `communityid` crate is GPL-3.0 and tests the baselines but is low-activity. Writing it against the spec vectors is cheaper than auditing either |
| `tw-key` JA4 | **Go: take `ja4` (TLS client) from Suricata EVE**; all other JA4+ methods **no-go** (Evan, 2026-12-06: not used, not reimplemented) | JA4 client is BSD-3, no patent claim. All other JA4+ methods are FoxIO License 1.1 (non-commercial, patent pending, not GPL-compatible). Final set (Evan): JA4, JA3S keyed with the client JA4, HASSH/HASSHServer, X.509 hashes, plus raw ServerHello fields; JARM feed values only (see "Fingerprint set") |
| `tw-window` | Go, build (D3) | Nothing to reuse; flowlanes' windows are per flow record, inside flowlanes |
| `tw-rules`: Wazuh XML | **Reuse `rulelanes`** (path dependency) | rulelanes is that engine |
| `tw-rules`: Sigma | **Reuse candidate: `rsigma` (MIT)**, through rulelanes if rulelanes M5 adopts it | rsigma already compiles Sigma and does Sigma correlation rules (windows, group-by). rulelanes' own landscape says M5 should reuse or compare against rsigma. hushwatch does not start a third Sigma engine. Sigma rules (DRL 1.1) are shipped as data with author attribution kept in alerts |
| `tw-rules`: flow detectors (scan, fan-out, volume) | **Reuse `flowlanes`** | Its M4 detectors cover detection 3 (fast recon) on flow data; hushwatch ingests their alerts |
| `tw-graph` | Go, build on `petgraph` (MIT/Apache) or plain maps (D5) | Embedded, per spec |
| `tw-signal` | Go, build on `bytelanes` (S1 to S5) | Shared ops are bytelanes' job |
| Beaconing (detection 4) | **Go, build in Rust; RITA as ideas and as a reference** | RITA v5 (GPL-3.0, Go) scores beacons on Zeek logs (timestamp skew/MADM, data-size, histogram, duration) but needs ClickHouse and is amd64-only. Its documented scoring is a reference for D6; flowlanes M5 beaconing (FFT) is the flow-side half |
| `tw-vector` | Go (D7), `hnsw_rs` (MIT/Apache) or `usearch` (Apache-2.0) | `instant-distance` is archived |
| `tw-triage` | Go (D8) | No reuse needed |
| `tw-respond` | **Go: CrowdSec first, then UniFi official API** | See `docs/respond-survey.md` |
| `hushwatch-index` (D9) | **Go, build on Tantivy (MIT)** | Quickwit (now Apache-2.0) stays an option for archives; OpenSearch API surface measured in `docs/index-api-capture.md` |
| Console (D10) | Go, Tauri (MIT/Apache) | — |
| Security Onion | **No-go as code** (ELv2); ideas only | Licence; x86-64 only |

## Name check (for Evan to decide)

Checked 2026-12-06 with the crates.io API
(`https://crates.io/api/v1/crates/<name>`, 404 = free; crates.io treats
`-` and `_` alike), `gh search repos <name>`, the PyPI, npm and Docker Hub
APIs, and web search. Trademark registers and domains were **not**
checked (unverified).

| Name | crates.io | Notable conflicts | Risk |
| --- | --- | --- | --- |
| `hushwatch` | Free (`hush-watch` free too) | No GitHub repo or org of that name; PyPI, npm, Docker Hub free. A watch-app target named "HushWatch" in a 1-star personal app; a small YouTube channel. **Hush Security** (hush.security) is a funded security company with the same stem | Low to medium |
| `tidewatch` | Free | **Two Rust security tools already use the exact name:** `raxwqx/TIDEWATCH` (offline Linux log threat hunting, updated 2026-12-05) and `Nyanites/tidewatch` (EVTX threat hunting); `attunehq/tidewatch-client` (a company's monitoring service); a Java "Security Management" repo. PyPI `tidewatch` taken (agent orchestration). Docker Hub namespace taken. Companies: Tidewatch Labs and Tidewatch Technologies (maritime security monitoring) | **High** |
| `tidx` | **Taken** (FelixKahle, "Typed dense indices", 0.1.1, created 2026-11-25). `tidx-store`, `tidx-server` free | `tempoxyz/tidx`: Tempo's Rust blockchain indexer (111 stars, announced as "TIDX"), the same category as a store; `cramey/tidx` (JS full-text index). GitHub org and Docker Hub namespace `tidx` exist (empty) | **High** |
| `tw-*` (12 planned crates) | All free: tw-event, tw-ingest, tw-key, tw-window, tw-rules, tw-graph, tw-signal, tw-vector, tw-triage, tw-respond, tw-beat, tw-console | 17 unrelated `tw-`/`tw_` crates exist (Tailwind, Twitter, Twitch, Taiwan, Total War); none in security | Low (availability), medium (not distinctive) |

The crates stay `publish = false`, so nothing blocks D2. Before any
publication, `tidewatch` and `tidx` probably need new names; a
`hushwatch-*` crate prefix would avoid all the conflicts found. (Open
question for Evan.)

**Decided (Evan, 2026-12-06):** `tidewatch` becomes `hushwatch-engine`
and `tidx` becomes `hushwatch-index`. The table above keeps the old names
as the record of the check.

## Existing projects and licences

### Correlation, hunting and NSM platforms

| Project | Licence | What overlaps | Decision |
| --- | --- | --- | --- |
| Security Onion 3.4 | Elastic-2.0 (repo LICENSE; docs: Security Onion and Elastic components under ELv2) | The whole stack; Community ID pivots in its hunt UI; x86-64 only ("We do not support ARM") | Ideas only |
| Malcolm v26.12 | Apache-2.0 | Zeek + Suricata + Arkime into OpenSearch; computes Community ID in Logstash for pivoting; no Wazuh, no streaming correlation found | Ideas only |
| Tenzir v6.23 | Apache-2.0 (engine; prebuilt packages add proprietary parts) | Pipeline engine with a `sigma` operator, OCSF output | Ideas, or a separate process built from source |
| SELKS / Clear NDR Community | GPL-3.0 | Suricata-centric distribution; last release 2024-06 | Ideas only |
| Brim/Zui (SuperDB) | App MIT/BSD-3; backend SuperDB Source Available 1.0 | Log viewer | Avoid backend |
| ElastAlert 2 | Apache-2.0 | Rule alerting over Elasticsearch/OpenSearch | Ideas only |
| Wazuh 4.x correlation | GPL-2.0 (code, rules, decoders) | In-rule state: `frequency`/`timeframe`, `if_matched_sid`/`if_matched_group`, `same_*`/`different_*`; keyed by rule, not flow; no cross-source join or graph | Separate process; rulelanes reproduces it |
| Wazuh 5.0 | v5.0.0-rc3 (2026-12-04), **not GA**; engine `src/engine/` AGPL-3.0-or-later, shared modules GPL-2.0-only OR AGPL-3.0-or-later, the rest GPL-2.0 | New engine, Sigma-based rules on the indexer | Separate process; watch |
| Wazuh indexer / dashboard 4.14.11 | Apache-2.0 (OpenSearch forks) | Store and UI that hushwatch-index and the console replace | Separate process until D9/D10 |

### Beaconing

| Project | Licence | Notes | Decision |
| --- | --- | --- | --- |
| RITA v5.1.2 (Active Countermeasures) | GPL-3.0 (LICENSE text; -only or -or-later unverified) | Reads Zeek TSV/JSON logs; ClickHouse; amd64 only; 8 cores / 32 GB recommended. Beacon score = mean of timestamp, data-size, histogram and duration subscores (`analysis/beacons.go`, `default_config.hjson`) | Ideas and reference for D6; not run on `pi` |
| AC-Hunter | Commercial | Built on RITA | Avoid |
| Flare / flare-beacon | MIT | Python over Elasticsearch; unmaintained | Ideas only |
| Rust beacon detector | None found | — | Build |

### Sigma

| Project | Licence | Notes | Decision |
| --- | --- | --- | --- |
| rsigma 0.29.0 (timescale) | MIT | Rust; typed AST, compiled matchers, **Sigma correlation** (sliding/tumbling/session windows, group-by), streaming daemon, aarch64 builds; young (2026-02) and very active | First choice for Sigma, via rulelanes M5 if it adopts it |
| sigma-rust 0.7.0 | MIT OR Apache-2.0 | Conditions and modifiers; correlation unverified; quiet for a year | Fallback |
| Chainsaw 2.18 | GPL-3.0 | Rust; forensic EVTX hunting, batch | Ideas |
| Hayabusa 4.5 | AGPL-3.0 (variant unverified) | Rust; EVTX | Ideas / separate process |
| Zircolite 4.10 | LGPL-3.0-or-later | Python, Sigma to SQLite | Ideas |
| pySigma 2.4 | LGPL-2.1-only | Converter | Offline tooling only |
| SigmaHQ rules | Detection Rule License 1.1 | Use, modify, redistribute allowed; keep author, a URI and the DRL notice when sharing; **alerts from matches must keep the rule author** | Data, in its own directory with its notice |

### Community ID and fingerprints

| Item | Licence | Notes |
| --- | --- | --- |
| community-id-spec (Corelight) | BSD-3-Clause | Baseline vectors `baseline/baseline_{deflt,seed1,nob64}.json` from `pcaps/combined.pcap.gz`, and README tables. tw-key tests against them (vendored with the notice) |
| `community-id` crate 0.2.4 | MIT OR Apache-2.0 | One doc-test vector; full conformance unverified |
| `communityid` crate 0.1.2 | GPL-3.0 | Tests the three baselines; low activity |
| Zeek | BSD-3-Clause | Community ID built in since 6.0: `@load policy/protocols/conn/community-id-logging` adds `community_id` to conn.log only |
| Suricata | GPL-2.0-only | `community-id: true` in eve-log; JA4 built in since 7.0.6/8.0 (client only: `tls.ja4`, `quic.ja4`), on with `app-layer.protocols.tls.ja4-fingerprints: yes`. Used as a separate program only |
| JA4 TLS client (FoxIO) | BSD-3-Clause (`LICENSE-JA4`) | "FoxIO does not have patent claims" for JA4 |
| JA4+ (JA4S, JA4H, JA4L/LS, JA4X, JA4SSH, JA4T/TS, JA4D, JA4E, JA4N, scans, future) | **FoxIO License 1.1** | Non-commercial only (internal use that does not monetise is allowed); no hosted or managed service; no sublicensing; "patent pending". FoxIO's FAQ: not compatible with licences that forbid added restrictions, i.e. not GPL-compatible. Only "at arm's length" or as a separately installed end-user plugin |
| Zeek `ja4` package | FoxIO terms (`zeek/COPYING` points to the FAQ) | Emits JA4 and JA4S (ssl.log), JA4H, JA4SSH, JA4L/T/TS, JA4D. **Not used** (Evan, 2026-12-06): it also emits the FoxIO-licensed methods |

### Fingerprint decision (Evan, 2026-12-06)

**Use JA4 (TLS client, BSD-3-Clause) only. Do not use or reimplement any
FoxIO-licensed JA4+ method** (JA4S, JA4H, JA4X, JA4SSH, JA4T/TS, JA4L/LS,
JA4D, JA4E, JA4N, scans): FoxIO licence 1.1 and "patent pending". The
Zeek `ja4` package is therefore not installed either (it also emits JA4S,
JA4H and others). Replacements evaluated, licences read from the source
on 2026-12-06:

| Replacement | What it fingerprints | Licence (source) | Where hushwatch gets it | Decision |
| --- | --- | --- | --- | --- |
| JA3S | TLS server (ServerHello version, cipher, extensions; MD5) | BSD-3-Clause, `salesforce/ja3` LICENSE.txt (Copyright 2017 Salesforce); repository **archived**, README points to FoxIO for newer work | Suricata EVE `tls.ja3s` (Suricata has built-in JA3/JA3S, `HAVE_JA3` in the 8.0.8 image's build info) | **Use** as a field from Suricata; not recomputed |
| JA3 (client) | TLS client | BSD-3-Clause (same repo) | Suricata EVE `tls.ja3` | **Not in the set** (Evan, 2026-12-06): browsers randomise extension order (the reason JA4 sorts), so JA3 is unstable; JA4 covers the client |
| HASSH / HASSHServer | SSH client / server key-exchange algorithms (MD5) | BSD-3-Clause, `salesforce/hassh` LICENSE.txt (Copyright 2018 Salesforce); repository **archived** | Suricata EVE `ssh.client.hassh` / `ssh.server.hassh` (Suricata option `app-layer.protocols.ssh.hassh`) | **Use** as fields from Suricata; Zeek 9.0.2 has no built-in HASSH (only the archived Salesforce zkg package) |
| X.509 certificate hash | Server certificate (SHA-256 by default) | Zeek, BSD-3-Clause | Zeek `x509.log` `fingerprint` (`X509::hash_function`, default `sha256_hash`, checked in the 9.0.2 image) | **Use**; `x509.log` reader in D2. Only seen for TLS 1.2 and below (see point 3 below) |
| TTL, TCP window, RTT | Host stack / path shape | Zeek BSD-3-Clause; p0f v3 (Michal Zalewski): the GitHub mirror `p0f/p0f` ("unofficial git repo") carries `docs/COPYING` = LGPL-2.1 text; the official site's licence statement was not confirmed (**unverified**) | Zeek (conn `history`, packet-level fields need a script: deferred) or p0f **as a separate program only**, its log read by `tw-ingest` | Defer to S-milestones (echo shape); p0f only as a separate process if at all |
| HTTP header order | HTTP client | Our own feature, not a JA4H reimplementation | Zeek `http.log` does not log header order by default | **Not built in D2.** Whether an "ordered header names hash" is too close to JA4H is an open question for Evan; until answered, not built |
| JARM | TLS server, **active**: sends 10 crafted ClientHellos to a server and hashes the ServerHello replies | BSD-3-Clause, `salesforce/jarm` LICENSE.txt (Copyright 2020 Salesforce; not archived, last push 2026-08-13); README: "an active ... TLS server fingerprinting tool" | Passive only: JARM values from threat-intel feeds, matched against servers hushwatch already sees | Stronger server fingerprint than JA3S because it does not depend on one client's hello. **Passive use of feed values: fine. Active probing: not done**, because probing an outside server may breach "no action outside your own network" (open question for Evan) |

### Fingerprint set (Evan, 2026-12-06, final)

The set is **JA4 (TLS client), JA3S, HASSH/HASSHServer, and certificate
hashes from Zeek `x509.log`**. Design rule: do not settle for a weaker
choice. Consequences:

1. **JA3S is keyed on the pair (client JA4, JA3S), never on JA3S alone.**
   A server's ServerHello depends on what the client offered, so the same
   server shows different JA3S values to different clients; JA3S alone
   would merge or split servers wrongly. `tw-key` exposes the pair as one
   entity (`fp:ja4+ja3s:<ja4>|<ja3s>`); a JA3S without a JA4 on the same
   flow gets no server fingerprint entity.
2. **Raw ServerHello fields are kept as structured fields** (not hashed,
   and **no JA4S-format string is built from them**), for `tw-vector` and
   the distribution views. What Zeek 9.0.2 logs (checked in the image,
   `base/protocols/ssl/main.zeek` and
   `policy/protocols/ssl/ssl-log-ext.zeek`):

   | Field | Zeek `ssl.log` name | Needs `ssl-log-ext` |
   | --- | --- | --- |
   | negotiated version (string) | `version` | no |
   | chosen cipher | `cipher` | no |
   | key exchange group / curve | `curve` | no |
   | ALPN chosen by the server | `next_protocol` | no |
   | ServerHello legacy version (number) | `server_version` | yes |
   | ordered server extension list | `ssl_server_exts` | yes |
   | `supported_versions` chosen (TLS 1.3) | `server_supported_version` | yes |
   | key-share group (TLS 1.3) | `server_key_share_group` | yes |
   | client side, same script: `client_version`, `client_ciphers`, `ssl_client_exts`, `client_curves`, `point_formats`, `orig_alpn`, `client_supported_versions`, `client_key_share_groups`, `sigalgs`, `psk_key_exchange_modes` | | yes |

   `ssl-log-ext` is a stock Zeek policy script (BSD-3-Clause, shipped
   with Zeek; loaded by name, not vendored). `tw-ingest` reads these
   fields when present and leaves them empty when the script is not
   loaded (D2).
3. **TLS 1.3 encrypts the server certificate** (it is sent after the
   handshake keys are set, RFC 8446 section 4.4.2), so `x509.log`
   certificate hashes are only seen for TLS 1.2 and below (and for
   certificates seen by other means). For TLS 1.3 servers the pair
   (JA4, JA3S), the raw ServerHello fields and the SNI are what remain.
4. **JARM** (row above) is recorded as the stronger server fingerprint;
   only feed values are used.

### JA4+ licence terms and the arm's-length option (documentation only)

Read on 2026-12-06 from FoxIO's `License FAQ.md` in `FoxIO-LLC/ja4`
(last changed 2026-07-21; the FAQ says it is not legal advice):

- **JA4 (TLS client)** is BSD-3-Clause; FoxIO "does not have patent
  claims and is not planning to pursue patent coverage" for it.
- **JA4S, JA4L, JA4LS, JA4H, JA4X, JA4SSH, JA4T, JA4TS, JA4TScan,
  JA4Scan, JA4D, JA4D6 and all future additions** are under FoxIO
  License 1.1: free for academic and **internal business use** (a company
  securing itself); **selling it, or using it to provide value to paying
  customers even without exposing the fingerprints, needs a FoxIO OEM
  licence** ("indirectly monetizing").
- "All JA4+ methods **and associated detection logic** are patent
  pending."
- **GPL combination:** a GPL program and JA4+ may be distributed together
  only if they communicate "at arm's length" (sockets, pipes, an API,
  shell commands; not linking or shared memory). JA4+ provided as a
  plugin **distributed separately** is permitted, and an end user may
  combine the two themselves; Arkime's optional JA4+ plugin is FoxIO's
  example.

**What hushwatch does (option recorded for Evan; none of the optional
part is implemented):** hushwatch ships **no JA4+ code** and computes
none of the FoxIO-licensed methods. If an operator installs FoxIO's Zeek
`ja4` package themselves, `tw-ingest` reads the extra fields it writes
(`ssl.log` `ja4s`, `ja4s_r`; `http.log` `ja4h`; `conn.log` `ja4l`,
`ja4t`, `ja4ts`; field names read from the package's scripts) into
`Event::optional_fields` when present. They are optional extras: **no
detection requires them**, and they never become entities. `ssl.log`
`ja4` from that package is the BSD-3 client method and is read as JA4.
The default set stays JA4, (JA4, JA3S) pairs, HASSH/HASSHServer and
certificate hashes.

Open for Evan: whether hushwatch will ever be sold or run as a paid
service (then any deployment using the FoxIO plugin needs a FoxIO OEM
licence). For counsel: what "associated detection logic is patent
pending" covers, i.e. whether detections that merely consume JA4+ values
(or resemble them) could be affected.

Patent and licence doubts recorded for Evan: JA3/JA3S/HASSH carry no
patent statement in their repositories (absence is not a guarantee;
unverified); the p0f licence needs confirming from the author's site;
the header-order feature's distance from JA4H; whether JARM may ever be used
actively (probing a server outside the network: not done; feed values
only).

### Other components (run as separate programs unless noted)

| Item | Licence | Version (date) |
| --- | --- | --- |
| Zeek | BSD-3-Clause | 9.0.2 (2026-12-02); 9.0.2 is the `zeek/zeek:lts` image used in D2 |
| Suricata | GPL-2.0-only | 8.0.8 (2026-10-29) |
| Zabbix | AGPL-3.0 from 7.0 | — |
| OpenCanary | BSD-3-Clause | 0.9.10 (2026-09-21) |
| Velociraptor | AGPL-3.0 | 0.77.4 (2026-11-23) |
| CrowdSec / cs-firewall-bouncer | MIT / MIT | 1.8.2 (2026-10-26) / 0.0.38 |
| Arkime | Apache-2.0 | 6.9.2 |
| Vector | MPL-2.0 | 0.63.0 |
| Falco / Tetragon / osquery | Apache-2.0 / Apache-2.0 / Apache-2.0 OR GPL-2.0-only | — |
| ClamAV | GPL-2.0-only | separate process only |
| Libraries: Tantivy (MIT), Quickwit (Apache-2.0), YARA-X (BSD-3), Tauri (MIT/Apache), petgraph (MIT/Apache), hnsw_rs (MIT/Apache), usearch (Apache-2.0), serde_json (MIT/Apache), simd-json (Apache/MIT) | compatible | — |

## Reuse map: rulelanes and flowlanes

Read from `../rulelanes/docs/SPEC.md`, its `docs/status/M0..M2.md`,
`../flowlanes/docs/SPEC.md` and its `docs/status/`. Both repos are
read-only here.

| hushwatch spec component | Covered by | State (2026-12-06) | hushwatch builds |
| --- | --- | --- | --- |
| Wazuh decoder/rule matching (`tw-rules`, Wazuh syntax) | rulelanes `rulelanes-engine` / `rulelanes-pipe` | M2 reached (staged pipeline, no-loss counts); M3 stateful rules, M4 service planned | A thin adapter from `tw-event` to rulelanes' event model (D3+), nothing else |
| Sigma rules | rulelanes M5 (planned; its landscape says reuse or compare against rsigma) | Not started | Nothing; consume rulelanes' Sigma when it lands, or rsigma directly if rulelanes declines (Evan decides) |
| Wazuh alerts as an input | Wazuh itself (separate process) | Live | `tw-ingest` Wazuh alerts reader (D2) |
| NetFlow/IPFIX collection | flowlanes collector | M2 reached; live IPFIX from the UniFi gateway | `tw-ingest` flowlanes JSON reader (D2); no collector |
| Scan / fan-out / new talker / volume detectors (spec detection 3, part) | flowlanes M4 | Planned | Nothing on flows; hushwatch's fast-recon rule (D3) is for Zeek/Suricata events and joins flowlanes alerts by entity |
| Beaconing on flows (FFT) | flowlanes M5 (bytelanes FFT) | Planned | D6 adds what flows lack: grouping by JA4 and Zeek/Suricata timing |
| Stage pipeline | stagelanes | 0.1.0 | Uses it from D3 |
| FFT, histogram distance | bytelanes | CPU reference + wgpu | Uses it from S1 |
| Join keys, normalised event, Zeek/Suricata/Wazuh/canary readers | — | — | **D2 (this repo)** |
| Windows, graph, vectors, triage, respond, hushwatch-index, console | — | — | D3 to D10 |

Duplication to avoid: hushwatch does not decode Wazuh XML, does not
collect NetFlow, and does not write a Sigma engine. Detection 3 on flows
and flow beaconing stay in flowlanes.

## Sources

Name check: crates.io API (`/api/v1/crates/<name>`, `/crates?q=tw-`);
`gh search repos`; pypi.org/pypi/<name>/json; registry.npmjs.org/<name>;
hub.docker.com/v2/users|repositories/<name>; web search.

Licences and versions: github.com/activecm/rita (LICENSE, README,
docs/System Requirements.md, docker-compose.yml, analysis/beacons.go,
default_config.hjson); github.com/austin-taylor/flare;
github.com/gtkcyber/flare-beacon; github.com/timescale/rsigma;
crates.io/crates/rsigma; github.com/jopohl/sigma-rust;
github.com/WithSecureLabs/chainsaw; github.com/Yamato-Security/hayabusa;
github.com/wagga40/Zircolite/blob/master/LICENSE; github.com/tenzir/tenzir;
github.com/SigmaHQ/pySigma; github.com/SigmaHQ/sigma/blob/master/LICENSE;
github.com/SigmaHQ/Detection-Rule-License;
github.com/corelight/community-id-spec (COPYING, README, baseline/);
crates.io/crates/community-id; github.com/traceflight/rs-community-id;
crates.io/crates/communityid; github.com/qjerome/communityid;
github.com/zeek/zeek (NEWS, COPYING,
scripts/policy/protocols/conn/community-id-logging.zeek);
github.com/OISF/suricata (suricata.yaml.in, rust/src/ja4.rs, ChangeLog,
doc/userguide/output/eve/eve-json-format.rst);
github.com/FoxIO-LLC/ja4 (README, LICENSE, LICENSE-JA4, License FAQ.md,
zeek/README.md, zeek/COPYING); github.com/arkime/ja4;
github.com/Security-Onion-Solutions/securityonion/blob/main/LICENSE;
docs.securityonion.net/en/3/main/license/, /hardware/;
github.com/wazuh/wazuh/blob/main/LICENSE, /blob/v4.14.11/LICENSE, releases;
github.com/wazuh/wazuh-indexer; github.com/wazuh/wazuh-dashboard;
documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html;
github.com/crowdsecurity/crowdsec; github.com/crowdsecurity/cs-firewall-bouncer;
zabbix.com/license; github.com/thinkst/opencanary;
github.com/Velocidex/velociraptor; github.com/quickwit-oss/tantivy;
github.com/quickwit-oss/quickwit; github.com/opensearch-project/OpenSearch;
github.com/arkime/arkime; github.com/cisagov/Malcolm; github.com/vectordotdev/vector;
github.com/falcosecurity/falco; github.com/cilium/tetragon;
github.com/osquery/osquery; crates.io/crates/yara-x;
github.com/Cisco-Talos/clamav; github.com/tauri-apps/tauri;
crates.io/crates/{petgraph,hnsw_rs,usearch,serde_json,simd-json,instant-distance};
github.com/brimdata/zui; github.com/brimdata/super/blob/main/LICENSE.md;
github.com/StamusNetworks/SELKS; github.com/jertel/elastalert2.
