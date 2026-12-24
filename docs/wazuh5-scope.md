# Scope: hushwatch with Wazuh 5.0, without Java

Date: 2026-12-24   Status: **direction and W0 approved by Evan, 2026-12-24**. W1 to W5 are
decided from what W0 shows. Nothing here is built.

Read for this: the source and documentation of Wazuh's manager, indexer
plugins, dashboard plugins and Docker files at tag `v5.0.0`. Nothing was run
yet. Everything below comes from reading, and W0 checks it by running.

## Question

Wazuh 5.0 moved detection into the Java indexer. Can hushwatch replace the
search store **and** detection, and should people keep using Wazuh's
dashboard or a screen of our own?

## Recommendation

1. **hushwatch is its own product.** Its engine, store and console work with
   no Wazuh present.
2. **Wazuh 5.0 is a supported source, through an adapter.** Wazuh's agents and
   manager collect and normalise; hushwatch stores, detects and responds.
3. **The Wazuh dashboard is supported for viewing**, for a written list of
   pages. We do not rebuild its Java-backed administration pages.
4. **The console (D10) is small and built around our own work**: what needs
   attention, why, and what to do. It is not a copy of Wazuh's dashboard.

Why not a complete drop-in: in 4.14 the indexer was a store with a search API.
In 5.0 it is a platform: rules, content updates, alerting, notifications,
cases, reports and response all have their own Java plugins. A drop-in would
follow every one of them at every Wazuh release, and spend our time on being
the same instead of on what hushwatch detects better.

Why not leave Wazuh altogether: its agents cover file integrity, inventory,
configuration checks and many systems. Rebuilding those gains nothing.

## How 5.0 fits together

    agents -> manager (decodes, normalises) -> indexer (Java)
                 ^                               |- stores events
                 |                               |- Sigma rules -> findings
                 |  reads decoders, threat       |- content updates from Wazuh
                 |  lists, response requests     |- alerting, cases, reports
                 +-------------------------------+
                                                 ^
                                             dashboard

**The parts mostly talk through ordinary indices.** That is what makes a
replacement possible:

| Seam | Index or call | Who writes / reads in 5.0 |
| --- | --- | --- |
| Events | `wazuh-events-v5-<category>` | manager / detection |
| Findings | `wazuh-findings-v5-<category>` | detection / dashboard |
| Decoders, filters, policies | `wazuh-threatintel-*` | content plugin / manager |
| Vulnerability feed | `.wazuh-threatintel-vulnerabilities`, `.wazuh-cti-consumers` | content plugin / manager |
| Agent state | `wazuh-states-*` | manager / dashboard |
| Response requests | `wazuh-active-responses` | alerting and notifications / manager, every 30 s |
| Dashboard extras | `/_plugins/_security_analytics`, `_content_manager`, `_setup`, `_notifications`, `_ism` | dashboard |

So a detector outside the indexer can write findings that have the right
shape, and a response request is one document. No plugin API is needed for
either.

## With hushwatch in place

    agents -> manager -> hushwatch-index -> stores events, state, findings
                              |
                              +-> hushwatch-engine (on the stream)
                                    Sigma rules + our own detections
                                    -> findings, incidents, response requests

Detection happens as events arrive. Wazuh's documentation says its detectors
match new events every one or two minutes. Counting over time (spraying,
scans, beacons), which 5.0.0 rules cannot do, is what the engine does already.

**Which feed the engine reads is a design question for W3:** a feed of
accepted writes from `hushwatch-index`, or a second output of the manager. The
first needs no change to the manager and is preferred.

## The parts to replace

| Part | In 5.0 | Plan |
| --- | --- | --- |
| Store and search | OpenSearch 3.6 | Extend `hushwatch-index` (W1) |
| Index templates, retention | Setup plugin | Built into `hushwatch-index`; our own definitions, checked against 5.0's behaviour (W1) |
| Decoders and content | Content Manager plugin | Load content the user already has (W2). Editing and promoting: out |
| Detection | Security Analytics fork | Sigma in the engine through rulelanes or `rsigma` (W3) |
| Alerting, notifications | Two plugins | The engine's own; not these APIs |
| Active response | Alerting and notifications | `tw-respond`, dry run first (after D4) |
| Cases, reports, AI assistant | Plugins | Out. Cases belong to our console |
| Users and roles | Security plugin | As in D9: a users file |
| Decoder and rule test page | C++ engine bundled in the indexer | Out at first |

### What the store lacks

`hushwatch-index` was built for 4.14. A text search of its code found no
support for these, which the 5.0 manager's connector uses:

- **data streams**, with `create` and a duplicate counted as already done;
- **point-in-time searches** (`/_search/point_in_time`);
- **scripted updates** with `retry_on_conflict`, for versioned agent state. A
  fixed set of recognised scripts, not a script language;
- `_update_by_query` (also a recognised set) and the exact answers of
  `_delete_by_query` about conflicts;
- `_cat/health`, which decides whether the manager sends at all.

The status codes matter as much as the calls: the manager retries, splits,
or **throws away** a batch depending on the code. W1 tests each one.

## Risks

1. **Content.** The manager builds its decoders from what the indexer holds,
   and Wazuh's content plugin fetches that from Wazuh's service. Without it the
   manager has no route for events. No terms of use for that content were found
   in the files read. Find them before W2. Until then: only content the user
   exports from their own Wazuh, never fetched, copied or shipped by us.
2. **Moving target.** 5.0.0 is nine days old, and Wazuh is already planning
   changes to rule matching for 5.1. Each supported version is named and
   tested; others are refused with a clear message.
3. **Different matches.** Sigma on OpenSearch and Sigma in our engine can
   disagree, on upper and lower case for example. W3 compares them on the same
   events, and lists every difference.
4. **Existing 4.x work.** XML decoders and rules do not load in 5.0, including
   the UniFi ones, and the manager no longer listens for syslog: Wazuh's guide
   uses rsyslog plus an agent. Our own `tw-ingest` can take UniFi syslog
   directly, which makes this independent of Wazuh.
5. **Licences.** The dashboard plugins are GPL-2.0 and the indexer plugins
   AGPL-3.0; hushwatch is GPL-3.0-only. We borrow ideas and speak the
   protocol. **No code, rules, templates, schemas or pictures are copied.**
6. **Name.** "Works with Wazuh" describes; a product name with Wazuh in it
   does not. Check their trademark terms before publishing.

## Steps

One at a time, each ending at its gate. The lab is separate from the running
4.14 prototype: own containers, network, ports and generated data.

| Step | Work | Gate |
| --- | --- | --- |
| **W0 Look** | Run stock 5.0.0 in the lab. Record every call between manager, indexer and dashboard. Try three things by hand: a finding written by us, a manager pointed at a store with exported content, a dashboard whose Java plugins do not answer | The recording (cleaned) in `docs/`; each seam above confirmed or corrected; **go or no-go** |
| **W1 Store** | Data streams, point-in-time, the recognised updates, health, templates, retention | The unmodified 5.0 manager runs against `hushwatch-index` with a test agent; no accepted event lost over `kill -9`; each error code gives the documented reaction |
| **W2 Content** | Load exported content; report the feeds as ready or absent, truthfully | The manager decodes test events the same as with the stock indexer |
| **W3 Detect** | Sigma on the stream, findings in 5.0's shape | Same findings as stock on the same events, every difference explained; delay from event to finding measured for both |
| **W4 View** | The dashboard's viewing pages | The page list below, by script, with no errors that stop a page |
| **W5 Compare** | Memory, writes, search, delay to finding | Run files for both on the same machine |

W0 is small and decides the rest. If the manager cannot run without the Java
content plugin, the fallback is hushwatch **beside** a stock 5.0, reading its
events: detection and console are still ours, but Java stays.

### Dashboard pages for W4

- **In:** threat hunting, discover, file integrity, configuration assessment,
  vulnerabilities, MITRE ATT&CK, compliance, IT hygiene, endpoints, server
  status.
- **Shown as unavailable:** ruleset management, decoder and rule tests,
  alerting, notifications, cases, reports, AI assistant, users and roles.

## The front end

| | Wazuh dashboard on our store | Our own console |
| --- | --- | --- |
| Good for | People who know Wazuh; inventory, compliance, endpoints | Incidents, evidence, approvals, network and host together |
| Cost | Follows every Wazuh release | Ours to build and keep |
| Cannot do | Show an incident across sources, explain a score, approve a response | Replace the agent administration pages, and should not try |
| Memory | A Node.js server | None beyond the engine and a browser |

A new look on the same lists of alerts would **not** make a material
difference. A screen that starts from *incidents* would, because the dashboard
has no place for what hushwatch knows. Three views to start with:

1. **Now:** the few incidents that need a person, most urgent first.
2. **Incident:** one timeline of network and host events, repeats folded by
   template, why it scored as it did, and the proposed response.
3. **Search:** the page that exists today.

The search page in `hushwatch-index` is the starting point, and D10 wraps the
same pages in Tauri.

## Decisions (Evan, 2026-12-24)

1. **Direction:** hushwatch is its own product, with Wazuh as a supported source.
2. **W0 only** for now. W1 to W5 are decided from what it shows.
3. **4.14** stays supported as it is, with no new work.
4. **Order:** W0 comes before D4.
5. **UniFi on 5.0:** decoders and rules for Ubiquiti gear in 5.0's formats, as a
   separate release, so that the 4.14 version stays available. They live with
   the existing UniFi rules, not in this repo. W0's lab is where they are tested.
   - **A branch of its own, never `main`.** The 4.14 install guide downloads
     the files from `main`, so 5.0 files there would break it.
   - In 5.0 decoders and rules belong to one *integration*, so both ship
     together, from the decoder repo, with a script that loads them through the
     indexer's content API.
   - Released as a pre-release until the samples pass. The same samples as for
     4.14 are used, through 5.0's `/logtest` call.
   - Counting rules (100113) have no 5.0.0 equivalent; hushwatch can count them.
   - 5.0's manager takes no syslog. The guide needs rsyslog and an agent.
