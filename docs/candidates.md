# Candidate methods

Date: 2026-12-24

Ideas for search and detection that are **not decided and not scheduled**,
kept here so that they are not lost. Review this list at the start of each
milestone. An idea leaves it by moving into a spec or by being rejected, with
the reason written down.

**Rule for all of them:** a method is adopted only if it beats a simple
baseline, such as a fixed threshold, on the same labelled data, at the same
number of false alarms. Nothing below has been tested here unless it says so.

## Chosen to come first

| # | Method | Why | Where |
| --- | --- | --- | --- |
| 1 | Message templates | Folds repeats; makes "new" and "rare" possible | [Proposal](templates-proposal.md), T1 to T3 |
| 2 | Summaries that add up (minute, hour, day) | One computation serves search and baselines | Built for each segment, measured, **not adopted**: saved 30 ms at best. Exact counts are made from the columns instead (`docs/status/T4.md`) |
| 3 | Surprise score on templates | Cheap and easy to explain | Proposal, T3 |
| 4 | Sequential testing for scans and password guessing | Weighs each attempt as evidence and decides as early as the chosen error rates allow; could improve D3's fixed counts | `tw-rules`, needs a design |
| 5 | E-values and false discovery control | Combine detectors that share data, and limit the share of false alerts | Before S3's fusion, needs a design |

Item 4 needs known outcomes, a failed or successful attempt. Check first which
sources carry that: flow records often do not.

Item 5 matters because attacks are rare. An example with invented numbers: of
1,000,000 events a day, 10 are attacks and all are caught. If only 0.1 % of
the others are flagged by mistake, that is 1,000 false alerts, and 99 % of all
alerts are false.

## Search

| Method | Possible gain | Review when |
| --- | --- | --- |
| Segments sorted by time | A time range becomes one unbroken stretch of memory | Now: an experiment is running with the search-speed work |
| Reuse of finished counts for unchanging segments | "Last 24 hours" recomputes only its edges | Not built. Counting took under 4 ms in each dashboard search at a million alerts (T4); review with far more |
| Running totals | Any time range by one subtraction | Not adopted in T4: they need the same tables, which did not pay |
| Sketches: HyperLogLog, Count-Min | Distinct counts and top lists in little memory, with a known error | Not needed in T4, all counts are exact. When exact ones no longer fit in memory; the error must be shown |
| Bloom-type filters for each segment | Skip segments that cannot hold an address | When stored data passes about 10 million alerts |
| Learned index (a formula predicts the position) | Fewer steps to find a time | Low priority: that lookup is already a small part |
| Totals chosen in advance | Fastest dashboards | Only if the above is not enough; costs disk and writing speed |

## Detection

| Method | What it could catch | Needs first | Review at |
| --- | --- | --- | --- |
| Fourier transform and gap timing for beacons | Malware that checks in regularly | Offline experiment, below | S1, or earlier if Evan agrees |
| Extreme value theory | Alarm levels from how rare extremes are, not picked by hand | Weeks of baselines | S3 |
| Entropy | Random-looking domain names, data hidden in DNS | DNS logs from the sensor | After D1 |
| Markov chains | Unlikely order of actions | Templates | After T3, before D7 |
| Vectors for whole sessions | Sessions like a known tool or a past incident | Labelled lab captures. Not for single alerts: they are labelled already, and vectors blur values that matter | D7 |
| Graph measures | A device that joins two groups that never talked | Entity graph | D5 |
| Low-rank models (robust PCA) | Devices that leave the shared daily pattern | Many devices and weeks of data | S4; plain principal components are in [L1](SPEC-learned.md) |
| Self-exciting processes (Hawkes) | One event setting off others, as in spreading | Much data, tuning | After S4 |
| Game theory for decoys | Where a canary is most likely to be touched | Network map | When canaries are extended |

A home network may be too small for low-rank models and Hawkes processes to
learn much.

### Beacon experiment

Offline, on generated data only: hide beacons with different periods and
delays in realistic background traffic. Compare the Fourier transform,
Lomb-Scargle and the spread of gaps by how many beacons each finds at the same
number of false alarms. Include backups, time sync and update checks, which
are regular and harmless.

## A knowledge layer on the entity graph

First part proposed on its own: [device-register-proposal.md](device-register-proposal.md).

Status: candidate, look at it with D5. The spec's entity graph (`tw-graph`)
records what was **seen**: who connected to, signed in to or started what. It
has no place for what things **are**. A small typed layer would add:

- **Identity:** this address, MAC address, host name and Wazuh agent are one
  device, from this time to that time. Addresses change hands, so every such
  link has a start, an end and a source.
- **Role:** camera, printer, server, admin laptop, guest; which network; who
  owns it; how much it matters.
- **Expectation:** a camera talks to its recorder; only admin machines reach the
  gateway's admin page.
- **Attack knowledge:** which technique a detection points to, and which
  usually come before and after it (MITRE ATT&CK, whose terms ask for
  attribution).

What a detector gains: a new path is judged by role ("a camera signed in to a
server"), a new device borrows its group's baseline, detections about one device
under several names join into one incident, and the console can say why.

What it does not do: find anything by itself. It gives context to the first-seen,
counting and template detectors.

Limits to keep:

- A fixed set of types and relations in Rust, stored in `tw-graph`. No RDF or
  OWL reasoner and no graph database, until a question needs one.
- Facts come from inventory, the controller, configuration or a person. A
  language model may propose one; a person accepts it. Host names and log text
  are chosen by whoever sends them, so they never set a role on their own.
- A role may lower a score only when a person confirmed it. Otherwise an attacker
  who looks like a printer is trusted like one.

First step, inside D5: identity links with times, and roles from a file. Gate:
on the lab's scripted lateral move, compare detections and false alarms with and
without the roles. If they are the same, leave the rest out.

## Proposed changes to SPEC-signal.md

Found on 2026-12-24 while going over the Fourier part. **Not applied**; they
need Evan's agreement.

1. **S3, random delay.** Two kinds behave differently. If each beat varies
   around a fixed clock, the spectral peak grows with the number of beats. If
   the delay counts from the last beat, the timing drifts and the peak stops
   growing: for a uniform delay of 30 % either way its power is
   `(1 + p) / (1 - p)`, about 3 times that of random events, with
   `p = sin(0.6 pi) / (0.6 pi)`. A small simulation agreed. S3's gate (6 hours,
   30 % jitter) should name both kinds, and the drifting kind should be judged
   by the spread of its gaps.
2. **Time slots.** With 1-minute slots, periods under 2 minutes cannot be
   seen, but the spec expects to find a 30-second beacon with the spectrogram.
   After the first week, 1-hour slots limit it to periods over 2 hours. Short
   periods need exact event times.
3. **Flow records.** The gateway exports on timers, which can show up as a
   rhythm. Use the start time of each flow, not the arrival time of its record.
   Long connections reported in several records must count once.
4. **Fusion.** Fisher's method assumes independent evidence, but the three
   views come from the same events, so the combined score is too confident.
   Calibrate it on real traffic, or use e-values, whose average stays valid
   under any dependence.

## To review: Wazuh 5.0

Wazuh 5.0.0 was released on 2026-12-15; `landscape.md` still lists it as a
release candidate. It changes what hushwatch builds on:

- The manager only normalises events. Rules run in the Java indexer, in
  Wazuh's fork of the OpenSearch Security Analytics plugin.
- 4.x XML rules and decoders are not loaded, which includes the UniFi ones.
- Rules judge each event on its own. `frequency`, `timeframe` and
  `if_matched_sid` are not supported; Wazuh suggests counting findings with
  an alerting monitor.
- Filebeat is gone; the manager writes to the indexer itself.

Plan and decisions: [wazuh5-scope.md](wazuh5-scope.md).

Source: Wazuh's 5.0.0 announcement and `docs/guide/migration/rules-4x-to-5x.md`
in `wazuh/wazuh`, read on 2026-12-24.
