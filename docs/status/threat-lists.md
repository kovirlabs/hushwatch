# Threat lists: known bad marks
Machine: PowerEdge R440 (VM with 24 processors, Ubuntu, kernel 7.0.0-48)   Date: 2026-12-25

## Built

The crate `tw-marks`: parsers for the lists of abuse.ch, a store that replaces a list in one
step, a matcher, the owner's own list, a status in numbers, and a program for the command line.
What a hit is worth, what is never one, and how to use it is in `crates/tw-marks/README.md`.

It fetches nothing and is not joined to the engine. No list was downloaded, no account made
and no key used. **The formats were therefore never tried on a real file**: the columns come
from the public pages below and from public programs that read these lists, and all tests use
made-up entries.

## What the sources say

Read on 2026-12-25. This is a reading of public pages, not legal advice.

| | ThreatFox | URLhaus | Feodo Tracker | SSLBL |
| --- | --- | --- | --- | --- |
| Key | needed (`Auth-Key`) | needed | the pages name none | the pages name none |
| Private use | yes, within limits without a number | the same | yes | yes |
| Commercial use | "may require a paid subscription" | the same | yes, CC0 | yes, CC0 |
| Passing on | not said; so: no | not said; so: no | CC0 | CC0 |
| How often | made every 5 minutes; for the CSV export nothing is said | not more than every 5 minutes | at least every 15 minutes is advised | not more than every 5 minutes |
| Format used here | CSV or JSON | CSV | CSV | CSV (certificates, addresses, JA3) |

[Terms of use](https://abuse.ch/terms-of-use/), "Last Updated: 21st October 2026":

- "Access to the abuse.ch Platforms is provided only to: Authenticated Users".
- "Authenticated Users may access the Platforms for not-for-profit purposes, subject to usage
  limitations". The limits are "volumes of Queries and Exports reasonably expected for
  non-commercial or non-profit purposes".
- "Feodo Tracker, SSL Blacklist and YARAify are all currently free to use without limitations
  according to Creative Commons principles (CC0) for both commercial and non-commercial
  purposes."
- ThreatFox, URLhaus and MalwareBazaar with "commercial or for- profit needs may require a paid
  subscription", through Spamhaus.
- Not allowed without consent: to "copy, adapt, alter, translate, modify or make derivative works
  based on the Platforms", and to "use any high volume automatic, electronic or manual process".
- Data "may not be used by users to customise, train, or otherwise improve any artificial
  intelligence model or product" without written consent. **So nothing learned in hushwatch may
  be trained on these lists.**
- "Continued use of the Platforms constitutes acceptance of the revised Terms."

[Login](https://auth.abuse.ch/): accounts with unusually many queries "may be temporarily limited for
up to 72 hours".

Formats and fields:

- [ThreatFox](https://threatfox.abuse.ch/export/): `threatfox-api.abuse.ch/v2/files/exports/KEY/full.csv.zip`.
  Its columns are described only behind the login. Entries older than six months expire, because
  addresses in clouds are ["changing customers quickly"](https://threatfox.abuse.ch/faq/).
  The [API](https://threatfox.abuse.ch/api/) gives the last 1 to 7 days as JSON.
- [URLhaus](https://urlhaus.abuse.ch/api/): `urlhaus-api.abuse.ch/v2/files/exports/KEY/recent.csv` and larger ones.
  "Please do not fetch it more often than every 5 minutes."
- [Feodo Tracker](https://feodotracker.abuse.ch/blocklist/): `/downloads/ipblocklist.csv`. "Our Feodo Tracker
  datasets are currently empty", after the takedowns.
- [SSLBL](https://sslbl.abuse.ch/blacklist/): `/blacklist/sslblacklist.csv`, `sslipblacklist.csv` and
  `ja3_fingerprints.csv`. The last has "not been tested against known good traffic yet and may
  cause a significant amount of FPs!".

Unclear:

- whether the two CC0 lists need a login, as the first sentence says, though their files have no key;
- which volume is too much, and whether a program that fetches regularly is a "high volume
  automatic process", when the pages themselves advise to fetch every few minutes;
- whether a home network that also serves a business is "not-for-profit";
- whether showing single entries in an alert to somebody else is passing them on.

## How fetching should work (not built)

- A separate small program, without rights to anything else, that calls `Store::offer`.
  The engine only reads the folder.
- The key comes from a file that only this program can read. It is part of the address for
  ThreatFox and URLhaus, so addresses are never logged, also not in errors or by a proxy.
- Conditional requests (`If-None-Match`, `If-Modified-Since`). On "not modified" it calls
  `Store::unchanged`, so that current lists do not run out.
- Not more often than every 5 minutes; an hour is enough here. A random part, so that not all
  fetch at once, and longer pauses after errors. 401, 403, 410 and 429 are shown to the owner.
- HTTPS only, no redirect to another host, a proxy from the settings, limits on time and size,
  also while unpacking a ZIP. A length that does not fit is an error.
- What arrives is given to `offer` as it is. Nothing is sent, and nothing is passed on.

## For joining it to the engine

1. `Store::open` and `Store::load` at the start; `internal` of the engine goes into `Settings::internal`.
2. For each event `Matcher::look(&event, now)`.
3. Hits of one connection are put together by Community ID. They are one vote if one of them is a vote.
4. `Worth::Vote` becomes a vote in the Signature channel; `Worth::Watch` becomes evidence for Watch. The host is `Hit::host`, never guessed from the flow.
5. `Store::refresh` every minute or so. Without news it reads one line of each list. A new list is
   read on the calling thread, so it belongs on a thread of its own: see the times below.
6. `Matcher::status` goes into the status of the engine. `missing`, `refused` and an old `as_of` are
   for the owner to see.

Missing in `tw-event` or `tw-ingest`. Where it says `raw`, this crate reads the original line instead:

- whether a connection was completed (`raw`: `history`, `established`, `tcp`, `flow`);
- the link of an HTTP request (`raw`);
- **who asked for a file**: Suricata's `fileinfo` names who sent it, which is a server that was asked or somebody
  who puts a file on ours. Until an event says it, for example by its flow, no file hash votes;
- who began the connection of an alert (`raw`: `flow.src_ip`, which Suricata 8 writes);
- hashes of files (`raw`, Suricata `fileinfo`, which has them only with `force-hash`; Zeek's
  `files.log` is not read);
- the SHA1 of a certificate from Suricata, and JA3 (`raw`);
- the SHA1 of a certificate from Zeek: not there at all by default;
- the transport in Zeek's `ssl`: events always say TCP, though Zeek also writes QUIC and DTLS there, so
  their Community ID is wrong and step 3 does not find their connection. A listed name in QUIC is
  Watch, because Zeek writes `established` as false for it: so in all 16 QUIC examples among
  [Zeek's own tests](https://github.com/zeek/zeek/tree/master/testing/btest/Baseline);
- the answers of DNS, which would tie an address to a name.

## Gate results

check | result | command that produced it
--- | --- | ---
Each format, with lines that are broken, cut at any byte, too long or hostile: control characters, names in other alphabets, mixed case, dots at the end, IPv4 in IPv6, `hxxp://`, wrong dates and numbers. Entries = used + not used + unreadable in every case | pass, 14 tests | `cargo test -p tw-marks --test formats`
Never a hit: names that only end alike, entries that are over, private and reserved addresses, popular names | pass | `cargo test -p tw-marks --test matching`
Strength: completed, unanswered, refused, answered without content, UDP, DTLS, QUIC, DNS over UDP and TCP; calls out, in, inside and unknown | pass, 19 tests | `cargo test -p tw-marks --test matching`
A mark on several lists: one hit for each, none made stronger by another | pass | `cargo test -p tw-marks --test matching several`
A generated week of a home, 420,000 events, against 1,000,000 made-up entries, many of them next to what the home uses: **0 hits** | pass | `cargo test -p tw-marks --test home`
Killed with `kill -9` 400 times while one list took the place of another, 200 times aimed at the moment of writing; 344 times a new file was left unfinished. Always one of the two lists, whole | pass | `ROUNDS=400 cargo test -p tw-marks --test store killed`
Faulty, empty, tiny and huge lists, damaged files, the own list, several writers at once | pass, 12 tests | `cargo test -p tw-marks --test store`
Time with 1,000,000 entries (1,700,000 marks), on a busy machine: 1.7 microseconds for an ordinary event and 2.4 for a listed connection (medians). At 5,000 events a second that is about 0.9 % of one core. Taking a new list of 168 MB took 9.3 s, loading it 3.3 s, asking for news 38 microseconds | measured | `runs/r440-vm/2026-12-25-marks-2.json`
Memory: 83 MB for the marks; the program grew by 111 MB | measured | the same
81 faults put in on purpose, one at a time | all noticed in the end. 8 were not at first, and each got a test; one of them was a list written over in place, which 40 kills at spread moments had not shown | by hand
ARM64 | builds (`cargo check`); not run | `cargo check -p tw-marks --all-targets --target aarch64-unknown-linux-gnu`
The whole workspace: fmt, clippy, 84 test programs with 888 tests, doc tests; without the tests that need Docker | pass | `HUSHWATCH_SKIP_LIVE=1 cargo test --workspace`

Two mistakes were found by a review before this was published, and first proved with a test that failed:

- **Somebody outside could cast a vote against a machine of the home**, by calling a service on it and
  saying a listed name there. Now only a call out of the home can be a vote.
- **One hostile entry in a JSON list was built whole in memory** before any limit applied: 3.7 GB for an answer of 100 MB
  (`runs/r440-vm/2026-12-25-marks-hostile-before.json`), and one that was nested deeply made
  the whole list unreadable. Now at most 0.2 GB for 100 MB, the answer itself included, and it costs only itself.

## Limits

The README has those of the matching. Beside them:

- Not tried: a real list, a real network, ARM64 beyond building, Windows at all.
- The time was measured on a machine that did other work, with generated events.
- The generated week is 420,000 events of 30 devices; a real home has more kinds of traffic.

## Requests for other repos

None.
