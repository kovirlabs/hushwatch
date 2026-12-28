# Threat lists: known bad marks
Machine: PowerEdge R440 (VM with 24 processors, Ubuntu, kernel 7.0.0-48)   Date: 2026-12-25

## Built

The crate `tw-marks`: parsers for the lists of abuse.ch, a store that replaces a list in one
step, a matcher, the owner's own list, a status in numbers, and a program for the command line.
What a hit is worth, what is never one, and how to use it is in `crates/tw-marks/README.md`.

Since 2026-12-26 it is joined to the engine, and `hushwatch-lists` fetches the lists that need no key;
see the two sections below. Both are off by default. No list was downloaded, no account made and no key used. **The formats were therefore never tried on a real file**: the columns come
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

## Fetching: `hushwatch-lists`

A program of its own, with Feodo Tracker and SSLBL (certificates and addresses; JA3 by name). It puts
them into a folder with `Store::offer`; the engine only reads that. It has no password and no other rights.

- HTTPS only, with the certificate checked. It follows at most 3 redirects, only to the same host and
  port. A proxy only from its own settings, never from the environment. It sends its name and
  version and nothing about who asks.
- At most 16 MiB and 120 seconds for an answer; nothing is unpacked. An answer that ends early is no list.
  **One that says neither how long it is nor comes in chunks is refused**: the HTTP library takes a connection that somebody cut for its end.
- It asks once an hour and up to a quarter more, by chance; never twice within 5 minutes, also after `kill -9` or when the
  clock jumps, and also when several programs want it at once: the look at the last question and the note of the new one are
  one step under a lock, which is not held while the source answers. The one exception is under Limits.
  After failures 1, 2, 4 hours and so on up to a day. `Retry-After` counts, in seconds or as a date, up to 7 days.
  401, 403 and 410 wait a day, 429 at least 6 hours, and the engine reports them.
- It asks whether there is something newer (`If-None-Match`, `If-Modified-Since`) only if the list that this is
  about is here and whole. So a damaged one is fetched again.
- If the last question lies more than 5 minutes ahead of the clock, the whole pause that followed it counts again from when this is first
  seen, and the log says so. So a clock that was wrong once neither stops the fetching nor shortens a wait that the source wants.
- No message, log or file holds the address, because for other lists it would hold a key.

ThreatFox and URLhaus are not fetched: they need a personal key and are not for profit only.

## In the engine: `[lists]`

Log only. What the owner sees and how to switch it on is in `deploy/README.md`, "Lists of known bad
marks". What was decided:

- A report is about one machine, one list and one day. Nothing is added up over lists, and no limit of another detector moves.
- A vote is a vote in the **Signature** channel, and everything else is the same weak sign as a
  signature without a vote. So a list and a signature that say the same are one kind of evidence, and never Act together.
- `tw-respond` is asked nothing: hits do not go the way that leads there.
- The events of one connection count once, by Community ID; the last 64 of a report are known.
- What anybody can forge has room of its own in a day, so it cannot use up the room of what is certain. Inside a report
  the two are apart as well: number, marks, events, and the connections that are known again. The text calls only the certain ones answered.
  `observed` counts both, because the index keeps the larger number of a report, and it must not shrink when a weak one becomes certain;
  `weight` has the certain ones alone.
- Guests at either end, `ignore_sources`, and hits without a machine of the home are left out and counted.
- Nothing learned (`[series]`, `[habits]`, `[rhythms]`, `[templates]`) sees a hit.
- A new list is read beside the one in use and exchanged. Before, `Store::refresh` would have kept every event waiting: see below.
- The list may be missing, gone, damaged, too large, empty, refused, old, or dated ahead of the clock; the engine runs and the status tells these apart.
  All but `good` and `empty` are reported, and that a list is old whatever else is the matter.
- A date more than 5 minutes ahead of the clock is not believed. Such a list is used as if it were from now, and the next confirmation puts that right.
- One list has at most 16 MiB and 300,000 marks, all from outside together 32 MiB and 600,000, and the owner's own 8 MiB. What does not fit is not used, and is reported.
  How large the real lists are was not looked up, because none was fetched. If one does not fit, the status says so.
  Feodo Tracker's may be empty, also after one with entries, as long as it has its heading.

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
  their Community ID is wrong and such a connection is counted twice. A listed name in QUIC is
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

Fetching and the engine, 2026-12-26:

check | result | command that produced it
--- | --- | ---
A source that hangs, drips, never ends, has a huge heading, is cut short in four ways, packs its answer, sends to nine wrong places or in a circle, has the wrong certificate, answers 204, 206, 304, 401, 403, 404, 410, 429, 500 or 503, or sends a page, nothing or garbage: a good list stays, the status says why, no message has the address | pass, 17 tests | `cargo test -p hushwatch-lists --test fetch`
The program killed 60 times while it fetched another list each time: always a whole one. A proxy in the environment is not used, one in the settings is | pass, 5 tests | `cargo test -p hushwatch-lists --test program`
Hits: once for a machine, list and day; two events of a connection are one; guests; forged ones do not hide a sure one; lists missing, damaged, empty, old, refused; the state file as a pipe, a link and 1 TB. Not reported: 3 days of ordinary visits, entries that are over, networks that many share | pass, 16 tests | `cargo test -p hushwatch-engine --test lists`
The real program, killed 10 times while the lists changed, with an index that refuses every third request: 10 machines, one report each with 2 connections, one Watch each, no Act. **The stand-in for `tw-respond` was asked nothing**, and heard of a login at a decoy afterwards | pass, 6 tests | `cargo test -p hushwatch-engine --test lists_run`
An event with 200,000 entries: 1.5 microseconds, and 0.06 when switched on without a list (medians of 9). On a busy machine | measured | `runs/r440-vm/2026-12-26-lists-engine.json`
How long an event waits while such a list is replaced, 5 times each: **257 to 293 ms before** (read in place under the lock), **0.08 ms at most now** (read beside), with 0.035 ms at most when nothing changes | measured | the same
24 faults put in on purpose, one at a time | 20 noticed at once. 3 were not and got a test: "not modified" that did not reach the store, a line believed to be done before its hit was saved, and a line that counts twice when read again. 1 changes nothing: reflex knows no sign called `list_hit` anyway | by hand
When `start.sh` adds the service | pass | `python3 deploy/test_start.py`, on a copy with the submodules' files
The image of the service, offline, with the limits of `compose.yml`: it starts, says for each list that nobody could be reached, and can write into a volume that the engine had mounted first | pass | `docker build -f deploy/Dockerfile --target lists .`, then `fetch` with `--network none`
The whole workspace: fmt, clippy, 1193 passed, 1 ignored, with Docker | pass, exit 0. The run before it failed in one new test, which took a disk that stalled for a source that hangs; the test now times the question alone | `cargo test --workspace --locked -j 8`
ARM64 | type check passes; not run | `cargo check -p hushwatch-lists -p hushwatch-engine -p tw-marks -p tw-device -p tw-reflex --all-targets --target aarch64-unknown-linux-gnu`

After a second review, 2026-12-27. Each defect was first shown by a test that failed:

check | result | command that produced it
--- | --- | ---
Each state of a list is made once, and all but `good` and `empty` are reported. A list that is deleted while the engine runs, which nobody had reported, and its age after 20 days | pass, 23 tests | `cargo test -p hushwatch-engine --test lists`
40 forged packets with listed senders, then 2 real calls to 2 listed servers: the text says 2 with an answer and 40 that prove little, and both servers lead the marks. Before, it said 42, and one server was named nowhere | pass | the same, `forged_ones_stay_apart`
A clock 300 days ahead during one fetch, or behind now: the age is right after the next confirmation, a good list stays, no question within 5 minutes, and a wait that the source wants is kept | pass, 26 and 25 tests | `cargo test -p hushwatch-lists --test fetch`, `cargo test -p tw-marks --test store`
Eight programs that want a list at once ask once; before, 7 of 8 asked | pass | `cargo test -p hushwatch-lists --test fetch many_at_once`
Memory while three lists at the limits and the owner's own are all replaced, 20 times: at most **175 MB**. With the limits as they were, three lists of 1,000,000 marks, and the reading of today: **646 MB**, more than the 512 MB of the engine's container. Only the lists, not the rest of the engine | measured | `runs/r440-vm/2026-12-27-lists-memory.json`
26 faults put in on purpose, one at a time | 22 noticed at once. 4 in how the fetcher treats a wrong clock were not, and got tests | by hand
The whole workspace: fmt, clippy, 1214 passed, 1 ignored | pass, exit 0 | `cargo test --workspace --locked -j 8`
ARM64 | type check passes; not run | as above

Two mistakes were found by a review before this was published, and first proved with a test that failed:

- **Somebody outside could cast a vote against a machine of the home**, by calling a service on it and
  saying a listed name there. Now only a call out of the home can be a vote.
- **One hostile entry in a JSON list was built whole in memory** before any limit applied: 3.7 GB for an answer of 100 MB
  (`runs/r440-vm/2026-12-25-marks-hostile-before.json`), and one that was nested deeply made
  the whole list unreadable. Now at most 0.2 GB for 100 MB, the answer itself included, and it costs only itself.

## Limits

The README has those of the matching. Beside them:

- Not tried: a real list, the real servers, a real network, ARM64 beyond type checking, Windows at all.
  **Whether the heading, the columns and the empty list of Feodo Tracker look as this expects can only
  be settled with a real file.** If not, the list is refused and the owner is told.
- Whether abuse.ch always says how long an answer is, is not known either. If not, nothing is fetched, and the status says why.
- Was the clock behind when the source asked for a wait, and is it set right while `hushwatch-lists` does not run, then nobody knows
  how much of that wait is left, and it can end early. In the same way the 5 minutes can: it can ask again at once when it starts.
  While it runs, another clock measures both.
- `hushwatch-lists` has no setting for `max_marks`: a list with more than 300,000 marks is refused there, whatever the engine allows.
- A list whose date lies ahead of the clock counts as new again at each start of the engine, until its source confirms it. It is reported each day.
- A connection's own event and its TLS event can each be evidence for reflex. They are the same sign, so they count once.
- The time was measured on a machine that did other work, with generated events.
- The generated week is 420,000 events of 30 devices; a real home has more kinds of traffic.

## Requests for other repos

None.
