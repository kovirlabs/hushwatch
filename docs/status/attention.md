# The page "What needs attention"
Machine: PowerEdge R440 (VM with 24 processors, Ubuntu, kernel 7.0.0-48, rustc 1.95.0)   Date: 2026-12-27

## Built

A page beside "Search" and "Devices" that shows who is at Watch or Act now, why, and what to
look at first. How to use it: "What needs attention" in `deploy/README.md`. It only reads.

- **From the engine**: every 5 seconds, over a path of its own, all hosts above Quiet with the
  signs and votes that stand, the state of the sources and of the detectors. Nothing about the
  page of devices changed. With reflex off it only says so, and nothing is done for an event.
- **Since when** a host has its level is new in `reflex.json`. An older engine ignores it, and
  with a file from an older one the page says that it is not known.
- **What to look at first** is a fixed text for each sign, vote and planted login, in
  `crates/hushwatch-engine/src/attention.rs`. A new sign without one does not compile.
- **Order**: Act before Watch, then the newest new level or new sign. No count, score or
  percentage for a host.
- **Limits**: `page_hosts` (200) hosts and 512 KiB of them, 240 letters of an event, 10 sources
  of a sign. Hosts and sources that are left out are counted, Watch before Act. The other limits
  of reflex (places, lost votes, hosts without a place) are told as well, for 24 hours.
- **In the index**: in memory only. Names of devices are not in what the engine sends; the index
  takes them from the record of devices when somebody asks, so a deleted device loses its name at
  once.
- **Whose it was**: a device is named only if the record of devices has the same one for the
  address from the first sign until now. Otherwise each sign says who had it then, and the host
  who has it now. A report that comes late says of when it is, and that time is looked up.
- **What takes away from "nothing needs attention"** is decided in the engine (`doubts`), for the
  page and for the mark at the links: sources that are silent, overdue or never heard, no input
  for connections or signatures, old records being read, votes and hosts for which there was no
  room in the last 24 hours. Inputs with `silent_secs = 0` are no inputs here.
- **A sensor that is heard and hears nothing** is one of these: `deaf` if the latest statistics
  of a capture tool show no packets, `no_word` if there are none, or old ones, `nothing_from` if
  an input for connections never gave a line. Zeek counts since the last time. Suricata counts
  since its start, so only a difference counts, and its first word says nothing. The last word of
  each tool is kept in `heard.json`, so a deaf sensor is still known after a restart.
- **A slow server** is waited for, up to 10 seconds, with one question at a time. The age of an
  answer counts from when it was asked for, so also over a sleep of the computer. The mark at the
  links asks one question at a time as well, and drops an answer from before the page was hidden.
- **What is not known** is said as that: the server has just started, the engine was never heard,
  fell silent, or is an older one, the server cannot be reached, a source is silent, older
  records are still being read. What stood last is then shown as the past.
- **A sign that ends** is marked on an open page by the engine's clock, also without the server.
- **The number at the link** on the other pages is only shown while it is current.

## Gate results

| Check | Result | Command |
| --- | --- | --- |
| Every sign has a text of its own; limits in bytes; detectors that are off, learn or wait; whose an address was; what is a doubt, also with `deploy/engine/engine.toml` as it is shipped | pass | `cargo test -p hushwatch-engine --lib attention` |
| Order; since when, also over a restart and for a level that fell meanwhile; limits; what was lost, over midnight and a restart; no guest and no secret | pass | `cargo test -p hushwatch-engine --test reflex` |
| From an event to the page; a source that was never heard; a second device at the address; a sign that ends; a deleted device; index and engine started again; engine stopped; reflex off; an index that refuses the path | pass | `cargo test -p hushwatch-engine --test attention` |
| A deaf sensor with `deploy/engine/engine.toml` as it is shipped: both tools or one, packets again, a tool or the engine started again; calm in a quiet home | pass | `cargo test -p hushwatch-engine --test attention a_sensor` |
| How the tools count, and what is old or missing | pass | `cargo test -p hushwatch-engine --lib watch` |
| Whose an address was at a time that is over, also if a device had more than are kept | pass | `cargo test -p tw-device --test kind` |
| Who may see it and report; other sites; age; whole or not at all; nothing in a file | pass | `cargo test -p hushwatch-index-server --test attention` |
| The page in a real browser, with the real programs, in every state, with hostile texts raw in every field, by keyboard, at 360 pixels, contrast in light and dark, with an address that went to another device, a slow server, one that hangs, clocks that differ and a computer that sleeps, and together with the programs from before it | pass, 115 checks each in Chromium, Firefox and WebKit | `OLD=FOLDER UI_BROWSER=chromium lab/index/attention.sh`, also `firefox`, `webkit` (Playwright 1.66.0) |
| The page of devices as before | pass, 77 checks each in Chromium, Firefox and WebKit | `UI_BROWSER=chromium lab/index/devices.sh`, also `firefox`, `webkit` |
| The search page as before | pass, 30 checks in Chromium, against the program of this branch, and not the image that `ui.sh` starts | `node lab/index/ui.mjs` |
| Time under the lock that events wait for, with all 4000 places taken: 1.8 ms in the middle, 3.9 ms at most, every 5 seconds | measured, `runs/r440-vm/2026-12-28-attention-lock.json` | `cargo run --release -p hushwatch-engine --example attention -- MACHINE` |

The tests can fail: 14 changes that break the code on purpose, one at a time, were each caught
by the test meant for it, and a new sign in `tw-reflex` stopped the build. The browser found a
mistake with two causes: for some seconds after the engine was stopped, the page said that it
was running. Both are repaired.

An independent review found that the page was calm while sensors were never heard, named the
wrong device after an address had gone to another, and stayed empty with a slow server, among
others. The browser test of that time, run against the programs from before the repairs, fails
35 of its checks. Nine more changes that take one repair of the engine away were each caught.
A second review found the page calm with a sensor that ran and heard nothing, among others. Of
the 115 checks of today, 10 fail against the programs from before that repair.

## Limits

- "Could be made up" is what reflex knows: whether a sign may vote. It is said of every sign
  without a vote, also of some that would be hard to make up.
- The shortest time a sign stands is 10 minutes, so the tests of a sign that ends change the
  times in `reflex.json` between two runs of the engine.
- A device that is new may be without its name for up to a minute, until the engine hands over
  the record of devices. The page says so.
- Whose an address was is known only as far as the record of devices keeps it: a period for each
  address, up to a day longer than it was in use, 16 for each kind of address, and nothing of a
  deleted device. Between two sightings that are less than a week apart it is taken to be the
  same device's, unless another one was seen with it. A sign that begins over 5 seconds before
  its device was first seen has no known owner.
- A stranger's IPv6 address is in the record with the hardware address of the router, and looks
  like one of the home that is not under `internal`. So no device is ever named in the title
  for an address outside. With guests named, the record says nothing about these at all, nor
  about any IPv6 address if no IPv6 network of the guests is named.
- A device that had more than 16 IPv6 addresses may have had another one, and that is not said:
  a wrong device can be named then. The same holds for a device that seems to pass on traffic,
  also if it only takes many addresses that nobody gave it. Otherwise a home with several
  networks behind one gateway would have no name in any title. What made way before this
  change is not known.
- No records of connections any more, from an input that gave some before, is not noticed as long
  as the statistics show packets. There is no setting that says how long that may last. A mirror
  that copies only a part of the traffic is not noticed either.
- Only the last word of an input counts. Several Zeek processes that write into one `stats.log`,
  as in a cluster, would be told as deaf whenever the last one had no packets. `deploy/sensor`
  runs one.
- On a network with no packet at all for 8 seconds, Suricata counts as deaf until the next one.
- A Suricata without `stats` in its `eve-log` is always a doubt.
- A source that is overdue is told at once, but one that falls silent while the engine runs
  only once its limit is over: 5 minutes for Suricata, 15 for Zeek, 6 hours for Wazuh.
- Texts from before this change ("logged in at decoy") stay in `reflex.json` until their sign
  has ended, and in reports that are stored.
- Which detectors are on and learn is up to a minute old.
- A page in a hidden tab does not ask, and looks again when it is shown.
- Not tried: a real screen reader, a real telephone, a real home.
