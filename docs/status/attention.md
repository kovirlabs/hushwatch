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
  of reflex (places, lost votes, hosts without a place) are told as well.
- **In the index**: in memory only. Names of devices are not in what the engine sends; the index
  takes them from the record of devices when somebody asks, so a deleted device loses its name at
  once.
- **What is not known** is said as that: the server has just started, the engine was never heard,
  fell silent, or is an older one, the server cannot be reached, a source is silent, older
  records are still being read. What stood last is then shown as the past.
- **A sign that ends** is marked on an open page by the engine's clock, also without the server.
- **The number at the link** on the other pages is only shown while it is current.

## Gate results

| Check | Result | Command |
| --- | --- | --- |
| Every sign has a text of its own; limits in bytes; detectors that are off, learn or wait | pass | `cargo test -p hushwatch-engine --lib attention` |
| Order; since when, also over a restart and for a level that fell meanwhile; limits; no guest and no secret | pass | `cargo test -p hushwatch-engine --test reflex` |
| From an event to the page; a sign that ends; a deleted device; index and engine started again; engine stopped; reflex off; an index that refuses the path | pass | `cargo test -p hushwatch-engine --test attention` |
| Who may see it and report; other sites; age; whole or not at all; nothing in a file | pass | `cargo test -p hushwatch-index-server --test attention` |
| The page in a real browser, with the real programs, in every state, with hostile texts raw in every field, by keyboard, at 360 pixels, contrast in light and dark, and together with the programs from before it | pass, 75 checks each in Chromium, Firefox and WebKit | `OLD=FOLDER UI_BROWSER=chromium lab/index/attention.sh`, also `firefox`, `webkit` (Playwright 1.66.0) |
| The page of devices as before | pass, 77 checks in Chromium | `lab/index/devices.sh` |
| The search page as before | pass, 30 checks in Chromium, against the program of this branch and not the image that `ui.sh` starts | `node lab/index/ui.mjs` |
| Time under the lock that events wait for, with all 4000 places taken: 1.7 ms in the middle, 2.1 ms at most, every 5 seconds | measured, `runs/r440-vm/2026-12-27-attention-lock.json` | `cargo run --release -p hushwatch-engine --example attention -- MACHINE` |

The tests can fail: 14 changes that break the code on purpose, one at a time, were each caught
by the test meant for it, and a new sign in `tw-reflex` stopped the build. The browser found a
mistake with two causes: for some seconds after the engine was stopped, the page said that it
was running. Both are repaired.

## Limits

- "Could be made up" is what reflex knows: whether a sign may vote. It is said of every sign
  without a vote, also of some that would be hard to make up.
- The shortest time a sign stands is 10 minutes, so the tests of a sign that ends change the
  times in `reflex.json` between two runs of the engine.
- A device that is new may be without its name for up to a minute, until the engine hands over
  the record of devices. The page says so.
- Which detectors are on and learn is up to a minute old.
- A page in a hidden tab does not ask, and looks again when it is shown.
- Not tried: a real screen reader, a real telephone, a real home.
