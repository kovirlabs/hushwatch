# A scorecard for tests of the own network
Machine: PowerEdge R440 (VM with 24 processors, Ubuntu, kernel 7.0.0-48, rustc 1.95.0)   Date: 2026-12-27

## Built

- `deploy/red/red-step.sh`, for the computer the owner tests from: runs the command it is given and
  writes down label, kind, addresses, start, end and exit code. Never the command or its output. It
  also compares the two clocks. The journal is plain text and can be written by hand.
- The crate `hushwatch-scorecard`, a program of its own with two commands. `watch` writes down, while the
  test runs, whether the engine and its sources work and when each report appears. `table` holds
  the journal against the stored reports and writes a text and a JSON file with mode 0600.
- `deploy/scorecard.sh` and the service `scorecard` in `deploy/compose.yml`, which runs only when called.
- The guide is `deploy/red/README.md`.

It only searches, as a user that may only read. The engine was not changed and does not know of it.

**Why there is a watch.** The index holds one status of the engine, which is overwritten every 30
seconds, and no report says when it was stored: `@timestamp` is the time of the event, by the
clock of what saw it. After the test nothing in the index could show that the engine or a sensor was
working during a step. So without a record of the watch, "missed" is never said.

**Results.** Besides caught, missed and not known there are three that are neither: *covered by
an earlier report* (the same source is not reported again for 600 s, some things only once),
*caught, or another step* (steps that overlap) and *still learning*. They are counted apart.

**"Missed" needs all of this:** clocks compared, or the difference stated; a status before the step and
one after the time a report may take; no gap over 120 s and no restart between them; nothing
unread, waiting or lost; the needed source heard, with new lines after the step; packets seen
and at most 5 percent lost; every report that came at that time still in the index.

## Gate results

| Check | Result | Command |
| --- | --- | --- |
| With the real engine and the real index over TLS: a scan is caught; one below the limits is missed; a second one is covered; one of another target within the quiet time is not known; two that overlap share their report; a scan by another computer is not counted; a report without a step is listed | pass | `cargo test -p hushwatch-scorecard --test whole` |
| The same with the red node's clock two hours ahead and two hours behind, compared. Not compared: nothing is missed | pass | the same |
| Engine stopped during the step: not known, and what it read later is caught, with the true delay | pass | the same |
| Index gone, wrong certificate authority: not known | pass | the same |
| Reports of the real rules for host scan, port scan, both kinds of login attempts, a decoy and a first contact fit their kind and no other | pass | `cargo test -p hushwatch-scorecard --test kinds` |
| The script: no command line or output in the journal; exit code; Ctrl-C; killed; forged lines in a label | pass | `cargo test -p hushwatch-scorecard --test script` |
| Journal with bad lines, control characters, a future step, an end before the start, 5 MB | pass | `cargo test -p hushwatch-scorecard` |
| The whole workspace: 1164 passed, 0 failed, 1 ignored | pass | `cargo test --workspace --locked --no-fail-fast` |

17 changes that break the code on purpose were tried one by one. The tests noticed 16. For the last one,
a report about an account whose evidence is missing, a test was added, which notices it.

The container was built and started through `scorecard.sh` in a compose project of its own, without
an index: it wrote its files with mode 0600 for the user who called it.

## Limits

- **Not tried on a real test, a real network or the running installation.** Nor were `watch` and `table`
  tried from the container against an index; only the program outside of one was.
- What the sensor sees is not stored. For a missed step it cannot be said whether the sensor saw it;
  only alerts of Wazuh are looked up.
- The decoys of `deploy/decoys` send their alerts themselves, and those are not in the index. Contacts with
  listed addresses are not compared with anything yet.
- `watch` learns when a report was stored only to within its pace (10 s) and the time of a search.
- It does not read the settings of the engine: a changed `quiet_secs` has to be given.
- A restart shorter than 120 s shows only by counters that go down. If the engine had run for a short time
  before, they may not. It then has read everything all the same, as the files wait for it.
- What is only reported when new, and what takes days, is never called missed.
- Which reports fit which kind is a table in `src/kinds.rs`, and has to follow the rules of the engine.
- A report that a signature joined with another finding was not made in a test here.
- The files are private (mode 0600) on Linux and macOS only. Building for aarch64 and Windows was not
  tried: this machine has no C compiler for them.

## Requests for other repos

None.
