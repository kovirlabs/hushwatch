# A scorecard for tests of the own network
Machine: PowerEdge R440 (VM with 24 processors, Ubuntu, kernel 7.0.0-48, rustc 1.95.0)   Date: 2026-12-27

## Built

- `deploy/red/red-step.sh`, for the computer the owner tests from: runs the command it is given and
  writes down label, kind, addresses, start, end and exit code. Never the command or its output. It
  also compares the two clocks. The journal is plain text and can be written by hand.
  The command is run as a program, with the caller's `umask` and `LC_ALL`. Addresses, targets and expected reports are
  checked before that, by the same rules as in the program that reads the journal.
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

**Results.** Besides caught, missed and not known there are four that are neither: *reported, target
unclear* (the journal has a name and the report an address, or a report about a decoy or logins shows another address, only a name, or none), *covered by
an earlier report* (the same source is not reported again for 600 s, some things only once),
*caught, or another step* (steps that overlap) and *still learning*. They are counted apart.

**"Caught" needs a proof, too.** The report has to show that the red node did it (for `signature` and `list_hit` alone:
or was the other end of it), a time that fits, and the target, if the step has one and such a report can name it.
What it leaves open makes the step "not known", with the reason. An alert above 4 KiB is stored only as its
start, without addresses, so a signature with such an alert shows nothing. `tests/rules.rs` has a decision for each report
that is known here, with its evidence whole, cut and missing, about another computer, and with the red node only as the target.

**"Missed" is the exception, and needs all of this:**

- clocks compared, or the difference stated;
- a status before the step and one after the time a report may take, no gap over 120 s, and no
  counter that fell (that is a restart);
- nothing unread, waiting, lost, damaged, or dated in the future; no rule that had to forget somebody;
- a command that was started and not broken off, by its exit code;
- each source that counts for the step gave new lines during it, never paused for more than 120 s around it,
  and gave more afterwards; packets seen and at most 5 percent lost;
- every report that came at that time still in the index, and each of them placed: about somebody else,
  of another kind, or about another target. One of an unknown rule, without a source or with a date
  that does not fit leaves it open;
- whatever was held back is explained by reports about others;
- nothing left out by `ignore_sources`, unless it was given which addresses those are;
- more than flow records, if the target may be in the red node's subnet;
- for a decoy, a report that shows that very decoy touched by another computer during the step;
- the record of devices was read;
- no expected report that is unknown, depends on what was learned, or on what is on a list.

Reports about devices name a hardware address. It is matched with the journal (`mac`), or with the record
of devices, if exactly one device had the address during the step. One with an address that is in neither counts as
somebody else's only if the record shows that device with another address at that time.

**Lists.** `list_hit`, `list_hits` and `list_trouble` are the names in the change that adds lists of known bad addresses to
the engine. They are known here already. An engine without them shows no `lists` in its status, which counts as switched off.

## Gate results

| Check | Result | Command |
| --- | --- | --- |
| With the real engine and the real index over TLS: a scan is caught; one below the limits is missed; a second one is covered; one of another target within the quiet time is not known; two that overlap share their report; a scan by another computer is not counted; a report without a step is listed | pass | `cargo test -p hushwatch-scorecard --test whole` |
| The same with the red node's clock two hours ahead and two hours behind, compared. Not compared: nothing is missed | pass | the same |
| Engine stopped during the step: not known, and what it read later is caught, with the true delay | pass | the same |
| Index gone, wrong certificate authority: not known | pass | the same |
| Reports of the real rules for host scan, port scan, both kinds of login attempts, a decoy and a first contact fit their kind and no other | pass | `cargo test -p hushwatch-scorecard --test kinds` |
| All 55 reports that are known here, each with a decision, and two of them also in the form for a group of devices; one without fails the test. 16 of these 57 are made by the real rules, the others written in the form of the engine | pass | `cargo test -p hushwatch-scorecard --test rules` |
| Of real reports: an alert of 6000 characters is not known in both directions; a sweep by another computer with an alert to the red node is missed, and the red node's own large one caught | pass | the same |
| Each piece of the proof taken away or put in doubt, 33 tests with made-up records: nothing is missed; with all pieces it is | pass | `cargo test -p hushwatch-scorecard --test proof` |
| A real report of a new device is matched by hardware address, and not if two devices had the address; one piece of a grown report has to fit in time and target | pass | `cargo test -p hushwatch-scorecard --test kinds` |
| The script: no command line or output in the journal; exit code; Ctrl-C; killed; forged lines in a label; words of the shell and functions of the script are not run; addresses looked at first; under dash and bash | pass | `cargo test -p hushwatch-scorecard --test script` |
| One list of 150 good and bad addresses, targets and names: the script (dash and bash) and the program take and refuse the same, and what is refused runs nothing and writes nothing | pass | the same |
| Journal with bad lines, control characters, a future step, an end before the start, 5 MB | pass | `cargo test -p hushwatch-scorecard` |
| `admin` and `owner` are refused; a folder that git does not ignore is refused | pass | `cargo test -p hushwatch-scorecard --test whole` |
| The crate at the commit that brought in this line: 14 unit tests, 4 `kinds`, 33 `proof`, 13 `rules`, 8 `script`, 3 `whole` | pass | `cargo test -p hushwatch-scorecard` |
| The whole workspace, last run on commit 2adb114, so before the latest changes to this crate | see the pull request | `cargo test --workspace --locked --no-fail-fast` |

Changes that break the code on purpose were tried one by one, 17 in the first version and 22 in the proof
and the access checks. Six were not noticed at first. For five of them tests were added, which notice them. The
last one only changes which of two reasons is given for "not known".
In the third round there were 27, of which 4 were not noticed. They got a test each, and were noticed then.
In the fourth there were 15; 3 were not noticed at first, and are now.
In the fifth there were 22; 8 were not noticed at first, and are now. In the sixth there were 6, all noticed.

The container was built and started through `scorecard.sh` in a compose project of its own, without
an index: it wrote its files with mode 0600 for the user who called it.

## Limits

- **Not tried on a real test, a real network or the running installation.** Nor were `watch` and `table`
  tried from the container against an index; only the program outside of one was.
- What the sensor sees is not stored. For a missed step it cannot be said whether the sensor saw it;
  only alerts of Wazuh are looked up.
- The decoys of `deploy/decoys` send their alerts themselves, and those are not in the index. A step with a decoy is
  "not known" unless a report names that decoy by the address in the journal.
- With the engine that has lists only one run was made by hand, on commit 9fa3f87 of that change: a contact with a listed
  address was caught. No test here repeats that, as this branch does not have that engine; the tests use the form of its reports.
- The status counts lines, and does not tell the time of a source's newest event. A source that hands in
  old events after a break looks as if it were working. Nor does it show one file of a sensor that stands
  still while another goes on.
- That the sensor sees traffic inside of a subnet is not checked. Only if there are nothing but flow records is such
  a step left open. The size of the subnets is not known: IPv4 addresses with the same first 16 bits, and IPv6
  addresses with the same first 48, count as near.
- An address of the red node that neither the journal nor the record of devices has makes its reports look like those
  of another computer.
- On a quiet network, and with sources that speak rarely, most steps without a report are "not known". One time of 30
  seconds that holds the step, without a new line of one source, is enough for that. It was left so: nothing
  in the status tells a quiet source from a dead one.
- An exit code above 128, 126 or 127 can also come from the program itself. Then the step is "not known" without need.
- `watch` learns when a report was stored only to within its pace (10 s) and the time of a search.
- It does not read the settings of the engine: a changed `quiet_secs` and what is in `ignore_sources` have to be given.
- A restart shows only by a gap or by counters that fall. If the engine had run for a short time
  before, they may not. It then has read everything all the same, as the files wait for it, but has
  forgotten what it had reported.
- If a sensor's clock is wrong by chance so that a report fits another step, it is shown as caught there.
- What is only reported when new or depends on what was learned, and what takes days, is never called missed.
- Which reports fit which kind is a table in `src/kinds.rs`, and has to follow the rules of the engine. A rule that
  is missing there is called unknown, and never missed.
- A target wider than /96 in IPv6, such as `::/0`, matches no IPv4 report, and the step can be wrongly called missed: use
  `0.0.0.0/0` or the IPv4 network.
- Reports about decoys and logins often have no address of the target, or an inner one. Then the step is "reported,
  target unclear", and the reader has to compare. The program cannot tell an inner address of the target from another computer.
- A host scan shows 20 of the computers it reached, and one joined with a signature three. If none of them is a
  target, the step is "not known", also when it was about others.
- Which account was tried from many computers is joined with a signature without saying from which: that report is always
  "not known". The one without the signature is stored as well, and counts.
- The files are private (mode 0600) on Linux and macOS only. Building for aarch64 and Windows was not
  tried: this machine has no C compiler for them.

## Requests for other repos

None.
