# What the engine knows after it was stopped

Machine: PowerEdge R440 (VM with 24 processors, Ubuntu, kernel 7.0.0-48, rustc 1.95.0)   Date: 2026-12-24

Two gaps that T3 and D7a had left open: alert files between two rotations were
skipped, and a report made again after a restart could replace a stronger one.

## Built

- `hushwatch-engine`, `days.rs`: the files a Wazuh manager keeps its alerts in,
  by their names, in order, plain or gzip.
- `tail.rs`: for inputs of the format `wazuh-alerts`, reads what was missed
  before going on with `alerts.json`. What cannot be read is counted
  (`files_not_read`) and named in the log. Setting `catch_up_days`, 31.
- `keep.rs`: before a detection is written, the index is asked what it has under
  the same id, and the stronger of the two is kept, or both are put together.
- `catalogue.rs`: only the times in the alerts say which report a message is in.
- New dependency: `flate2` with `miniz_oxide` (MIT or Apache-2.0; Rust only),
  and with it `adler2` and `simd-adler32` (0BSD, MIT, Apache-2.0).

## What a manager does (seen with 4.14.10, generated messages, no network)

- `alerts.json` is a hard link to `2026/Dec/ossec-alerts-24.json`. If that grows
  over `max_output_size`, `-24-001.json` follows, and so on.
- Within 16 seconds after midnight the file of the day before was compressed and
  the plain one deleted. `alerts.json` stayed a link to the deleted one until
  the next alert came.
- The new file got the inode number of the deleted one.
- So an engine that is stopped only over midnight already finds its file
  compressed. Without reading gzip it would lose the rest of that day.
- The other inputs do not rotate: flowlanes appends to one file, and
  hushwatch-feed follows the sensor's rotation itself and writes one file each.

## Gate results

check | pass/fail | command
--- | --- | ---
**Before**: of eight canaries in the files of five days the engine reported the first and the last | gap shown | `cargo test -p hushwatch-engine --test restart files_between` on `698be3d`
**Before**: ten signatures, high, became one signature, medium, after `kill -9`; a new worse hit replaced ten names | gap shown | the same, `kill_`, without `keep.rs`
Eight canaries over five days: rest of a compressed file, three parts of one day, a day without a file, files with other names, a link: all in order, each dated on its day | pass | `cargo test -p hushwatch-engine --test restart files_between`
Killed over and over in nine days while files rotate and are compressed: every canary and new message once | pass | `cargo test -p hushwatch-engine --test restart killed_over`
Four days of backlog: a live signature is reported first; slow sign-ins over days are no spraying; old spraying carries its own time; no `late_events`, `table_full` or silent source | pass | `cargo test -p hushwatch-engine --test restart a_backlog`
A report made again after `kill -9` is no weaker: signatures, a worse hit after it, a window rule | pass | `cargo test -p hushwatch-engine --test restart -- kill_ forgotten`
An index whose answer makes no sense holds up nothing | pass | `cargo test -p hushwatch-engine --test restart an_index`
A line of a day has the same number from every place and with every remembered number; places from before this step; cut, spoiled and false gzip files, links, folders; files that are too old; absurd state; the clock put back; a long way into a compressed file goes in pieces | pass | `cargo test -p hushwatch-engine --lib tail`
Putting reports together: nothing shrinks, it does not grow without end, odd reports and answers | pass | `cargo test -p hushwatch-engine --lib keep`
The same reports whether alerts are read one by one or all at once | pass (failed before) | `cargo test -p hushwatch-engine --test catalogue a_report_covers`
Names that `serde_json` can give a meaning, in alerts: read as any other name, no canary hidden, strings in strings add no depth | pass (all failed while `raw_value` was on) | `cargo test -p tw-ingest --test names`
The same in documents: stored and returned as they were sent | pass (12 of 24 failed while it was on) | `cargo test -p hushwatch-index-server --test api no_name`
hushwatch-index finds what was written just before | pass | `cargo test -p hushwatch-index-server --test api what_was`
Everything: 384 passed, 1 ignored (`make_the_old_index`, which made test data once), with the checks against live Zeek, Suricata and Docker left out | pass | `HUSHWATCH_SKIP_LIVE=1 cargo test --workspace`
Format, lints | pass | `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`
ARM64 | pass | `CC_aarch64_unknown_linux_gnu=gcc cargo check --workspace --all-targets --target aarch64-unknown-linux-gnu`
Windows | not run: no such target installed here |

## Decisions

- **Which files**: only names of exactly the manager's form, two folders deep.
  Links are not followed. Nothing in the text of a line is used.
- **Order**: day and part from the name. Not the time of change, which a copy
  loses.
- **Line numbers**: in these files a number is made of the day and the place of
  the line in the file. So a line has the same number whatever was read before
  it, and a later file always has higher ones. Numbers from before this step are
  lower than all of these, so nothing is taken for seen by mistake.
- **"Now" for old lines** is at most two days after the day of their file. Without
  it the catalogue would refuse alerts more than seven days old and date them
  today.
- **`catch_up_days` = 31**, because the manager compresses and keeps files for as
  long as it is told to. 0 only counts.
- **The first start** reads only the current file, as before.
- **Gzip is read as a stream**: 256 KiB at a time, 4 MiB when skipping, at most
  64 GiB of one file.
- **Not weaker, three ways compared.** (1) Save what was told in a file of the
  engine: it can be older than the index after a crash, needs the worst hit, the
  summary and the evidence too, and covers signatures only. (2) Save every
  report in a file before it is sent: safe only if all of them are kept there.
  (3) Ask the index before writing. Chosen: no new state, no moment at which a
  crash does harm, works when the state folder was deleted, and covers all
  rules. It costs one more request for each batch of detections.
- **Which is stronger**: confidence, the count, and `weight`, a new field in
  which a rule puts what else must not shrink. If neither is stronger, the
  highest of each is kept, the new one's summary, and the old summary under
  `earlier`. Names and evidence are filled up to 20, evidence to 64 KiB.
- **If the index is away, the report waits**, as before. If it answers, but not
  usefully, the report is written and counted (`detections_not_compared`):
  losing one is worse than weakening one.
- **Other detections**: window rules had the same weakness (16 accounts became 8)
  and so had the catalogue's for a moment after a crash. Both are covered.
- **`serde_json` without `raw_value`.** An earlier commit of this branch turned it
  on to copy evidence as text. Cargo then turns it on for all crates, and an
  object whose first name is `$serde_json::private::RawValue` is read
  differently: with a number or text that is no JSON the whole line was refused,
  so a canary could be hidden; the index refused such documents, or stored what
  the string held; and one line of less than 1 MiB with strings in strings
  overflowed the stack and ended the program. It is off again, and evidence is an
  ordinary value: `tw_rules::keep` has limited it to 16 levels.
  `cargo tree -e features -i serde_json --workspace --all-features --target all`
  shows `alloc`, `default`, `indexmap`, `preserve_order` and `std`, and neither
  `raw_value` nor `arbitrary_precision` from any dependency. The tests fail if
  that changes. For a feature that only a dependency of another crate turns on,
  they must be run for the whole workspace.
- **Found on the way**: the catalogue let a report go on beyond its hour while it
  was not stored. After a crash the same alerts made other reports, and a
  message was named twice. Now a report ends with its hour, and up to 24 wait
  for each source; beyond that the last one goes on.

## What it handles badly

- An engine that is killed in the first 15 minutes after its very first start
  (`replay_secs`) has no recorded place. The next start is a first one again and
  reads only the current file; if that changed in between, the rest of the one
  before is not read, **and that is not counted**.
- Counts from before and after a restart are not added up: the higher one stays.
- A report found again on a later day goes to another daily index if its events
  are more than a day old. It is then there twice, and the two are not compared.
- If the manager's clock is put back by days, files with later names that were
  read already are read again when the clock passes them.
- If it is not known which day `alerts.json` is, because it is neither a link to
  nor a copy of a day's file, the files after the last one are only counted.
- A file that cannot be read is given up at once, and not tried again before the
  next start.
- Files the manager deleted before the engine saw them are not counted: only
  that the place was lost, if it was in one of them.
- `alerts.json` itself must exist; without it nothing is caught up.
- After a long stop the reports of old days arrive as fast as they are read, and
  their day in the index is that of today.
- With 20 names in a report, one that is new after a restart is not named.

## Corrections to the spec

- None. The list of T3, the limits of D7a and `deploy/README.md` are corrected.

## Open questions for Evan

- Is 31 days right for `catch_up_days`?
- Should the first start read the days before it too, for the catalogue to learn
  from? Now it does not.

## Requests for other repos

- None.
