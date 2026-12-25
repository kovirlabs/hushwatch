# Reflex: a fast score for each host
Machine: PowerEdge R440 (VM with 24 processors, Ubuntu, kernel 7.0.0-48, rustc 1.95.0)   Date: 2026-12-25

## Built

`tw-reflex`, a crate without dependencies that nothing calls yet. It takes no action.

- Watch comes from anything: evidence, and samples that stand out from a host's own
  baselines or drift (two-sided CUSUM), add charge that drains.
- Act takes votes from two different channels (decoy, signature, log) within 24
  hours, or a login at a decoy with a planted account name. It ends when that is no
  longer so. A `Transition` says which votes stand.
- Samples, and whatever could be forged, have no vote: the part that decides takes a
  type that they cannot make.
- `Now` for the clock, apart from the times in events.
- `Pending`, a limited table that matches first packets with finished connections.

How to use it is in `crates/tw-reflex/README.md`.

## Gate results

check | result | command that produced it
--- | --- | ---
Votes: any number of events of one channel never reach Act (100,000 each); each pair does, also ten hours apart; a planted login does alone; votes lapse, and Act ends once | pass | `cargo test -p tw-reflex --test votes`
Act is what the rule says, compared with the rule written down the slow way: 500 random histories with any samples, other evidence, wrong times, repeated and late events in between | pass | same, `act_is_what`
The same events in any order and twice: 500 random ones, the same votes at every moment | pass | same, `order_and`
Any samples in any order (also no numbers, bursts, silence) with any forged events between them never reach Act: 300 random histories of 4,000 steps, with a clock that jumps | pass | `cargo test -p tw-reflex --test forged no_samples`
Votes lead to Act at the same moments with any samples and forged events, with samples of zero, and with no tick at all: 600 random histories | pass | same, `proof_leads`
An attack with and without forged events in between: the level is never lower, and Act is there at the same steps | pass | same, `forged_events_never`, `act_is_the_same`
Forged first packets do not make a real connection count less; an hour of forged touches changes nothing about what a baseline learns | pass | same, `forged_guesses`, `forged_touches`
An event a day ahead, or at the end of time; late events; a sensor a day behind; a clock put back or leaping ahead | pass | `cargo test -p tw-reflex --test clock`
Noise for a day never leads to Act, a burst is at Watch within a minute and stays there for the hour (50 seeds each); slow drift and silence lead to Watch | pass | `cargo test -p tw-reflex --test behaviour`
Back after a silence of 1 hour to 3 days: Watch, and quiet again after a day (20 seeds) | pass | `cargo test -p tw-reflex --test silence`
37 faults put in on purpose, one at a time (19 before the votes were added, 18 in the votes) | all noticed | by hand
fmt, clippy, all tests, with main as of this date merged in | pass, 610 tests, 1 ignored as before | `cargo fmt --all --check`; `cargo clippy --workspace --all-targets -- -D warnings`; `HUSHWATCH_SKIP_LIVE=1 cargo test --workspace`
Type check for ARM64 | pass | `cargo check -p tw-reflex --all-targets --target aarch64-unknown-linux-gnu`

## Limits

What an attacker can still do:

- **Stay at Watch by leaving only one kind of evidence**, for example passwords tried
  for days that only logs show, or two kinds more than 24 hours apart.
- **Make up a planted login, or a vote, in another's name:** from a decoy that was taken
  over, or by taking over an address on the local network. That brings an innocent
  host to Act.
- **Forge both sides of an exchange** that is seen only on a mirror port. The crate cannot
  tell. Which events may vote is decided by whoever calls it.
- **Hide from Watch by samples, if he controls the traffic of a host:** raise it a little
  every day; keep it up until it is usual; let it go up and down for six hours, after
  which a burst of a minute to the same height is not noticed, but one of an hour
  is; stay within about three spreads of the usual; act in the first 10 minutes of
  a new host, or while it is at Watch anyway. Events are not affected.
- Bring any host to Watch and keep it there, with forged events.

And in general:

- What lasts becomes usual: with generated noise, Watch came and went for 10 to 18 hours
  after a change. After 5 hours of silence or more, coming back was at Watch on and
  off for 8 to 15 hours, so for a host that is off every night it says little.
- The limits for a vote (2 for each channel) and the 24 hours are first values. For
  decoys it is what `deploy/decoys` gives a service that was used; for the other
  two there is nothing yet to go by.
- Nothing was tried on real traffic, and nothing was run on ARM64 or Windows.
- No speed, memory or rate of false alarms was measured.

## Requests for other repos

None.
