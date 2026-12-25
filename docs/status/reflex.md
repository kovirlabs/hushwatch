# Reflex: a fast score for each host
Machine: PowerEdge R440 (VM with 24 processors, Ubuntu, kernel 7.0.0-48, rustc 1.95.0)   Date: 2026-12-25

## Built

`tw-reflex`, a crate without dependencies that nothing calls yet. It takes no action.

- Baselines and a two-sided CUSUM for each feature of a host, charge that drains,
  and the levels Quiet, Watch and Act.
- `Evidence`, which cannot be made without its basis: what could have been forged
  leads to Watch at most.
- `Now` for the clock, apart from the times in events.
- `Pending`, a limited table that matches first packets with finished connections.

How to use it is in `crates/tw-reflex/README.md`.

## Gate results

check | result | command that produced it
--- | --- | ---
No sequence of events that can be forged leads to Act: 300 random ones of 3,000 steps, with absurd times and charges, a clock that jumps, floods in a feature that anybody can fill | pass | `cargo test -p tw-reflex --test forged no_forged`
An attack with and without forged events in between, 600 random ones of 800 steps: the level is never lower, and Act is there at the same steps | pass | same, `forged_events_never`
The same for Act alone, also with a clock that is put back, a flooded table of guesses and more traffic of the kind anybody can make: 400 random ones | pass | same, `act_is_the_same`
Forged first packets do not make a real connection count less: 5,000 random ones | pass | same, `forged_guesses`
An hour and more of forged touches changes nothing about what a baseline learns | pass | same, `forged_touches`
An event a day ahead, or at the end of time, neither drains nor blocks; late events; a sensor a day behind; a clock put back or leaping ahead | pass | `cargo test -p tw-reflex --test clock`
Noise for a day never leads to Act (50 seeds), a burst does within a minute, slow drift and silence lead to Watch | pass | `cargo test -p tw-reflex --test behaviour`
21 faults put in on purpose, one at a time | 18 noticed at first; tests were added for two. The last, a cap that may lower charge by a rounding error, is not noticed | by hand
fmt, clippy, all tests | pass, 531 tests. In a first run on the busy machine two tests of `hushwatch-engine` (`delivery`) that wait 60 s for the program did not get there in time; they passed alone and in the full run after it | `cargo fmt --all --check`; `cargo clippy --workspace --all-targets -- -D warnings`; `HUSHWATCH_SKIP_LIVE=1 cargo test --workspace`
Type check for ARM64 | pass | `cargo check -p tw-reflex --all-targets --target aarch64-unknown-linux-gnu`

## Limits

- Where the promises about forged evidence end is listed in the README: exchanges
  seen only on a mirror port, addresses that were taken over, features made of
  traffic that anybody can send.
- Nothing was tried on real traffic, and nothing was run on ARM64 or Windows.
- No speed, memory or rate of false alarms was measured.

## Requests for other repos

None.
