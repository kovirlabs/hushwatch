# Device profiles: what a kind of device should do and never does
Machine: PowerEdge R440 (VM with 24 processors, Ubuntu, kernel 7.0.0-48, rustc 1.95.0)   Date: 2026-12-25

## Built

`tw-profile`, a library and a checker that nothing calls yet. Rules in TOML files say what a
kind of device never does; each is held against one connection, or one finding of another
detector. What does not fit is a notice, which has no place for a vote, an action or a limit
of something else. How it works and how to write a profile: `crates/tw-profile/README.md`.

- **Twelve kinds**: plug or bulb, camera, television or streaming stick, speaker, printer, thermostat;
  switch or access point, NAS, hypervisor, management port, camera recorder, UPS. 67 rules:
  40 `never` and 27 `may`, with 356 samples. No `should`, because there is no amount that anybody has given.
- **Layers**: kind, maker, model, and the owner's file, which alone can loosen and always wins. No
  profile for a maker or a model is shipped yet; the layers are tested with made-up ones.
- **Sources**: every `never` follows from the job of the device. 16 of the `may` rules name a maker's
  document, read on 2026-12-25, for something that a device of that kind can do. No recorded behaviour was
  used, by us or by others.
- **Names of rules** are listed in `profiles/names.toml` and never used again.
- **Checker**: `tw-profile check`, `own FILE` for the owner's file, `list`.

## Gate results

check | result | command that produced it
--- | --- | ---
Shipped rules: 0 problems in 12 files | pass: 67 rules, 356 samples, each read as a Zeek and as a Suricata record; every rule is hit by its own samples and no others | `cargo run -p tw-profile -- check crates/tw-profile/profiles`
Layers, roles, the owner's file, renamed and removed rules | pass, 9 tests | `cargo test -p tw-profile --test layers`
Refusals, files made to do harm, text for the terminal | pass, 12 tests | `cargo test -p tw-profile --test refused`
Forged, incomplete and turned connections, UDP, IPv4 in IPv6, several names | pass, 10 tests; none gives a full notice | `cargo test -p tw-profile --test contacts`
An ordinary week, two seeds each | pass: **0 notices** in 14,278 and 14,281 events of a home, and 41,218 and 41,236 of an office | `cargo test -p tw-profile --test ordinary -- --nocapture`
The same weeks, in which 13 devices do what they never do, and a plug searches the network | pass, each of them is noticed and nobody else | the same
Injected faults, one at a time | 75 of 75 noticed. The first run missed one, the limit on rules in a file; a test was added | a script that is not in this repo
Time for one event with 1,000 devices | median 1,144 ns, fastest 1,094, slowest 1,674, with other work on the machine (load 20.64) | `cargo run --release -p tw-profile --example cost -- r440-vm`; `runs/r440-vm/2026-12-25-profiles-cost.json`
All tests of the workspace | pass, 879 tests in 86 programs | `cargo test --workspace`, the programs side by side
Types for ARM64 | pass, not run there | `cargo check -p tw-profile --all-targets --target aarch64-unknown-linux-gnu`

## What the engine has to do to use it

1. At the start, `Profiles::shipped(owner's file, settings)`. Show `warnings` to the owner. If it
   fails, say so and go on without notices from profiles; never load it without the owner's file, or
   what he allowed comes back as notices.
2. `profiles.plan(device)` for each device with a kind, again when its label changes. Show
   `unknown_kinds`.
3. For each record of a connection, from **one** tool only (`Contact::read`), look up the devices of
   both ends, and call `plan.look` with `Side::Began` or `Side::Asked`.
4. `its_own` is true only if the register gives the address to that device at that time: given and not only
   seen, not disputed, and the device does not pass on the traffic of others. Leave out guests before that.
5. For `host_sweep` and `port_sweep` of `tw-rules`, `plan.look_at_finding`. Only for those that
   count questions of the device, not answers to unseen ones.
6. Store notices log only, and once for a device, a rule and a day: this crate remembers nothing and gives one for each
   connection.
7. Put `Profiles::status` and `Counts` into the status. Both are numbers only.

**What the page about devices needs:** one or more kinds for each device, chosen from the list of shipped ones, each
with an optional maker and model. The record has a free `label` and "single purpose" today, and
no place for a kind. The owner's file refers to a device by its label, so a changed label
has to be shown as a change there, too.

**What events lack:** who began, how far the connection got and the bytes of each side are read from the
original record (`history`, `tcp_flags_*`), as `tw-signal`, `tw-device` and the rhythms do, each for itself; fields in
`tw-event` would serve all four. A record of a connection has no names, so a rule with names is only
held against TLS, HTTP and DNS records. A finding does not say whether questions or answers were counted, except in
its text. Events from the gateway show one direction only and are not used.

## Limits

- **Everything here was shown on generated traffic.** The two weeks were written by the same hands as
  the rules. They show that the exceptions somebody thought of are kept, and prove little about real homes.
- Rules are for the usual ports. Telnet on port 24 is not noticed.
- Notices about connections from outside are always weaker ones, also when data was exchanged, because the
  device did not begin them.
- No shipped rule is about UDP. One without ports would give weaker notices for answers that came late.
- UDP is always weaker, also with an answer: one forged question gets a real one.
- Whoever can send both sides of a connection past the sensor can make a full notice about any device.
- If an address of a site is public and not in the settings, it counts as outside (IPv6 in the same /48 does not).
- The names of rules that are taken out of `names.toml` altogether are forgotten; only a reader of the change sees that.
- The checker cannot tell whether a source was named honestly, or whether a rule is right.
- **Not measured on a Raspberry Pi**, and nothing was run on ARM64 or Windows.

## Open

- Whether a connection from outside that the device answered should be a full notice.
- Rules left out because of a legitimate use, and listed in the README: SSH for cameras and printers, Telnet inside for
  NAS and hypervisor, RDP for televisions, web pages of recorders to the outside.

## Requests for other repos

None.
