# Device profiles: what a kind of device should do and never does
Machine: PowerEdge R440 (VM with 24 processors, Ubuntu, kernel 7.0.0-48, rustc 1.95.0)   Date: 2026-12-26

## Built

### The rules

`tw-profile`, a library and a checker. Rules in TOML files say what a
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

### In the engine (added 2026-12-26)

How to use it: "Kinds of devices" in `deploy/README.md`. **Log only, and off by default.**

- **The owner sets a kind** for a device on the page or with `devices CONFIG kind`, with the same role,
  header and log of changes as a name. One kind for each device, without maker or model. Nothing suggests one.
- **`[profiles]`** switches the check on. It holds each connection of a device with a kind against the shipped
  rules and the owner's file, and the sweeps that `tw-rules` finds.
- **A notice goes to the index and nowhere else.** `run.rs` does not hand it to reflex or `tw-respond`, and what
  the rules found is only read here.
- **Who is not checked is said** (`profile_unchecked`): one report for a device with a kind, reason and day, with
  since when. It has room of its own, for as many reports as notices have in a day; what is beyond is counted and reported.
- **`medium` needs the device's own hardware address in the record.** Without it a notice is `low`, says why, and takes
  its room from those that can be forged. This holds behind a listed router and for all rules about names.
- **Folded:** one report for a device, rule and day, told again at twice as many, when a sure one follows a
  forgeable one, and after the day. At most 50 a day and 10 for a device, sure and forgeable ones apart. The rest is
  counted, and that number is reported.
- **Kept** in `profiles.json`, written before a report is handed out.
- **A mistake in the owner's file** stops the check, for the shipped rules as well: log, status, page, `check CONFIG`
  and one report a day say so. The rest of the engine goes on.

Decisions, and what they cost if they are wrong:

Decision | Why | Cost
--- | --- | ---
Nothing is checked while the owner's file is wrong | what he allowed would come back as reports | a typing mistake switches the check off until somebody reads one of the five places that say so
Only addresses that were given to a device count as its own | anybody can send with another's address | devices with a fixed address typed in at the device are never checked. **Decided by the owner on 2026-12-26: it stays so, and he makes reservations in the DHCP server**
One packet is enough to take a device for one that passes on traffic, also here | a router with address translation often shows itself only by single packets without an answer that slip through. If only answered ones counted, it would be blamed for what the devices behind it do | one forged packet switches the check off for 7 days; `profile_unchecked` says so
The report that a device is not checked comes for every reason, also for `routers` and `ignore_sources` | the owner may have forgotten the setting | one weak report a day for each such device with a kind; taking away the kind ends it
A notice about a name is always `low` | its record has no hardware address and can come before the connection that shows a dispute; waiting for that would need a memory of open connections | an owner's rule about names never gives `medium`
A connection with a guest at either end is left out | guests are not written down | a guest who attacks a camera is not noticed here
One kind for each device (it stays so) | simple to choose | a server that is NAS and hypervisor gets notices for what the other kind may do; the owner's file can allow it
A device without a kind is not checked, not even by the owner's rules with its name | a kind is the owner's word that he wants it | a rule by name alone does nothing; the log says so
Changes of a kind are kept in a list of their own in `general.json` | an older engine would not understand the file otherwise | an older engine loses them, and the kinds, when it writes the files
The counts of what was looked at begin anew at each start | they are no findings | they cannot be compared over a restart; the numbers for each day can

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
Time for one event with 1,000 devices (the library alone) | median 1,144 ns, fastest 1,094, slowest 1,674, with other work on the machine (load 20.64) | `cargo run --release -p tw-profile --example cost -- r440-vm`; `runs/r440-vm/2026-12-25-profiles-cost.json`
All tests of the workspace | pass, 879 tests in 86 programs | `cargo test --workspace`, the programs side by side
Types for ARM64 | pass, not run there | `cargo check -p tw-profile --all-targets --target aarch64-unknown-linux-gnu`

In the engine, all with generated events, on 2026-12-26:

check | result | command that produced it
--- | --- | ---
A kind is set, changed and taken away, is in the file before it is answered, and goes when the device is deleted | pass | `cargo test -p tw-device kind`
A record written by the engine of `32205ee` loads without loss, and only the kind is new in it | pass | `cargo test -p tw-device --test kind a_record_from_before`
That older engine reads the new files; when it writes them the kinds are gone and nothing else | pass, by hand | its `devices CONFIG`, `confirm` and `single` on a new record
Only the owner sets a kind, only from the page, and only in the form that makes sense | pass | `cargo test -p hushwatch-index-server --test devices`
From the page to the engine and back, with the real index server | pass | `cargo test -p hushwatch-engine --test page`
The page in Chromium | pass, 77 checks; only with `[profiles]` off | `lab/index/devices.sh`
Reports, folding, limits, guests, disputes, routers, forged packets, IPv6, a clock that jumps, one tool only, the owner's file, hostile names, crashes | pass, 38 tests | `cargo test -p hushwatch-engine --test profiles`
Generated ordinary traffic of all twelve kinds: names, time, updates, local control, answers that came late, a recorder's search for cameras. Must not fire | pass, 0 reports for 17,283 records | same, `generated_days`
Ordinary traffic of a camera and a NAS, 1,000 connections: must not fire | pass, 0 reports | same, `generated_ordinary`
The real program, killed 12 times with `kill -9` while every third request to the index fails: 12 devices, each with one report that counts 2 | pass | `cargo test -p hushwatch-engine --test profiles_run an_engine`
With reflex switched on, it hears nothing of it | pass | the same
Injected faults in `profiles.rs`, one at a time | 24 of 24 noticed on the first version, where the first run missed three. After the review, 28 of 28 for what was new or changed; the first run missed seven. Tests were added for all | scripts that are not in this repo
All tests of the workspace, with the folder for temporary files in the build folder | pass, exit code 0: 1,108 pass, 0 fail, 1 is ignored as before | `flock ~/.cache/hw-workspace-test.lock env TMPDIR=$PWD/target/tmp cargo test --workspace -j 8`
The same without `TMPDIR`, before the review | **exit code 101**: 1,094 pass, 0 fail, 1 is ignored, but the example in the documentation of `tw-template` could not run. It is built in the folder for temporary files, and this machine starts no programs from there (`noexec`) | `cargo test --workspace -j 8`

## What events lack

Who began, how far the connection got and the bytes of each side are read from the
original record (`history`, `tcp_flags_*`), as `tw-signal`, `tw-device` and the rhythms do, each for itself; fields in
`tw-event` would serve all four. A record of a connection has no names, so a rule with names is only
held against TLS, HTTP and DNS records. A finding does not say whether questions or answers were counted, except in
its text. Events from the gateway show one direction only and are not used.

## Limits

In the engine:

- **Never run on a real network.** How many notices a real home gives is not known, nor how many of them are right.
- **Many of the devices with the most rules may be left out**: a NAS, hypervisor, switch, management port or UPS often
  has a fixed address without a lease, and is then only `seen` with it. `left_out.address_only_seen` counts it.
- **One forged packet stops the check of a device**: with its hardware address and an address from outside for 7 days, with its address
  and another hardware address for about a day. The device can do this itself and repeat it. The engine only
  says that it does not check (`profile_unchecked`); it cannot say whether the packet was forged.
- **IPv6 is not checked** if only the IPv4 network of guests is named, and hardly otherwise: the leases that are read are for IPv4. Only an
  event of the gateway that names the IPv6 address of a device would do, which was not tried. It is counted and reported. What the owner can do is to switch IPv6 off, or block it at the gateway, for these devices.
- A record without a hardware address and with an IPv6 address is counted, but nobody can say which device it was.
- `medium` is no proof: who uses both addresses of a device looks like the device.
- After the clock jumps, nothing is forgotten until it has gone evenly for an hour. If it stays wrong by over nine days for longer
  than that, a notice can come a second time for the same day.
- The cost of the check for each event was **not measured** in the engine, only that of the library.
- That the page says `on` or `failed` for the check was not tried in a browser. A screen reader was not tried either.
- Not run: the container with the owner's file mounted, ARM64, a Raspberry Pi, Windows.
- A rule for `port_sweep` in the owner's file needs `with = "anywhere"`: the finding does not say where the hosts are.
  The same holds for `host_sweep` with `host_sweep_external`.
- The day of a notice is in UTC. An event is dated by its source, up to seven days back.
- The owner's file is read at the start only.
- A device that somebody deletes takes along what was not yet told about it.
- Forged packets can use up the room for forgeable notices of a day. What is sure has its own.

Of the rules:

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

- Maker and model for a device. The library can do it, the record and the page cannot.
- Whether a connection from outside that the device answered should be a full notice.
- Rules left out because of a legitimate use, and listed in the README: SSH for cameras and printers, Telnet inside for
  NAS and hypervisor, RDP for televisions, web pages of recorders to the outside.

## Requests for other repos

None.
