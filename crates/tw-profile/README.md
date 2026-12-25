# tw-profile

Says in plain rules what a kind of device should do and never does: a camera does not
begin Telnet connections, a printer is not reached from outside. The owner says what a
device is, and each connection is held against the rules for that.
**What does not fit is a notice, and nothing more. Nothing in hushwatch calls this yet.**

```rust
use tw_profile::{Contact, Counts, Device, Profiles, Role, Settings, Side, Site};

let profiles = Profiles::shipped(owners_file.as_deref(), &Settings::default())?;
for w in &profiles.warnings { /* show it to the owner */ }

let camera = Role { kind: "camera".into(), ..Role::default() };
let plan = profiles.plan(&Device { label: "porch".into(), roles: vec![camera] });

let mut counts = Counts::default();
if let Some(c) = Contact::read(&event, &Site::default(), &mut counts) {
    // The device has the address c.ends[0], so it began.
    for n in plan.look(&c, Side::Began, true, &mut counts) { /* n.rule, n.reason */ }
}
```

- **The kind comes from the owner's label.** Nothing here works it out from traffic, names
  or hardware addresses.
- **A rule is held against one connection**, or one finding of another detector.
  Nothing is counted together, compared or learned, and no device gets a number.
- **A notice cannot do anything.** It has no place for a vote, an action or a block, and does not
  silence or change anything else.

## What makes a notice

| Seen | Notice |
| --- | --- |
| The device began a TCP connection, it was accepted and acknowledged, and data came back | full |
| It began one that was not answered, refused or cut short; UDP, also with an answer | weaker: the sender may be forged |
| Somebody else began, and the device answered | weaker |
| Somebody else began, and the device did not answer | none |
| A finding of another detector (`host_sweep`) | weaker |
| It is not known who began | none |
| What looks just like an answer that came late (below) | none |
| The address was not surely the device's | none |
| The other side is multicast, broadcast or the device itself | none |

Each of these is counted (`Counts`).

**Late answers.** A device that answers over UDP seems to have begun if the sensor missed the
question. Only this is taken for one: exactly one packet, nothing back, sent from a port in
`late_answers` (53, 67, 123 and 547) to the port of a client. If the count of packets is missing, or
the rules say that nobody asks the device at that port, it is judged like anything else.
They are counted by port.

A device chooses the port it sends from, so one packet to each of many machines passes here.
What is left is the rule `host_sweep` of `tw-rules`. It does count such packets, but with its usual
settings only for **40 machines inside within 60 seconds** at one port, or 160 at any. **Fewer, slower
ones, and all to machines outside, are seen in the count only.** An empty `late_answers` closes that,
for some false notices.

Inside is what the settings say. For IPv6, addresses in the same /64 as the device are
inside, too. In the same /48, and for private addresses that are not in the settings,
it is not certain, and only rules for `anywhere` hold.

## Layers

Kind, then maker, then model, then the owner's file.

- A shipped layer **adds** rules to those above it. What it allows (`may`) must not
  touch what one above it, or it itself, forbids; else nothing is loaded.
  A lower layer can forbid what a higher one allows.
- **The owner's file wins over all**, and only it can loosen, with a reason. Within it, `may`
  wins over `never`.
- An update does not touch the owner's file: this crate writes no files.

If an update changes a rule that the owner turned off:

| The rule | What happens |
| --- | --- |
| has another name now | stays off under the new name, and a warning says so |
| is gone | a warning |
| was never there | an error, and nothing is loaded |

## Several kinds

A server is what runs on it, so a device can have several kinds. **What one of them allows
is allowed for the device.** A television hands no mail to servers outside; a NAS may; a box
that is both may.

- A kind has to *say* that it allows something, with a `may` rule. That it does not
  forbid it is not enough: a box that is a television and a NAS still may not
  use Telnet to machines outside.
- If a maker's or a model's layer takes back what its kind allows, that kind does not allow it.

## How to write a profile

**For now, only rules are taken that follow from the job of a device or from public documents of its
maker. No recorded behaviour:** no captures, no lists made from them, no profiles that
others published from observation. Say it in your own words; do not copy text.

One file for each kind, maker or model, in `profiles/kind`, `profiles/maker` or
`profiles/model`:

```toml
schema = 1                  # of the format
layer = "kind"              # kind, maker or model
kind = "camera"             # and maker = "..." and model = "..." further down
also = ["doorbell"]         # other labels for the same kind; only for a kind
title = "Camera"
version = 1                 # goes up with each change

[[rule]]
name = "camera-no-telnet"
says = "never"
reason = "Sending pictures takes no Telnet."
status = "provisional"      # or "tried": on a real network
source = { from = "job" }
when = { side = "began", with = "anywhere", proto = "tcp", ports = [23, 2323] }
samples = [
  { gives = "full", with = "inside", port = 23 },
  { gives = "nothing", with = "inside", port = 80 },
]
```

| Field | Values |
| --- | --- |
| `name` | begins with the kind (and maker, and model). It stands for this rule for ever |
| `says` | `never`; `may`: part of the job; `should`: no more than `sent_at_most` bytes in one connection |
| `source` | `job`; or `maker` with `link` and `date`. In the owner's file also `owner` and `seen-here`. `seen-elsewhere` is always refused for now |
| `side` | `began`: the device asked; `asked`: it was asked |
| `with` | `inside`, `outside`, `anywhere` |
| `proto`, `ports` | `tcp` or `udp`; ports of the side that was asked, such as `[80, "8000-8010"]`. Without ports: any |
| `names` | `a.example.com`, or `*.example.com` for all below it. Held against records that have a name (TLS, HTTP, DNS), not those of connections. If a record has several, each is judged by itself |
| `addresses` | of the other side |
| `finding` | `host_sweep` or `port_sweep`, instead of all but `with` |

1. **Look for reasons why a good device would do it.** Backups, scans to a server, file shares,
   somebody who works at the device: then word the rule so that it holds, or
   leave it out. A false alarm in an ordinary home is worse than a missing rule.
2. No amounts without somebody who gives them: `should` is refused if its source is the job.
3. **Samples**: some that the rule is about, and some near them that it is not, which differ in one
   thing. `gives` is `full`, `weaker`, `allowed` (for `may`) or `nothing`. `answer` is
   `data`, `accepted` or `none`; `side` is `began` if it is not given. No other rule may be hit by them.
4. Add the name to `profiles/names.toml`, and a new file to `SHIPPED` in `src/load.rs`. A rule that
   goes or gets another name is moved to `retired` there, never just deleted: the checker cannot
   know a name that was taken out of that file altogether.
5. Run the checker:

```
cargo run -p tw-profile -- check crates/tw-profile/profiles
```

It refuses, among others: unknown fields, a missing reason or source, private and local addresses
and hardware addresses anywhere in a file, names that seem to hold the number of one device,
names used twice, a layer that loosens another, and files that are too large or too deep.
It cannot tell whether a rule is right, or whether a source was named honestly. That
takes somebody who reads it.

## Your own file

```toml
schema = 1
layer = "owner"

[[off]]                                 # a shipped rule that does not hold here
rule = "plug-no-remote-login"
reason = "this plug writes its log to the file share"
for = { device = "washing machine" }    # or kind, maker, model; without `for`: everywhere

[[rule]]
name = "own-camera-to-nas"              # always own-
says = "may"
reason = "it is set up over Telnet from there"
status = "tried"
source = { from = "owner" }
when = { side = "began", with = "inside", proto = "tcp", ports = [23], addresses = ["192.0.2.4"] }
for = { kind = "camera" }
```

`cargo run -p tw-profile -- own FILE` checks it.

## Settings

`leave_out = ["maker"]` leaves out all rules of a source, and counts them. That includes
`may` rules, so there may be more notices. `late_answers` is explained above. The rest are limits for files: 256 KiB, 200 rules
in one, 2,000 files, 20,000 rules, 8 levels.

## The shipped rules

`cargo run -p tw-profile -- list` shows them all. What was left out on purpose:

- **Cameras and printers are not forbidden SSH and file shares**: they store pictures and scans over SFTP
  and SMB. Televisions play from shares, and some show a computer over RDP.
- **NAS and hypervisor may use Telnet inside**: programs on them control receivers and switches that way.
- **Recorders may be watched from outside**; many are set up like that.
- **Only small devices are forbidden to search the network.** Recorders look for cameras, and programs on
  televisions and servers for all kinds of things.

## Limits

- **All rules were tried on generated traffic only.** How many notices a real network gives is not known.
- **An attacker who does what the device may do is not noticed**, nor is anything on another port than
  the usual, or in single packets that look like late answers. No notice says nothing about whether a device is sound.
- Whoever can send both sides of a connection past the sensor can make a full notice about
  any device, and nothing here can tell.
- A wrong label gives wrong notices. A device that passes on the traffic of others (a router, a
  range extender, an access point that translates addresses) must be given with `its_own = false`.
- A connection counts when its record comes, which is at its end.

## Tests

```
cargo test -p tw-profile
```
