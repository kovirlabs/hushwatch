# Reflex: Quiet, Watch or Act for each host
Machine: PowerEdge R440 (VM with 24 processors, Ubuntu, kernel 7.0.0-48, rustc 1.95.0)   Date: 2026-12-25

## Built

`tw-reflex`, a crate without dependencies. It takes no action.

- A host has a set of named signs and votes, each with a fixed end time. The same one
  again only moves its end on. A table says what they lead to.
- Watch: one strong sign, two different weak signs at the same moment, or one vote.
- Act: votes from two different channels (decoy, signature, log) within 24
  hours, or a login at a decoy with a planted account name. It ends when that is no
  longer so.
- Signs, and so whatever could be forged, have no vote: the part that decides takes a
  type that they cannot be made into.
- `Now` for the clock, apart from the times in events.
- `standing` says what stands, since when and until when, and `resume` takes it back
  after a restart.

How to use it is in `crates/tw-reflex/README.md`.

**Changed on 2026-12-25.** The first version added up a charge that drained, and compared
samples of a host's traffic with its own baseline. Named signs replace both. Each Watch
can now be explained, and one event cannot be made to count twice. The settings have
names in them instead of weights. `Pending` is gone, too: nothing used it. **Lost by it:**

- **Many repeats of one weak sign no longer lead to Watch.** A host that has a
  thousand signatures without a vote, and nothing else, is Quiet.
- **Unusual traffic is not judged here any more:** no burst, no slow rise, no silence.

### In the engine (added 2026-12-25)

**Log only, and off unless switched on** (`enabled` under `[reflex]`). It reports what it
would have called for. Nothing asks it before acting, and `tw-respond` does not know of
it.

- `reflex.rs` keeps what stands for each host, `reflex/evidence.rs` says what each event
  is. Reports: `reflex_act`, `reflex_watch` (once for a host and day),
  `reflex_watches` (what is over 20 in a day), `reflex_lost` (votes were lost for lack of
  room). `deploy/README.md` explains them.
- **Votes.** Decoy: a service used over TCP. Signature: a completed connection, in a
  listed category. Log: failed logins to 8 accounts in 10 minutes, told by the machine
  itself through its Wazuh agent. Alone: a login at a decoy (SSH, MySQL, SQL Server)
  with a planted name.
- **Signs.** Strong: scans of hosts or ports, spraying, canaries, disputed addresses, a
  device that is back (`device_returned`), and a decoy that got lone packets, UDP, a type
  of OpenCanary that is not known, or a port scan of OpenCanary's (it reads them from lone
  packets). Weak: any signatures without a vote, which are one sign together, and the other
  reports of the engine about a host. Rules that find the same thing are one sign, and one
  event is one weak sign at most. Which are strong is a setting; a wrong name is an error.
- **How long.** An hour, `device_returned` and votes a day; signs can be set to 10 minutes
  to a day. The hour is a choice, not a measurement: a line may be read minutes late, and
  two steps of one attack may be some minutes apart. A device's return is reported once,
  maybe at night. Tests show that signs just under an hour apart meet and later ones do not.
- A report about a hardware address counts for the latest address of that device.
- **Votes and signs survive a restart** with their end times, in `reflex.json`, with the
  number of the last line taken in. A vote read more than a day late is a
  sign only, so that a backlog does not bring old votes together.
- **Nobody is given a number.** The status counts hosts by level and events by kind for the
  whole network. The one list per host is of accounts it failed to log in to, within 10
  minutes, for the vote of the logs.
- **The file** has addresses, what stands without the original event, and hashes of account
  names, mixed with a random number. No password, account or planted name is in it or in a
  report.
- **Room** for 2,000 hosts inside and 2,000 outside, and there 16 for each /64 of IPv6. A
  new host takes the place of one with as much or less behind it: an address that was only
  seen, then a device that was answered, then one kind of vote. Among those with a vote, the
  one whose vote ends first gives way. Nobody at Act does. If a vote is lost, `reflex_lost`
  says so once a day, and a login with a planted name is reported without a place, too, for up to
  10,000 hosts a day.
- **Failed logins** have a table of their own with the same limits, so nothing that can be
  forged pushes them out, and they push out no host. Those with the fewest accounts go first.
- **Guests.** The VLAN of an event is used only for its own ends, and not if both are
  inside: then it can be the network of either. Without it, an address inside that cannot be
  told from a guest's is left out.
- New format `decoys` for the events of the decoy kit. No other rule looks at them, so
  they lead to no other report and to no block.

## Gate results

check | result | command that produced it
--- | --- | ---
Votes: any number of events of one channel never reach Act (100,000 each); each pair does, also ten hours apart; a planted login does alone; votes lapse, and Act ends once | pass | `cargo test -p tw-reflex --test votes`
Act is what the rule says, compared with the rule written down the slow way: 500 random histories with signs, wrong times, repeated and late events in between | pass | same, `act_is_what`
The table: any two of all signs and votes in either order; 300 random histories compared with the table written down the slow way | pass | `cargo test -p tw-reflex --test signs the_`
One weak sign 10,000 times stays Quiet; two weak ones lead to Watch only if they stand at the same moment | pass | same, `one_weak`, `two_weak`
Each sign and vote ends when it says, to the microsecond | pass | same, `everything_ends`
The same events in any order and some twice: 500 random ones, the same stands | pass | same, `order_and`
A restart at any moment changes nothing: 300 random histories | pass | same, `a_restart`
Signs never reach Act: 300 random histories of 4,000 steps, with a clock that jumps; with votes in between, 600 histories, the votes are the same at every moment and no level is lower | pass | `cargo test -p tw-reflex --test forged`
An event a day ahead, or at the end of time; late events; a sensor a day behind; a clock put back or leaping ahead | pass | `cargo test -p tw-reflex --test clock`
27 faults put in one at a time (the table, the end time, the same sign counted twice, the list of strong ones, clocks, a restart): each is noticed | pass | `cargo test -p tw-reflex` for each
Format, lint, 27 tests | pass | `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test -p tw-reflex`
Type check for ARM64 | pass | `cargo check -p tw-reflex --all-targets --target aarch64-unknown-linux-gnu`

In the engine, all with generated events:

check | result | command that produced it
--- | --- | ---
What each event is: which types of decoy events, signatures and logins have a vote, and which do not | pass | `cargo test -p hushwatch-engine --test reflex`
One kind of vote alone, 300 times over 5 hours, never leads to Act; each pair does, 20 hours apart and in either order | pass | same, `one_channel`, `two_channels`
A strong sign alone is Watch for an hour, a weak one never, a thousand signatures are one | pass | same, `a_strong`, `a_thousand`
What different rules say of the same thing, or of one event, does not count twice | pass | same, `one_event`
Signs and votes over a restart: the same end times, and no second report | pass | same, `signs_are_kept`, `two_weak`
One real vote and 400 events that can be forged, 20 random sets: never Act | pass | same, `whatever_can_be`
A vote counts 1 minute before 24 hours are over and not 1 minute after, also over 4 restarts; one that is read a day late does not | pass | same, `a_vote_`
Killed at any moment, lines read again, an index whose answer is lost, 40 random orders: Act for the same hosts, once each | pass | same, `killed_at`
Guests, ignored and allowlisted sources leave nothing, also when guests are named later | pass | same, `guests`
A guest whose address only the VLAN tells apart: not in the file or a report by an event with somebody at home, by what a rule finds at another's event, or by a report of the engine. Devices at home are not lost, but see the limits for IPv6 | pass | same, `a_guest`
4,000 invented hosts push out nobody who has a vote, and no device that was answered | pass | same, `a_flood`
A full room: a new vote gets the place of the one that ends first; nobody at Act gives way; a planted login without a place is reported once a day; lost votes are reported once a day | pass | same, `a_new_vote`, `nobody_at`
1,000 addresses of one /64 outside, each with a vote, get 16 of 50 places | pass | same, `a_network`
Failed logins to 8 accounts are a vote although 40 rounds of forged events, from four sources each, come between any two | pass | same, `failed_logins`
No password, account or planted name in a report, the file or the status | pass | same, `no_name`
The real program, killed 14 times with `kill -9` while every third request to the index fails: 11 hosts whose two votes are three rounds apart, each once at Act in the index | pass | `cargo test -p hushwatch-engine --test reflex_run an_engine`
The real program: a device back after 34 days is reported and at Watch | pass | same, `a_device`
Off by default, and then it writes nothing | pass | same, `it_is_off`
What the rules say about one event; events of the decoy kit lead to no report and prove nothing for a block | pass | `cargo test -p tw-rules --test single`
92 faults put in one at a time, 31 of them for the room, the failed logins and the VLAN: each is noticed. 12 were not at first, and got a test | pass | the tests above for each
Everything in the workspace: 900 tests; those that need Docker or a live index were skipped | pass | `HUSHWATCH_SKIP_LIVE=1 cargo test --workspace --locked`
**Real traffic** | **not done** | needs weeks with it switched on

## Limits

What an attacker can still do:

- **Stay at Watch by leaving only one kind of evidence**, for example passwords tried
  for days that only logs show, or two kinds more than 24 hours apart.
- **Make up a planted login, or a vote, in another's name:** from a decoy that was taken
  over, or by taking over an address on the local network. That brings an innocent
  host to Act.
- **Forge both sides of an exchange** that is seen only on a mirror port. The crate cannot
  tell. Which events may vote is decided by whoever calls it.
- **Stay Quiet by leaving only one kind of weak sign**, however often, or by keeping two
  more than an hour apart. How much traffic he causes is not looked at here.
- Bring any host to Watch and keep it there, with forged events.
- **Push out a vote of another host** by getting votes himself from more addresses than there
  are places: 2,000. Inside, one machine can take that many. Outside it takes that many
  addresses with IPv4, or 125 networks (/64) with IPv6, which one provider may give to one
  customer. It is reported (`reflex_lost`), but who lost his vote is not known any more. If
  2,000 are at Act, nobody new gets there but by a planted login. In the same way failed
  logins are pushed out by 2,000 others within 10 minutes, which only the status shows.
- In the engine: **have a log line read wrongly**, if a decoder takes an address out of an
  account name that he chose; and use an agent that passes on the logs of others, which
  is taken at its word.

And in general:

- **A signature is about the host inside**, also when it was the one attacked. So a server
  that is attacked with something listed, and whose visitor also gets it a second kind of
  vote, can come to Act.
- **While the IPv6 network of guests is not named**, a device at home with IPv6 only is left
  out of what the engine's reports say, and of connections between two hosts inside.
- A line that is read more than 5 minutes late counts as 5 minutes old.
- One happening that two parts report as different things, such as a new contact and a new
  destination, is two signs.
- If the disk refuses the file and the engine is killed then, a report of another part may
  not count for Watch.
- The strong list, the hour and the 24 hours are first values.
- Nothing was tried on real traffic, and nothing was run on ARM64 or Windows.
- No speed, memory or rate of false alarms was measured.

## Requests for other repos

None.
