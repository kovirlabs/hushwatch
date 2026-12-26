# tw-reflex

Says of each host whether it is Quiet, worth a Watch, or at Act. It keeps a set of
named signs and votes for a host, each with a fixed end time, and a table says which
level they lead to. It keeps everything in memory, reads no clock, does no input or
output and has no dependencies.
**It takes no action.** `hushwatch-engine` uses it, and only logs what it says.

```rust
use std::sync::Arc;
use tw_reflex::{Channel, Config, Evidence, HostReflex, Now, Settings, Sign};

let config = Arc::new(Config::new(Settings::default())?);
let mut host = HostReflex::new(config, Now(clock));

host.event(Now(clock), time_in_event, Evidence::Sign(Sign::DecoyTouched));   // a touch
host.event(Now(clock), time_in_event, Evidence::Vote(Channel::Decoy));       // a login at a decoy
host.level(Now(clock));      // right at any time, without anything else being called
host.standing(Now(clock));   // why: each sign and vote, since when and until when
```

`event` returns a `Transition` when the level changes. Times are in microseconds.

## The table

| What stands at the same moment | Level |
| --- | --- |
| votes of two different channels, or a planted login | Act |
| one vote, or one strong sign, or two **different** weak signs | Watch |
| anything less | Quiet |

- **Nothing is counted.** The same sign again only moves its end on. So one thing cannot
  be made to count twice, and for each Watch it can be listed what led to it.
- **Signs** have fixed names. Strong are `host_sweep`, `port_sweep`, `decoy_touched`,
  `spraying`, `canary`, `device_returned` and `device_conflict`; weak are
  `signature_seen` (all signatures without a vote together), `stuffing`, `late_events`,
  `new_device`, `new_contact`, `new_service`, `new_destination`, `regular_contact`,
  `slow_upload`, `habit_changed` and `absence`. The settings can change which are strong.
- **They stand for an hour** after they were last seen, `device_returned` for a day. The
  settings can change that for each. After that they are over, not weaker.

## What leads to Act

| `Evidence` | For |
| --- | --- |
| `Sign(..)` | whatever could have been sent in another's name (SYN, UDP, ping, touch or sweep of a decoy, connection without an answer), or is only unusual. Watch at most |
| `Vote(Channel::Decoy)` | a service of a decoy was used, and the source received the answers |
| `Vote(Channel::Signature)` | a known attack in a completed connection. All programs that look at the same packets are this one channel |
| `Vote(Channel::Log)` | a device or server reports what happened on itself |
| `PlantedLogin` | a login at a decoy with a planted account name. Act alone |

- **Act needs votes from two different channels.** Any number of events of one channel
  are one vote.
- **A vote stands for `vote_holds`** (24 hours) after the latest event that gave it. So
  two votes ten hours apart count.
- **Act ends** when fewer than two channels have a vote left and no planted login
  stands. More events only move that on. Once over, it takes a new vote.
- Signs neither bring Act about nor hasten, delay or end it, not even through the clock.
  The part that decides takes a type that they cannot be made into.

## Time

- `Now` is this machine's clock, given by the caller. Only it moves the time on.
- An event dated ahead of the clock counts as if it happened now.
- A late event counts from its own time, but as at most `max_age` (300 s) old. So with a
  clock that is wrong, something ends up to 5 minutes earlier, and does not vanish.
- `odd_times` counts events that were more than `max_age` off in either direction.
- If the clock is put back, no time passes at that moment and it goes on from
  there, from the next `event` or `look`. So call `look` now and then. If the clock leaps
  ahead, what stood is over, and nothing is blocked afterwards.
- **Over a restart**, keep what `standing` gives and pass it to `resume`. It goes on as if
  there had been no restart.

## Limits

- **Many repeats of one weak sign stay Quiet**, however many. A host with a thousand
  different bad signatures and nothing else is not at Watch.
- **Unusual traffic is not judged here.** How much a host does, or how often, is not
  looked at: a burst, a slow rise or a silence leads to nothing by itself.
- **Two weak signs that miss each other by a second stay Quiet**, and two that have
  nothing to do with each other are Watch.
- **Who leaves only one kind of evidence stays at Watch**, such as somebody who tries
  passwords for days and is seen in logs only.
- **A vote is only as good as who saw it.** If the other end is ours, such as a decoy,
  the exchange took place. If it was only seen on a mirror port, somebody on the
  same segment may have forged *both* sides of it. Reports that arrive over UDP can
  be forged, too. Which events may vote is up to the caller.
- **A planted login can be made up** in the name of an innocent host: by a decoy that
  was taken over, and by somebody who takes over that host's address on the local
  network (ARP spoofing, or while its owner is off). The same goes for a vote.
- **Forged events can bring any host to Watch and keep it there.** It ends an hour after
  the last one.
- Whether two events are the same happening seen twice, the caller has to know. Under
  one name they are one sign.
- The strong list and the hour are first values. Nothing was tried on real traffic.

## Tests

```
cargo test -p tw-reflex
```
