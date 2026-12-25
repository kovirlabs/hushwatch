# tw-reflex

A fast score for each host. Evidence becomes charge, charge drains within
minutes, and its height gives a level: Quiet, Watch or Act. It keeps everything
in memory, reads no clock, does no input or output and has no dependencies.
**It takes no action, and nothing in hushwatch calls it.**

```rust
use std::sync::Arc;
use tw_reflex::{Basis, Config, Evidence, Feature, HostReflex, Level, Now, Settings};

let feature = Feature { min_std: 0.25, basis: Basis::OneWay };
let config = Arc::new(Config::new(Settings::new([feature]))?);
let mut host = HostReflex::new(config, Now(clock));

host.event(Now(clock), time_in_event, Evidence::one_way(4.0));   // a touch
host.event(Now(clock), time_in_event, Evidence::exchange(6.0));  // a login attempt
host.tick(Now(clock), [connections_begun]);                      // every 10 seconds, also when 0
```

`event` and `tick` return a `Transition` when the level changes. Times are in
microseconds. `Pending` matches a guess made on a connection's first packet with
its finished record, so that the connection counts once.

## Evidence has a basis

Anybody on a network can send packets in another's name. So evidence cannot be
made without saying what it rests on:

| Basis | Meaning | Examples | Leads to |
| --- | --- | --- | --- |
| `OneWay` | could be made without ever receiving an answer | SYN, UDP, ping, touch or sweep of a decoy, connection without an answer, silence | Watch at most |
| `Exchange` | the source had to receive our answers | login attempt over TCP, use of a planted name in one | Act |

Act depends on `Exchange` alone: that charge has a track of its own, which other
evidence does not touch. So forged events

- never bring Act about, not even as a part of what is needed;
- never hasten, delay or end it;
- never lower the level that a host has without them;
- neither stop a baseline from learning nor use up the time for which it is stopped.

## Time

- `Now` is this machine's clock, given by the caller. Only it moves the time on.
- An event dated ahead of the clock counts as if it happened now.
- A late event counts with what would be left of it, and as at most `max_age`
  (300 s) old. So a clock that is wrong makes evidence weaker, to 37 percent at
  the least with the default settings, and does not make it vanish.
- `odd_times` counts events that were more than `max_age` off in either direction.
- If the clock is put back, no time passes at that moment and it goes on from
  there. If it leaps ahead, charge drains, and nothing is blocked afterwards.

## Coming back

A host that was off for a night has learned silence as usual, and its first traffic
stands out. That brings Watch, and proves nothing:

- The highest level that was usual is remembered for 35 days (`remember`) after a
  sample last reached it, which covers a holiday and what runs once a month. Only
  what also stands out from that level can lead to Act.
- In the first day of a host (`known_after`) samples prove nothing, because nobody
  knows yet what it does by night. Completed exchanges that are reported as events
  count from the beginning.

So a burst well above the old level leads to Act, also right after a silence. A host
that does less for good gets used to it as before.

## Limits

- **`Exchange` is only as good as who saw it.** If the other end is ours, such as
  a decoy, the exchange took place. If it was only seen on a mirror port, somebody
  on the same segment may have forged *both* sides of it.
- **Somebody who takes over an address** on the local network (ARP spoofing, or
  while its owner is off) can complete an exchange in its name.
- **Traffic that anybody can make also trains.** A `OneWay` feature can be taught by
  forged traffic that much is usual, and a real rise then no longer brings
  Watch. A test shows it. Act is not affected.
- **Forged events can bring any host to Watch and keep it there.**
- **Watch, in two cases, can come slightly later with forged events:** through
  `Pending`, by rounding and by what drains within the tolerance for the start
  of a connection; and if the clock is put back between two real events, because
  the time in between is then reckoned from more points. Act is exact in both.
- **A host first heard of through forged events** begins to learn then. If it is
  ticked with zeros until the real one appears, that one stands out.
- **Something that lasts becomes usual** after `max_freeze` ticks (an hour), and is
  then remembered: the same again within 35 days is no more than Watch.
- **A host that now does less** can go back up to its old level for 35 days with
  no more than Watch.
- **A host that was away for longer than 35 days**, that was on for less than ten
  minutes before its first long silence, or that was idle for the whole first day
  can reach Act by its usual traffic.
- **The baselines know no time of day.** Silence is no more than Watch, and so is
  coming back, which can bring Watch every morning.
- **The default settings were tried on generated noise only.** No rate of false
  alarms and no speed was measured.
- Exponentials may differ in the last digit from one platform to another, so
  the same input gives the same output on the same platform.

## Tests

```
cargo test -p tw-reflex
```
