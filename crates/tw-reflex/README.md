# tw-reflex

A fast score for each host. Evidence becomes charge, charge drains within
minutes, and its height gives a level: Quiet, Watch or Act. It keeps everything
in memory, reads no clock, does no input or output and has no dependencies.
**It takes no action, and nothing in hushwatch calls it.**

```rust
use std::sync::Arc;
use tw_reflex::{Config, Evidence, HostReflex, Level, Now, Settings};

// One number is sampled; 0.25 is the smallest spread to reckon with.
let config = Arc::new(Config::new(Settings::new([0.25]))?);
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

Act depends on `Exchange` events alone. That charge has a track of its own, which
takes nothing else. So forged events

- never bring Act about, not even as a part of what is needed;
- never hasten, delay or end it;
- never lower the level that a host has without them;
- neither stop a baseline from learning nor use up the time for which it is stopped.

## Unusual traffic is watched

What `tick` is given leads to Watch at most, however unusual it is and whatever it
is made of. It has no way to the track that decides about Act: that takes a type
which only `Evidence::exchange` makes. Events lead to Act at the same moment with
any samples or none. A tick only tells that track the time.

The step up to Act follows from the proofs and the time: it comes when the
`cooldown` (30 s) after the step to Watch is over, if there is enough charge then.
`level` has it at once, and a `Transition` tells it at the next call.

## Time

- `Now` is this machine's clock, given by the caller. Only it moves the time on.
- An event dated ahead of the clock counts as if it happened now.
- A late event counts with what would be left of it, and as at most `max_age`
  (300 s) old. So a clock that is wrong makes evidence weaker, to 37 percent at
  the least with the default settings, and does not make it vanish.
- `odd_times` counts events that were more than `max_age` off in either direction.
- If the clock is put back, no time passes at that moment and it goes on from
  there. If it leaps ahead, charge drains, and nothing is blocked afterwards.

## Limits

- **`Exchange` is only as good as who saw it.** If the other end is ours, such as
  a decoy, the exchange took place. If it was only seen on a mirror port, somebody
  on the same segment may have forged *both* sides of it.
- **Somebody who takes over an address** on the local network (ARP spoofing, or
  while its owner is off) can complete an exchange in its name.
- **Somebody who steers a host's traffic, or forges it, can hide from Watch:** by
  raising it a little every day; by keeping it up until it is usual; by letting it go
  up and down, after which a burst of a minute no longer stands out; and by staying
  within about three spreads of the usual. In all but the first and the last, the
  host is at Watch on the way there. Tests show it. Act is not affected.
- **Forged events can bring any host to Watch and keep it there.**
- **Watch, in two cases, can come slightly later with forged events:** through
  `Pending`, by rounding and by what drains within the tolerance for the start
  of a connection; and if the clock is put back between two real events, because
  the time in between is then reckoned from more points. Act is exact in both.
- **A host first heard of through forged events** begins to learn then. If it is
  ticked with zeros until the real one appears, that one stands out.
- **Something that lasts becomes usual.** Learning goes on after `max_freeze` ticks
  (an hour). With generated noise, Watch then came and went for 10 to 18 hours,
  until the slow detector had learned it, too.
- **The baselines know no time of day.** Silence brings Watch, and so does coming back:
  after 5 hours of silence or more, it came and went for 8 to 15 hours. For a host
  that is off every night, Watch by its samples says little.
- **A new host is not scored** for its first 60 samples (10 minutes), and not for slow
  drift for the first 360 (an hour). Events count from the beginning.
- **The default settings were tried on generated noise only.** No rate of false
  alarms and no speed was measured.
- Exponentials may differ in the last digit from one platform to another, so
  the same input gives the same output on the same platform.

## Tests

```
cargo test -p tw-reflex
```
