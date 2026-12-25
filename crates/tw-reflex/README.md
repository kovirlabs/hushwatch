# tw-reflex

Says of each host whether it is Quiet, worth a Watch, or at Act. Everything that is
noticed adds charge, which drains within minutes, and enough of it is Watch. Act
takes a vote of two independent channels. It keeps everything in memory, reads no
clock, does no input or output and has no dependencies.
**It takes no action, and nothing in hushwatch calls it.**

```rust
use std::sync::Arc;
use tw_reflex::{Channel, Config, Evidence, HostReflex, Level, Now, Settings};

// One number is sampled; 0.25 is the smallest spread to reckon with.
let config = Arc::new(Config::new(Settings::new([0.25]))?);
let mut host = HostReflex::new(config, Now(clock));

host.event(Now(clock), time_in_event, Evidence::watch(4.0));                 // a touch
host.event(Now(clock), time_in_event, Evidence::vote(Channel::Decoy, 6.0));  // a login at a decoy
host.tick(Now(clock), [connections_begun]);  // every 10 seconds, also when 0
```

`event` and `tick` return a `Transition` when the level changes, with the votes
that stand. Times are in
microseconds. `Pending` matches a guess made on a connection's first packet with
its finished record, so that the connection counts once.

## What leads to Act

| Made with | For | Leads to |
| --- | --- | --- |
| `Evidence::watch` | whatever could have been sent in another's name (SYN, UDP, ping, touch or sweep of a decoy, connection without an answer), or is only unusual | Watch |
| `Evidence::vote(Channel::Decoy, ..)` | a service of a decoy was used, and the source received the answers | a vote |
| `Evidence::vote(Channel::Signature, ..)` | a known attack in a completed connection. All programs that look at the same packets are this one channel | a vote |
| `Evidence::vote(Channel::Log, ..)` | a device or server reports what happened on itself | a vote |
| `Evidence::planted_login` | a login at a decoy with a planted account name | Act alone |
| `tick` | samples: how much, how often | Watch |

- **Act needs votes from two different channels.** Any number of events of one channel
  are one vote.
- An event votes if its charge reaches a limit from the settings (`decoy_from`,
  `signature_from`, `log_from`). Limits are never learned, and charges of several
  events are not added up for them.
- **A vote stands for `vote_holds`** (24 hours) after the latest event that gave it. So
  two votes ten hours apart count.
- **Act ends** when fewer than two channels have a vote left and no planted login
  stands. More events only move that on. Once over, it takes a new vote.
- Samples, and evidence without a vote, neither bring Act about nor hasten, delay or
  end it. The part that decides takes a type that they cannot make. A tick only
  tells it the time.
- They do not lower the level either, and evidence without a vote neither stops a
  baseline from learning nor uses up the time for which it is stopped.

## Time

- `Now` is this machine's clock, given by the caller. Only it moves the time on.
- An event dated ahead of the clock counts as if it happened now.
- A late event counts with what would be left of it, and as at most `max_age`
  (300 s) old. So a clock that is wrong makes evidence weaker, to 37 percent at
  the least with the default settings, and does not make it vanish. A vote lapses
  up to 5 minutes earlier.
- `odd_times` counts events that were more than `max_age` off in either direction.
- If the clock is put back, no time passes at that moment and it goes on from
  there. If it leaps ahead, charge drains and votes lapse, and nothing is blocked
  afterwards.

## Limits

- **Who leaves only one kind of evidence stays at Watch**, such as somebody who tries
  passwords for days and is seen in logs only.
- **A vote is only as good as who saw it.** If the other end is ours, such as a decoy,
  the exchange took place. If it was only seen on a mirror port, somebody on the
  same segment may have forged *both* sides of it. Reports that arrive over UDP can
  be forged, too. Which events may vote is up to the caller.
- **A planted login can be made up** in the name of an innocent host: by a decoy that
  was taken over, and by somebody who takes over that host's address on the local
  network (ARP spoofing, or while its owner is off). The same goes for a vote.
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
