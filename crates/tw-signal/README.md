# tw-signal

What a device, an account or a pair of devices does, as series by hour and minute, and
what is unusual about them over days and weeks. The heads of the source files say how
each part works; results are in `docs/status/S1.md`, `S2.md`, `S3.md` and `S8.md`.

| Part | What it does |
| --- | --- |
| `Book`, `Store` | keeps the series, a file for each day |
| `Baseline` | what is usual for an hour of the week, worked out when asked |
| `Watcher` | what is missing (S2), and who sends more day after day (S3) |
| `Memory` | whether a device is still what it was (S8) |

## Habits that are locked

A baseline that is worked out anew each day follows whatever changes slowly. `Memory`
learns what is usual once, **locks it**, and compares the last 14 days with it once a day.
`hushwatch-engine` does so if `[habits]` is switched on.

```rust
use tw_signal::{Feature, Habits, Memory};

let memory = Memory::open(&state, Habits::default(), &book)?;  // after the book
// Every second or so. Judges one day that is over; true: there are more, call again.
// On a copy, so events go into the book meanwhile.
while memory.look(&book, waits, now_micros, Instant::now()) {}
let new = memory.reports();     // written to the file first
index.store(&new.reports)?;
memory.stored(&new);            // only when the index has them
memory.save();
// What was reported under this rule, and nothing else. Returns how far off it is.
memory.accept(&key, "habit_changed", "ann", "new backup", now_micros)?;
// Anything else has to be named. This shows first how far off each feature is.
let off = memory.present(&key);
memory.accept_also(&key, &[Feature::Queries], "ann", "new resolver", now_micros)?;
memory.status();                // numbers only
```

### What is compared

| Counted by hour | Rests on | Report |
| --- | --- | --- |
| completed TCP connections; data sent to the outside | TCP connections in which both sides sent data | `habit_changed` |
| connections begun; different addresses asked; DNS lookups; failed sign-ins of an account | what a lone packet, or anybody who tries a name, can add to | `habit_changed_unproved` |

Each hour of the last 14 days is compared with its own band: the 5th to the 95th
percentile of that hour of the day in the reference, apart for working days and the weekend, and
after 90 days for each hour of the week. The hours outside are counted, and from a fixed
number on it is told. The report says how many, at which times of day, and what the limit is.
The same settings hold for every device.

All reports have low confidence. The two kinds have names, notes and references of their
own: what may be forged changes nothing about what is proved. One thing is left out: when more
completed connections were told, the connections begun in the same hours, or an hour earlier, are the
same ones. They are counted in the status (`explained`). If 60 hours or more are left that this does
not explain, they are told.

### When a reference moves

- It is locked after 14 days that are known from end to end, with 8 working days and 4 of the
  weekend among them. The day on which the device was first seen is not used.
- It becomes finer 28 days after that day, from more days, and after 90, split into the hours of the
  week: if in each fortnight since then few hours (`fit`) were outside of the *first* one.
  Nothing can be usual by the finer one that is outside by the first. So slow changes do not
  add up in it.
  An hour of the week of which too few are known keeps the band of the first one.
- Apart from that only `accept` and `accept_also` move it. They ask who and why, and write both down
  with the time, the features and how far off each was. They learn from the next day on, and the old
  reference stays until the new one is there.
- `accept` takes only what was reported under one rule. So whoever provokes a harmless report
  that may be forged gets nothing proved accepted with it. The report about completed connections says
  that those begun are accepted with it, unless they were told by themselves.
- It goes after 90 days without a sign of the device, if others were seen on these days.

### Who has a place

- A device with completed connections on three days (`established_days`). Lone packets in the name of an
  address do not count.
- An account with events on three days. A name that was tried once has none. **Nothing counts as a
  sign-in**: the series tell failed sign-ins from other events, but not which of these is a success.
  A rule that sums up failures (`authentication_failures`) is another event, too.
- **Whoever has a place is never pushed out**, neither a device nor an account. Somebody new who finds none
  is not learned. That is told once a day while it lasts, as `habits_full`, with the number of devices and
  accounts and without names.
- **A name that is not tried again leaves after 90 days at best and 180 at the latest.** An account loses its
  place when it was seen on fewer than three days of the last 88 and all of these are known from end to
  end. If anything is missing it stays: the series were deleted, or more names were tried than there is room
  for in the series. After 180 days without any sign it goes whatever is known. A name that is tried again
  keeps its place, like a real account.
- **Nobody goes because the sensor was away.** Only days on which another account, or another device, was seen
  count as silence, and there have to be 90 of them. In a home with a single device it therefore never goes.
- The status counts devices (`without_room`) and accounts (`accounts_without_room`) that found no room,
  and those seen too seldom (`too_seldom`). It cannot say which of the names are real.

### What it does not say

- Days on which the sensor was away, also for a part of them, are unknown: they are neither
  learned from nor judged. With fewer than 8 known days of the last 14 nothing is said.
- Hours with less than usual are only counted, unless `less` is set: it mostly means a holiday.
- Three or more devices on one day are one report that names them.
- What was told is told again if later there are as many hours more as the limit, or after a
  break of 30 days. This holds for each feature and direction by itself. So one change can
  lead to several reports, on the days on which each feature reaches the limit.
- It gives no device a number for how good or bad it is.

### Settings

`[habits]` of the engine, which needs the series. There it is off unless `enabled` is set.

| Setting | Default | Meaning |
| --- | --- | --- |
| `enabled` | true; in the engine false | |
| `learn_days` | 14 | whole days to learn from |
| `known_days` | 8 | whole days that must be known of the last 14 |
| `beyond_percent` | 75 | an hour is outside if it is so much beyond its band |
| `hours` | 60 | so many hours outside, of the 336 of 14 days, are told |
| `fit` | 0.5 | a reference becomes finer if up to this part of `hours` was outside; 0: never |
| `less` | false | tell hours with less than usual, too |
| `least_events`, `least_failures`, `least_mb` | 5, 1, 0.1 | hours with fewer make no difference |
| `places` | 1000 | devices, and as many accounts |
| `established_days` | 3 | days with a sign before one is taken; an account with fewer in 90 days loses it |
| `settle_minutes` | 60 | how long after midnight a day is judged |

Lower numbers find changes earlier and report ordinary life more often. Both are measured in
`docs/status/S8.md`. The 95th percentile of ten days is just the most there was, so without
`beyond_percent` ordinary weeks are often outside.

### Limits

- **What was there in the first two weeks is usual**, also if it was an attacker.
- **It knows addresses, not devices.** If an address goes to another device, that is a change, and
  somebody has to accept it. An address in use for a few days only is not learned.
- **Whoever forges both sides of a connection** can add to what counts as proved. Somebody who
  completes connections under many addresses on three days takes places of devices.
- **Whoever tries enough invented names on enough days can fill the free places of accounts.** Accounts that
  appear later are then not learned until places are free. This also holds for the first two weeks: names
  that are tried on three days before a real account is learned take places too. Accounts that were learned
  are safe, and `habits_full` tells it. The same holds for devices and completed connections under many
  addresses.
  Counting successful sign-ins would help, but only in part: the machine that reports a sign-in writes that
  event itself, so whoever controls one can report successes, as well as failures, of any name.
- **Slow growth is found late**: once there is almost twice as much. See the status file.
