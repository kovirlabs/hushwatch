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
**Nothing in hushwatch calls it yet.**

```rust
use tw_signal::{Habits, Memory};

let memory = Memory::open(&state, Habits::default(), &book)?;  // after the book
// Every second or so. Judges one day that is over; true: there are more, call again.
while memory.look(&book, waits, now_micros, Instant::now()) {}
let new = memory.reports();     // written to the file first
index.store(&new.reports)?;
memory.stored(&new);            // only when the index has them
memory.save();
memory.accept(&key, "ann", "new backup", now_micros)?;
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
own: what may be forged changes nothing about what is proved. While something proved
is known about a device, the unproved is not told as well.

### When a reference moves

- It is locked after 14 days that are known from end to end, with 8 working days and 4 of the
  weekend among them. The day on which the device was first seen is not used.
- It becomes finer 28 days after that day, from more days, and after 90, split into the hours of the
  week: if in each fortnight since then few hours (`fit`) were outside of the *first* one.
  Nothing can be usual by the finer one that is outside by the first. So slow changes do not
  add up in it.
- Apart from that only `accept` moves it. It asks who and why, and writes both down with the
  time. It learns from the next day on, and the old reference stays until the new one
  is there.
- It goes when no series of the device is left, after 90 days without a sign of it.

### What it does not say

- Days on which the sensor was away, also for a part of them, are unknown: they are neither
  learned from nor judged. With fewer than 8 known days of the last 14 nothing is said.
- Hours with less than usual are only counted, unless `less` is set: it mostly means a holiday.
- Three or more devices on one day are one report that names them.
- What was told is told again if later there are as many hours more as the limit, or after a
  break of 30 days.
- It gives no device a number for how good or bad it is.

### Settings

Meant for `[habits]`. It needs the series.

| Setting | Default | Meaning |
| --- | --- | --- |
| `enabled` | true | |
| `learn_days` | 14 | whole days to learn from |
| `known_days` | 8 | whole days that must be known of the last 14 |
| `beyond_percent` | 75 | an hour is outside if it is so much beyond its band |
| `hours` | 60 | so many hours outside, of the 336 of 14 days, are told |
| `fit` | 0.5 | a reference becomes finer if up to this part of `hours` was outside; 0: never |
| `less` | false | tell hours with less than usual, too |
| `least_events`, `least_failures`, `least_mb` | 5, 1, 0.1 | hours with fewer make no difference |
| `places` | 1000 | devices, and as many accounts |
| `settle_minutes` | 60 | how long after midnight a day is judged |

Lower numbers find changes earlier and report ordinary life more often. Both are measured in
`docs/status/S8.md`. The 95th percentile of ten days is just the most there was, so without
`beyond_percent` ordinary weeks are often outside.

### Limits

- **What was there in the first two weeks is usual**, also if it was an attacker.
- **It knows addresses, not devices.** If an address goes to another device, that is a change, and
  somebody has to accept it. An address in use for a few days only is not learned.
- **Whoever forges both sides of a connection** can add to what counts as proved.
- **Slow growth is found late**: once there is almost twice as much. See the status file.
