# Decoys: three devices that nobody has a reason to visit
Machine: PowerEdge R440 (VM with 24 processors, Ubuntu, kernel 7.0.0-48, Docker 29.10.1, Compose 5.8.1)   Date: 2026-12-25

## Built

`deploy/decoys/`, a Docker Compose project of its own beside the other things that
are started from `deploy/`. A NAS, a Linux machine and a Windows PC, made of
OpenCanary (pinned by digest); for each a sentry with the firewall; and a watcher
that writes what happened to files in `events/`. It was started only on private Docker networks
without a way out. No decoy was put on a real network.

- Every event has a charge and how much of it is confirmed. A touch and a sweep
  can be forged, so nothing of them is.
- With one published example name, address or MAC left in `.env`, no decoy starts.
- A decoy runs only while its firewall is on, also when Docker starts the
  containers in another order or a sentry crashes.
- Forged sources, noisy visitors, long lines and full disks have limits, and what is
  left out is counted in an event.
- Time, limits, alerts and files are shared out among the decoys, so that one that
  was taken over cannot use up what the others need. What the watcher finds out
  itself has a place among the alerts that nothing from outside can take.

How to use it is in `deploy/decoys/README.md`.

## Gate results

check | result | command that produced it
--- | --- | ---
Logic: codes of each service the decoys open, hostile text, rotation, restarts, forged sources, full disk, wrong clock, published examples, launcher, and what a decoy that was taken over can write (pipe, link, folder, endless line, false addresses, broken text, millions of short lines): 68 tests | pass | `cd deploy/decoys && python3 -m unittest discover -s tests`
The decoys on a private network, 43 checks: each service answers, each login is seen, nothing typed as a password in events or Docker's logs, 20,000 forged packets, a login of 9 MB and one that fills the log, no connection out of a decoy, start without firewall or with examples refused, crash of a sentry, stop and start of all, a pipe or three million empty lines in the place of a log | pass | `deploy/decoys/tests/smoke.sh`
A sentry crashed eight times in a row: its decoy is back each time, after 27 to 39 seconds. Before the launcher waited for the sentry, Docker gave up on the decoy at the first crash | pass | by hand
A login with OpenSSH 10.2 is reported with its name | pass | by hand
Alerts: 5,000 forged packets before a login keep neither the login nor a planted name back; confirmed alerts wait their turn and for a receiver that is away; all are sent or counted | pass | `python3 -m unittest discover -s tests -k Alerting`
33 faults put in on purpose, one at a time | 29 noticed by the logic tests at first, one more after a test was improved. Not noticed there: a firewall that lets everything out, which the smoke test notices; an anchor in the pattern for long lines; the second look at a log that was just rotated | by hand
25 more in the reading of logs and the alerts | 21 noticed at first, two more after tests were added. Not noticed: the check for a regular file and the safe encoding, each of which has another one behind it | by hand
23 more in how time, limits, alerts and files are shared out | 21 noticed at first, the other two after tests were added | by hand
One decoy at full speed, with the longest names: 9.7 MB of events a day after a first 3.3 MB (84.7 MB and 13.7 MB before the limits were changed), into files of its own that hold 60 MB | measured | by hand, two simulated hours with the clock moved on
Forged packets at full speed: 23 MB a day into the decoy's file of packets, which holds 60 MB | measured | by hand, the same way
The longest look at one log: 146 ms (logins), 9 ms (empty lines) | measured | by hand, on tmpfs, while other work ran on the machine

## Limits

- What OpenCanary does not report, or fails on, is not seen as a login: SSH keys,
  names on the web page that are not UTF-8, some SSH clients that use `libssh` key
  exchange. A password typed as an account name is recorded. The README has the rest.
- Not tested: macvlan on a real network, ARM64, a reboot of the machine, the
  webhook against a real service (a local receiver was used), a flood that fills the table of connections.
- One that was taken over can push its own older events out of its own files, and a
  visitor with hundreds of addresses can use up what is told about logins to one
  decoy. Alerts that wait are lost when the watcher is restarted; the files have them.
- hushwatch does not read the events.

## Requests for other repos

None.
