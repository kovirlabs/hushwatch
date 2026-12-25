# Decoys: three devices that nobody has a reason to visit
Machine: PowerEdge R440 (VM with 24 processors, Ubuntu, kernel 7.0.0-48, Docker 29.10.1, Compose 5.8.1)   Date: 2026-12-25

## Built

`deploy/decoys/`, a Docker Compose project of its own beside the other things that
are started from `deploy/`. A NAS, a Linux machine and a Windows PC, made of
OpenCanary (pinned by digest); for each a sentry with the firewall; and a watcher
that writes `events/events.jsonl`. It was started only on private Docker networks
without a way out. No decoy was put on a real network.

- Every event has a charge and how much of it is confirmed. A touch and a sweep
  can be forged, so nothing of them is.
- With one published example name, address or MAC left in `.env`, no decoy starts.
- A decoy runs only while its firewall is on, also when Docker starts the
  containers in another order or a sentry crashes.
- Forged sources, noisy visitors, long lines and full disks have limits, and what is
  left out is counted in an event.

How to use it is in `deploy/decoys/README.md`.

## Gate results

check | result | command that produced it
--- | --- | ---
Logic: codes of each service the decoys open, hostile text, rotation, restarts, forged sources, full disk, wrong clock, published examples, launcher: 36 tests | pass | `cd deploy/decoys && python3 -m unittest discover -s tests`
The decoys on a private network, 38 checks: each service answers, each login is seen, nothing typed as a password in events or Docker's logs, 20,000 forged packets, a login of 9 MB and one that fills the log, no connection out of a decoy, start without firewall or with examples refused, crash of a sentry, stop and start of all | pass | `deploy/decoys/tests/smoke.sh`
A login with OpenSSH 10.2 is reported with its name | pass | by hand
33 faults put in on purpose, one at a time | 29 noticed by the logic tests at first, one more after a test was improved. Not noticed there: a firewall that lets everything out, which the smoke test notices; an anchor in the pattern for long lines; the second look at a log that was just rotated | by hand

## Limits

- What OpenCanary does not report, or fails on, is not seen as a login: SSH keys,
  names on the web page that are not UTF-8, some SSH clients that use `libssh` key
  exchange. A password typed as an account name is recorded. The README has the rest.
- Not tested: macvlan on a real network, ARM64, a reboot of the machine, the
  webhook against a real receiver, a flood that fills the table of connections.
- hushwatch does not read `events.jsonl`.

## Requests for other repos

None.
