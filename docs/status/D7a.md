# D7a: signature hits as evidence (detection 7, Suricata's part)
Machine: PowerEdge R440 (VM with 24 processors, Ubuntu, kernel 7.0.0-48, rustc 1.95.0)   Date: 2026-12-24

The first half of detection 7 in the spec: signature hits, promoted when they
coincide with another detection on the same entity. Sigma is not in it. Only
log: nothing is blocked and nobody is notified. Tested with generated events
and invented signatures; it does not run in the prototype yet.

Before this, no rule looked at a Suricata `alert`: it was read, and counted
under `not_used` as `not_relevant`.

## Built

- `tw-rules`, module `signatures`: hits of Suricata, and Wazuh rules named in
  the configuration, kept as evidence for both ends (address, and hardware
  address where one is known) and for the connection (Community ID).
- Reports `signature_and_canary`, `_spraying`, `_stuffing`, `_host_sweep`,
  `_port_sweep`, `_late_events`, `_new_message`, `_rare_message`, and
  `signature` for the few that count by themselves.
- `[rules.signatures]` in the configuration (`Settings` in `signatures.rs`), and
  `rules.signatures` in the engine's status: hits by severity, how many were in
  a followed connection, what was only counted and why, what the limits cost,
  and the most frequent signatures.
- `hushwatch-engine`: tells the rules when a message is new or rare. The
  catalogue remembers the last 200 such lines of a source, so that they count
  again when they are read again after a restart.
- `deploy/`: UniFi's threat events by rule id; `count-signatures.json`; the sensor's
  Suricata writes hardware addresses, because UniFi's honeypot often names a
  device by nothing else.

## Decisions taken here

- **Dated like the other finding.** The report has the time of the other rule's
  finding, not of the hit, so it gets the same id whichever comes first, also
  when it is found again after a restart.
- **One report for each finding of another rule**, for its entity and 10
  minutes. So there are never more of these reports than findings of the other
  rules. It is stored again under the same id when the signatures have
  doubled, when a worse one comes, and once 20 minutes after the finding.
- **Alone** only with severity 1 *and* a category that says that something has
  succeeded or that malware is talking (seven names, from Suricata's list of
  categories). Severity 1 alone also covers attempts and breaches of company
  policy: anyone outside can cause the first, and the second is daily life in
  a home.
- **Not evidence**: Suricata's remarks about odd packets ("Generic Protocol
  Command Decode") and "Not Suspicious Traffic". A mirror port that loses
  packets makes the first all the time. Counted.
- **Forged senders.** A hit is strong only in a TCP connection of which Suricata
  read the content; it does that only after a whole handshake. The numbers of
  packets prove nothing, since a server also answers a forged opening packet.
  Weaker evidence is reported too, one step lower, and says so: a lookup of a
  malware domain is a single UDP packet and worth knowing.
- **Confidence** is that of the other finding with a strong hit of severity 1 or
  2, but at least medium, and one step lower otherwise. It is never raised above
  the other finding's for a sweep or a canary: a scan and the signature for that
  scan are one observation and not two.
- **Both ends count.** Somebody attacked who then starts to scan is the case
  that matters most.
- **Window of 10 minutes**, as for the other rules, and below the 15 minutes
  that the engine reads again. Hits are kept for longer than that, for findings
  that come late.

## Gate results

check | result | command that produced it
--- | --- | ---
Every promotion (canary, spraying, stuffing, both sweeps, new and rare message), hit first, last or between, inside and outside the window: once or not at all, the same id in every order | pass | `cargo test -p tw-rules --test signatures`
A flood of signatures, forged senders, or findings of another rule: within the limits, hides no coincidence and no hit that counts alone; what is let go of is counted | pass | same
A later version of a report is never weaker, also when its hits are forgotten | pass | same
`ignore_sources`, canaries, hostile names, hardware addresses, odd events | pass | same
Reading again from 15 minutes before any place gives the same reports | pass | same (`reading_again_from_any_place_makes_no_other_report`)
The real program killed 14 times, with two files and an index that fails now and then: 112 pairs, each reported under one id | pass | `cargo test -p hushwatch-engine --test delivery`
A new message read again after a restart is told to the rules again | pass | `cargo test -p hushwatch-engine --test catalogue`
The count by rule, day, host and signature | pass | `cargo test -p hushwatch-index-server --test api can_be_counted`
Suricata 8.0.8 writes hardware addresses with the new option | pass | by hand, on `testdata/` with an invented rule, in a container of its own
`signature_and_late_events` | not tested | that rule's finding takes the same path as the others
Cost | see below | `cargo run --release -p tw-rules --example signatures -- MACHINE`
Two weeks of false alarms | open | see "How the two weeks will be counted"

An automated review of the first version found that many findings could hide a
hit that counts alone, and that an update could make a report weaker. Both were
reproduced by a test that failed, and fixed, with two more of the same kind: a
signature that came back with a worse severity was not looked at again, and a
host full of worse hits let go of one that counts alone at once.

Cost for each event in the rules, on one core, from
`runs/r440-vm/2026-12-24-signature-hits.json` (other builds were running on the
machine): 7.2 us for a signature seen before, 15.5 us if it is always another
one between the same hosts, 14.2 us if the sender is always another one. A
connection costs 6.6 us, and 6.3 us after a flood of forged senders. Reading the
line of a hit costs 10.9 us. A flood that fills all four parts (31,988 hits of
3,188 hosts) took 26 MiB.

## What a flood can do

- **The same signature again** is folded and counted.
- **Thousands of signatures between two hosts**: 64 are kept for a host. Mild
  ones make way first, those that count alone last, and of equal ones the first 32 and the latest 32 stay.
  Between them a signature of the same severity can be lost by name; the report
  says that there were more kinds than could be kept, and counts them.
- **Forged senders**: followed connections and single packets, inside and outside
  hosts, have a quarter of the room each. Forged packets push out only other
  single packets. That can be a real lookup of a malware domain. It is reported
  as `table_full` for `rule:signature`.
- **Framing somebody**: a forged hit makes no report by itself, except in the
  seven categories, where it has low confidence and says so; at most 100 hosts
  in 10 minutes. If the victim has a finding of its own at that time, the
  forged hit is added to it, marked in the same way. Whoever can answer in the
  name of the victim, on the same network, can also forge a connection.
- A canary is reported as before, whatever the hits do.

## Known limits

- **After a restart** the engine knows what it reads again (15 minutes). A hit
  and a finding whose lines lie further apart than that, because one came
  late, are not matched if the engine was restarted between them. A report that
  is made again can name fewer signatures than before, and replaces the
  stronger version: "never weaker" holds only while the engine runs. If the same canary is
  touched again and again, or a scan goes on, and the engine is killed, the
  finding can be reported again with a later time, and so can its match: as with
  all rules here.
- Two sources can be read in another order after a restart. That changes nothing
  here if each pair stands by itself; with several findings of one rule about
  one host within 10 minutes the time of the first one read is taken.
- A signature that a device sets off all day coincides with everything that is
  found about it. That is the false alarm to expect. Two weeks of counts show
  which, and `ignore` takes them out.
- A finding is tied to at most 1,000 hosts, and a host to at most 16 findings of
  each rule at once; the oldest makes way. Both are counted and lead to
  `table_full`.
- Of the original events in a report, only the worst hit's is sure to stay in a
  later version.
- After a crash, only the last 200 new or rare lines of a source are matched
  again.
- A new message is matched by the addresses it names and that of its agent. If
  it names none, as many syslog lines of other devices, it is not matched.
- What a hit says of a hardware address behind a router is the router's. It is
  only used for inside addresses; between two inside networks it can still be
  wrong.
- Hits that found no match are not stored anywhere to search, only counted.

### How the two weeks will be counted

1. Update the engine and the sensor, with `HW_KEEP_DAYS` above 14.
2. After 14 days run the query (`deploy/README.md`, Signature hits). It gives
   reports by rule, confidence, day, host and signature.
3. Evan says which were worth a look. The rest are the false alarms. Reports
   with new messages begin only when T3's 14 days of learning are over.
4. Write here: reports for each day and rule, how many were worth a look, and
   which signatures went to `ignore`.

## Corrections to the spec

- The spec names a "Suricata block-class rule" as high confidence by itself.
  Here such a hit has medium confidence at most, until false alarms have been
  counted.

## Open questions for Evan

1. Is 10 minutes enough? An hour would catch slower attackers; it needs
   `replay_secs` above an hour too, and brings more chance matches.
2. Should hits without a match be stored for searching?

## Requests for other repos

- None.
