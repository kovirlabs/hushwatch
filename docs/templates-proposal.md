# Proposal: message templates and shared time summaries

Date: 2026-12-24   Status: **approved by Evan, 2026-12-24**, as written.

## Why

Many alerts are the same message with other values in it. Someone reading the
timeline has to see through that by eye, and a detector cannot say "this kind
of message has never been seen here before".

A **template** is the message with its changing parts replaced:

    Failed login for bob from 192.0.2.5 port 51515
    Failed login for <user> from <ip> port <n>

With a template number on every alert, the search page can fold repeats into
one row, and the engine can mark what is new or rare.

A trial on the prototype's own alerts, with seven simple masks, showed two
things. Generic rules, such as Wazuh's rule for unknown problems, shrink from
thousands of different lines to a handful of templates. UniFi CEF lines do
not, because device and client names are left in. Names need handling of their
own. (The figures come from a real network, so they are not kept in this
public repo. Generated data must repeat them before any figure is published.)

## Goals

1. Every alert has a template number that is the same after a restart and on
   another machine.
2. The search page can group by template and show its count, first and last time.
3. The engine reports a template never seen before, and scores rare ones.
4. Counts over time are computed once and used by both search and detection.

Not goals: a language model, vectors, understanding what a message means, or
blocking anything. All of this is log-only.

## Approaches considered

| | How | For | Against |
| --- | --- | --- | --- |
| **A. Typed masks (recommended)** | A fixed, ordered list of patterns: time, IP, MAC, hash, number, and the value side of `key=value` | Same input, same number, always; every grouping can be explained; one pass | Free-text names are missed unless a decoder has already found them |
| B. Learned templates (the Drain method) | A tree learns which words vary | Finds unknown variables | Numbers depend on the order of arrival and change over time; an attacker can influence what it learns |
| C. Vectors and clustering | Similar messages lie close together | Tolerates different wording | Costly on a Pi, hard to explain, and treats "failed" and "succeeded" as alike |

A fits the rule that detections are deterministic and explained. What A misses
is handled by using the fields Wazuh has already decoded: a decoded user, host
or device name found in the message is replaced by its field name. B stays a
candidate for sources that no decoder covers.

## Design

**`tw-template`, a small crate without I/O.** It takes a message and its
decoded fields, and returns the template text and a number. The number is a
hash of the text and the version of the mask list. A changed list gives new
numbers on purpose, and must not mark everything as new.

**In `hushwatch-index`.** The number is stored in a column of its own when an
alert is written. `_source` is not changed, so the Wazuh dashboard and
Filebeat see what they saw before. Older alerts have no number until they are
indexed again.

**In `hushwatch-engine`.** A catalogue holds each template's text, count, and
first and last time.

- *New*: not in the catalogue, after a learning period (proposed: 14 days for
  each source).
- *Rare*: a surprise score, `-log2((n + a) / (N + a * V))`, where `n` is this
  template's count, `N` all counts of that source, `V` the number of templates
  and `a` a small constant. Old counts fade, so that "rare" means rare lately.

**Time summaries.** Per minute, then hour, then day: counts by template, rule
and agent. They add up, so any time range is a few summaries plus its two
edges. A late event goes into the summary of its own time.

Not settled on purpose: whether they are kept for each index segment or
beside the index. The work on search speed (branch `d9-search-speed`) is
measuring block summaries now, and there must be one mechanism, not two.
Summaries for each segment have an advantage: retention and deleted alerts
need no extra bookkeeping.

## What can go wrong

| Risk | Handling |
| --- | --- |
| An attacker floods the catalogue with new templates | Fixed limits on entries and length, with a share for each source; what is dropped is counted and reported, as `table_full` is in D3 |
| A flood of "new" hides the one that matters | One report for each source and hour, with a count |
| Masks too broad: different events get one number | Tests with pairs that must differ, such as failed and accepted |
| Masks too narrow: names are left in | Tests with generated CEF lines whose names all differ |
| An attack during the learning period becomes normal | Show the list of learned templates for review; canaries do not learn |
| Template text holds a name or secret that no mask caught | It stays on the machine, under the same access and retention as the alerts |

## Steps and gates

| Step | Built | Gate |
| --- | --- | --- |
| T1 | `tw-template` with generated messages | Pairs that must match do, pairs that must differ do; same numbers on x86-64 and ARM64 |
| T2 | The column, and grouping on the search page | Dashboard answers unchanged; cost in writing speed, disk and memory measured |
| T3 | Catalogue, *new* and *rare*, log-only | A generated new message is reported once, a flood stays inside its limits; two weeks of false alarms counted |
| T4 | Time summaries shared by search and engine | Same answers as a full count, including late and deleted alerts; gain and memory measured |

T1 can start at once. T2 and T4 wait for the search-speed branch.

## Decisions (Evan, 2026-12-24)

1. Approach A, in the order T1 to T4.
2. A learning period of 14 days for each source.
3. This comes before D4 (`tw-respond`).
4. Each source (agent and `location`) has its own share of the templates kept in
   an index, so that one source cannot use up the room of another. How:
   `docs/status/T2.md`.
