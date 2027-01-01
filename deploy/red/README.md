# Red tests: what did hushwatch notice?

You test your own network from a computer kept for that (here "the red node"), against
another computer of yours. Afterwards this tells for each step whether hushwatch reported
it, with which report, how soon, and what was missed.

Test only what is yours or what you are allowed to test. hushwatch brings no tools for
attacks and starts none: you run your own, and `red-step.sh` writes down when.

The red node cannot reach hushwatch, and should not. You carry one file from it by hand.

## Once

- **On hushwatch's machine**, with hushwatch running: `deploy/scorecard.sh build`
- **On the red node**: copy `deploy/red/red-step.sh` there. It needs only `sh`.
- The red node's address has to count as inside, or its scans are not looked at. As it comes,
  hushwatch takes `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7` and `fe80::/10` for
  inside, and `deploy/engine/engine.toml` has no line for it. Only if the red node has another address,
  add a section there with all your networks, as it replaces the list above:
  `[rules]`, and below it `internal = ["192.168.0.0/16", "203.0.113.0/24"]`.
- Its address must not be in `ignore_sources` there. If that has other addresses, see
  `--ignore-sources` below.
- Let both computers set their clocks from the network, if the red node may do that.

## Each time

**1. Start the watch** on hushwatch's machine, a few minutes before the first step:

```
deploy/scorecard.sh watch
```

Leave it running. It should say "hushwatch is running, and this is being written down".
hushwatch keeps only its latest status and does not store when a report came in. So
without the watch, no step can be called missed, and no time until a report was stored
can be given.

**2. Compare the clocks.** On hushwatch's machine, let a clock run in a second window:

```
watch -n 0.2 date -u +%Y-%m-%dT%H:%M:%SZ
```

On the red node, `./red-step.sh clock`. Type a time that will come in a moment, and press Enter
when the other clock shows it. If your hand is not that quick, say within how many
seconds: `./red-step.sh clock 10`. After a long test, do it once more.

**3. Do the steps** on the red node. The command comes after `--`:

```
export RED_SOURCE=192.0.2.66            # its own address
./red-step.sh run -l "Port scan, fast" -k port-scan -t 192.0.2.10 -- YOUR-COMMAND ITS-ARGUMENTS
```

What is written down is the label, the kind, the addresses, the start, the end and the exit code.
**The command and what it prints are not**: they can hold passwords. So do not type
a password into the label either.

| Option | |
| --- | --- |
| `-l` | a label, for you |
| `-k` | the kind of step, see below |
| `-s` | address of the red node, or several with commas; or `RED_SOURCE` |
| `-m` | hardware address of the red node (or `RED_MAC`), such as `00:00:5e:00:53:42`. Some reports about devices name only that. Without it, hushwatch's own record of devices is asked who had the address |
| `-t` | targets: addresses, networks such as `192.0.2.0/24` or names, with commas. No ports, ranges, `*` or links. Reports know addresses, so give those: a name cannot be compared |
| `-e` | only if you expect a certain report: its name, such as `port_sweep`. Then only that one counts as caught |

Options that cannot be read are refused before the command runs, and nothing is written down.

The command is a program with its arguments. Words of the shell, such as `cd` or `|`, need
`sh -c '...'`. It gets your own settings (`umask`, `LC_ALL`), not those of the script.

Leave **ten minutes between two steps of the same kind**. After a report, hushwatch is
quiet about the same source for that long, even if the next target is another one.

**4. Wait** 15 minutes after the last step (75 after a `new-device`), then stop the watch with
Ctrl-C. A connection is only looked at when it has ended, and a report can take minutes.

**5. Carry the journal**, `red-journal.txt`, to hushwatch's machine, into
`deploy/local/scorecard/`. Git ignores that folder. Then:

```
deploy/scorecard.sh table red-journal.txt
```

It shows the table and writes it to two files next to the journal: `card-….txt`, and
`card-….json` for programs. Only you can read them. They hold addresses of your network: do not
put them into a repository.

## Kinds of steps

| Kind | Reports that fit | |
| --- | --- | --- |
| `port-scan` | `port_sweep` | from 40 ports in a minute |
| `host-scan` | `host_sweep` | from 40 computers in a minute |
| `login-attempts` | `spraying`, `stuffing` | from 8 accounts, or 8 sources for one account, in ten minutes. Needs logs of the target in Wazuh |
| `decoy` | `canary` | the decoys of `deploy/decoys` send their alerts themselves, and those are not in the index: look there too. Never called missed unless that very decoy was seen to work, see below |
| `listed-address` | `list_hit`, `signature` | `list_hit` needs a hushwatch that has lists of known bad addresses, with `[lists]` switched on in `deploy/engine/engine.toml`. Without them only a signature of the sensor could report it. Never called missed, except with `-e`, see below |
| `new-device` | `new_device`, `device_returned` | these name only the hardware address, see `-m` |
| `new-connection` | `new_contact` | only after 14 days of learning. `new_service` does not fit: it tells who answered, and not who asked. It is listed, and you decide |
| `regular-contact` | `regular_contact` | takes days; off by default |
| `slow-upload` | `slow_upload`, `slow_upload_udp` | takes days; off by default |
| `log-message` | `new_message`, `rare_message` | only after 14 days of learning |
| `other` | none by itself | what was reported is listed, and you decide |

The limits are those of the settings as they come. A report that joins one of these with a signature
(`signature_and_…`) fits, too.

## What the results mean

| Result | Meaning |
| --- | --- |
| caught | a report shows it: the red node did it, at that time, and to that target. Reports about devices as such (`new_device`, for example) never name a target; if so, that is said |
| caught, or another step | the steps overlap, and the report fits another one just as well |
| reported, target unclear | a report fits, and the journal has the target by name only (or none of its addresses fits, and there is a name, too). The report's address is shown: is it your target? If yes, it was caught; next time give the address. Also if a report about a decoy or logins shows another address, only a name, or nothing, see below |
| covered by earlier report | the same was reported a short time before, or is only told once. No second report was due, and whether this step alone would have been reported is not known |
| still learning | that part of hushwatch needs days to learn what is usual, and they were not over |
| MISSED | hushwatch was seen working before, during and after the step, with new lines from each source it needs, had read everything of that time, and reported nothing that fits. Nothing came that could not be placed |
| not known | none of the others can be said; the reason is given |

MISSED is only said if nothing speaks against it. So "not known" is common, for example if a report came
that does not say who it is about, if a sensor's clock seems wrong, if a source had nothing new at that time, if hushwatch was started
again, or if a report was held back and it cannot be seen of whom.
The reason is with the step, and such reports are listed under "came at that time, and may belong to the
step or not".

**Short steps and quiet sources.** hushwatch tells its counts every 30 seconds. Each source that it reads and
that could see the step must have a new line in the time between two of these that holds the step.
If a short step lies in one such time and one source had nothing new in it, the step is
"not known", also if another source did. Longer steps are "not known" if a source had nothing new for all of
the step, or for more than two minutes at a stretch. This is strict on purpose: nothing shows whether a source was
quiet or dead. If a sensor speaks rarely, let the step last for some minutes, or let other computers use the
network meanwhile.

**Signatures and lists.** These can speak about what the red node asked, or about the answer that came to it. An
answer counts if its other end is a target. If the target is a name, the result is "reported, target unclear", with
the address of the other end. Without any target the step is "not known": it can also be a connection from outside that has
nothing to do with the step. So give the target as an address.

**Decoys.** A decoy speaks only when somebody touches it, and hushwatch's counts do not say which one did. So
a step with `decoy` or `-e canary` is only called missed if a report shows that this very decoy was touched
by another computer during the step. For that the target has to be the one address that the decoy
itself gives, and many give only an inner one. Otherwise it is "not known".

**Decoys and logins with another address.** A decoy often knows only an inner address of its own, and the log of a
login often has only the name of the machine. Then the step is "reported, target unclear", and never missed for that. The
report is listed with the address or name that it shows. Compare that with your decoy or machine: if it is the same, the step was
caught. For the next time you can give the address that the decoy knows as a target, too: `-t 192.0.2.10,198.51.100.9`.
One of them in the report is enough for "caught". "MISSED" needs a sign of life from each target, though, so for
that give only the address that the decoy itself knows.

**The exit code.** It matters only where a step would be called missed. 126 and 127 mean that the command was not started,
and a number above 128 that it was broken off (130 is Ctrl-C). Then the step is "not known". Some programs end with
such a number by themselves (`ssh` with 255, for example), and nobody can tell the two apart. If you know
that the step took place, write `exit = 0` for it in the journal. Any other number except 0 is
only noted with the step, also 124, with which `timeout` ends a command.

**Lists.** Which addresses were on a list at the time of a step is not in the index, so no step is called missed
for want of a `list_hit`. If this hushwatch has no lists, or they are switched off, the table says so.
A `listed-address` step can still be called missed with `-e signature`, or with `-e` for another report that needs no
list, such as `-e port_sweep`.

A step with `-e` for a report that depends on what was learned before (all but `canary`, `spraying`,
`stuffing`, `host_sweep`, `port_sweep`, `late_events`, `signature` and those joined with a signature), or that this program does
not know, is never called missed.

"Something else was reported" lists reports about the same computers at that time which do not fit.
They do not count as caught. Reports about the red node without any step are at the end.

With each report are up to three times, each from–to, as exact as the clocks allow:

- from the start of the step to the event that made hushwatch report. For a scan that is the
  connection that reached the limit;
- from the start of the step until the report was stored, and
- from that event until the report was stored. These two need the watch.

A time below zero means that the clocks are not known well enough, or that it was
something else.

**What it cannot tell:**

- Whether the sensor saw a step that was missed. What the sensor sees is not stored, only reports and
  the alerts of Wazuh. If an alert shows the red node at that time, the table says so. The sensor may
  be placed where it does not see traffic between two computers of one subnet. If there are only
  flow records of a router, such a step is not known.
- Whether new lines of a source are really new. hushwatch counts lines and does not tell how old the
  events in them are. A source that hands in old ones after a break looks as if it were working.
- Whether one of several files of the same sensor stands still while others go on.
- Whether the red node has another address that is neither in the journal nor in hushwatch's
  record of devices. A report about that one counts as about another computer. A report about a hardware address
  that is not in the journal does so only if the record of devices shows that device
  with another address at that time. If that record cannot be read, no step is called missed.

## The journal by hand

It is plain text, and you can write or correct it with any editor. Times need a zone (`Z` is UTC),
and are those of the red node:

```
[clock]
here = 2026-12-27T10:00:00Z
hushwatch = 2026-12-27T10:00:04Z
within = 3

[step]
label = Port scan, fast
kind = port-scan
source = 192.0.2.66
target = 192.0.2.10, 192.0.2.11
start = 2026-12-27T10:05:00Z
end = 2026-12-27T10:05:42Z
```

`expect`, `exit` and `mac` are optional. A line that begins with `#` is ignored. A step with a line that makes
no sense is not used: it is shown as "not known", with the number of the line. `[begun]` is
written before the command runs, so that a step is not lost if the red node is switched off
meanwhile; to use such a step, write a `[step]` for it with the same `id` and an `end`.

## Options

`deploy/scorecard.sh help` shows all. The ones you may need:

- `--clocks-within 5`: you did not compare the clocks, but know that they differ by at most 5 seconds.
- `--quiet-secs`: if you changed `quiet_secs` under `[rules]`.
- `--ignore-sources 192.0.2.200,192.0.2.201`: what `ignore_sources` in `[rules]` has. hushwatch only
  counts what it left out, and not of whom. Without this option no step is called missed while that count
  grows.
- `--wait`: how many seconds after a step a report may come, if you do not want to wait for the usual time.

The program signs in as `reader`, who can only read, and refuses `admin`, `engine` and `owner`. Results
are only written where git ignores them, or outside of a repository. It checks the
certificate of the index. Nothing in hushwatch reads its results.
