# Decoys

Three decoy devices for a home or small network. Nobody has a reason to visit
them, so any contact is worth a look.

| Decoy | Pretends to be | Open TCP ports |
| --- | --- | --- |
| `nas` | a second NAS | 21, 5000 |
| `dev` | a forgotten Linux machine | 22, 6379, 9418 |
| `pc` | a Windows PC with Remote Desktop | 135, 445, 3389 |

Each is [OpenCanary](https://github.com/thinkst/opencanary) behind a small
sentry, which installs the decoy's firewall and sees first packets. The watcher
writes what happened to `events/events.jsonl`. It blocks nobody, and hushwatch does
not read this file.

Use it only on a network that is yours or that you are allowed to watch.

## Try it

```
python3 -m unittest discover -s tests     # logic, without Docker
tests/smoke.sh                            # the decoys, on a private Docker network
```

The smoke test touches no real network. It needs a free subnet in 198.18.0.0/16
and finds one itself.

## Set it up

You need Linux with Docker and Docker Compose, and wired Ethernet: many Wi-Fi
adapters and access points refuse several MAC addresses on one connection. Docker
does not support macvlan in Docker Desktop or rootless mode.

1. `cp env.example .env` and change **every** name, address, MAC and account name.
   Whoever reads this repo knows the examples, so the decoys do not start while
   one of them is left: `docker compose logs` then names it. The addresses must be
   unused and outside your DHCP range.
2. `mkdir -p events`, which must be writable for `PUID`.
3. `docker compose up -d --build`
4. From **another** computer, open `http://<NAS_IP>:5000` and look into
   `events/events.jsonl`. With macvlan, the machine that runs the decoys cannot
   reach them itself.

`docker compose -f compose.yaml -f compose.webhook.yaml up -d` also sends alerts as
JSON with a readable `text` to `WEBHOOK_URL`. It gives the watcher a network, not
the decoys. Alerts are limited for each decoy, and those with a `confirmed` part
apart from the others: forged packets cannot use up their room, and they wait for
their turn, or for a receiver that is away, while others are dropped. How many were
not sent is told in the next one (`not_sent`). What waits is lost if the watcher is
restarted; `events.jsonl` has all of it.

Keep `.env` to yourself. Never put a real password or real data into a decoy.

## Events

One JSON object per line. `charge` says how much it weighs, `confirmed` how much of
that rests on an exchange in which the source received our answers. The rest could
have been sent in somebody else's name.

| `kind` | Meaning | `charge` | `confirmed` |
| --- | --- | --- | --- |
| `touch` | first packet of a source, and again after 5 quiet minutes | 4 | 0 |
| `sweep` | it tried three more ports | 4 | 0 |
| `interaction` | a service was used | 2 | 2 |
| `login_attempt` | FTP, web, SSH or Redis login, or Remote Desktop with a name | 6 | 6 |
| `lead_used` | a login with a name from `HONEY_USERS` | 16 | 16 |
| `flood` | so many sources (`dropped`) came and went without a `touch` of their own | 0 | 0 |
| `suppressed` | so many more events of the kind `of` from this source, or from many if it is `null` | 0 | 0 |
| `unreadable` | so many lines, or whole log files, could not be read | 0 | 0 |
| `tree_silent`, `tree_recovered` | a decoy stopped or began to answer | 0 | 0 |

Sources in `ALLOW_SRC` are recorded with `allowlisted: true` and a charge of 0. The
same line of a log always gives the same `id`. `user` and other text come from the
visitor: treat them as such wherever you show them.

## Safety

- A decoy answers and never begins a connection. The firewall in its own network
  lets only replies out, and no IPv6. The decoy starts only once that is on, also
  when Docker starts the containers in another order, and it ends with it.
- The decoys run without privileges on a read-only file system. The sentry gives
  its privileges up after the firewall is on.
- Passwords stay in memory: in OpenCanary's log, which is on tmpfs. They are not
  copied to the events, and nothing a decoy prints is kept by Docker. If the
  machine swaps, tmpfs can reach the swap space.
- Memory, processes, logs and tables have limits. Forged sources and noisy visitors
  are counted and cannot push others out.
- A decoy that was taken over can write what it likes into its own log. The watcher
  opens regular files only, checks every field, and reads on from the other decoys.
  If it stops making progress for a minute, it ends and Docker starts it again.
- Images are pinned by digest. The Alpine package `iptables` in the sentry is not.

## Limits

- **A password typed where the account name belongs** is recorded as `user`.
- SSH logins with a key are only seen as `interaction`: OpenCanary does not report
  them as logins. It reports only the name in a Remote Desktop request, and that a
  name was sent does not mean that a password followed.
- Some logins break OpenCanary before it reports them: a web login with a name
  that is not UTF-8 gives a `touch` only, and an SSH client that sends its version
  and its `libssh` key exchange in one packet gives an `interaction`.
- A web login that is itself larger than 3 MB is cut off or counted as
  `unreadable`; the decoy then starts again with an empty log.
- A connection that is opened and closed without a word may give a `touch` only.
- What does not address a decoy is not seen: a passive listener, an ARP scan, IPv6.
- `sweep` counts ports of one decoy, not visits to several.
- Somebody on the same network segment who takes over another address (ARP
  spoofing) can complete an exchange in its name.
- A flood can fill the machine's table of connections or a decoy's log. The sentry
  has its own log and goes on; the decoy may miss logins meanwhile.
- A decoy that was taken over can make up visits from any address, confirmed ones too.
  Its firewall still holds, as the sentry has it.
- After a login with an unusually long name (`cut: true`), only the kind and the
  source are recorded: it is not compared with `HONEY_USERS`.
- After a crash of its sentry a decoy is away for about half a minute. Docker starts
  it again only if the sentry is back within 20 seconds, and gives up otherwise.
  Whenever a `tree_silent` is not followed by `tree_recovered`, also after a reboot:
  `docker compose up -d --force-recreate`.
- Somebody who looks closely can tell that these are decoys.
