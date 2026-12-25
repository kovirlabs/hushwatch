# Testing the blocker on your own network

`tw-respond` can block one address on the internet for one hour. This page is the
first test of it. Plan about an hour, at a time when nobody else needs the internet
at home. Do the steps in order, and stop when something is not as described.

Words in CAPITALS stand for something of yours. Write the real ones into the settings
only, never into this file.

## What it does, and what it does not

- It blocks **one address from the internet**, for **one hour**. If the same address
  does it again, for a day. Then the block ends by itself.
- It does so for one reason only: somebody logged in at a **canary** (a fake computer)
  **with an account name that you planted**, one that exists nowhere else. Nothing else
  leads to a block, not even a login at the canary with another name. That is only
  written down.
- It never blocks a device in your home. Home addresses are refused, always.
- At first it only writes down what it **would** do. That is called dry-run.

## If something goes wrong

All commands are for the computer that runs hushwatch, in the folder `deploy`. First,
once in each window:

```
alias respond='docker compose -f compose.yml -f respond/compose.yml --profile respond exec respond tw-respond'
```

| You want to | Type |
| --- | --- |
| see what is blocked and why | `respond list` |
| undo one block | `respond undo ADDRESS` |
| undo all blocks | `respond undo-all` |
| **stop everything** | `respond stop` |
| go on after a stop | `respond resume` |

`respond stop` takes all blocks away and allows no new ones until you say `resume`.
It works even if the program hangs. The last lines tell you how it went:

| It says | It means |
| --- | --- |
| **Stopped** | done |
| **has lifted all blocks** | done too. The command itself could not ask the gateway, for example because the key or a setting is broken, so the running program did it. Mend what it names before you go on |
| **NOT LIFTED ALL BLOCKS YET**, **does not run**, or **NOTHING WAS STOPPED** | not done, or nobody knows: use the way by hand |
| nothing of this, or an error of Docker | the same: by hand |

An undo has worked if it says "Undone" or "Taken away". With "NOT UNDONE YET" the gateway
did not answer, or the key cannot be read. A program that runs goes on trying; look again
with `respond list` after a minute. With "NOTHING WAS UNDONE" the settings are broken:
use `respond stop`.

**By hand, without hushwatch:** open your UniFi page, go to the firewall policies, and
**pause the policy BLOCK-POLICY**. All blocks are gone at once.

**Are you locked out yourself?** At home that cannot happen: the policy is only about
addresses on the internet. If you are away and your address is blocked, use another
connection (your phone's instead of the Wi-Fi there), or wait: it ends after an hour,
at most a day. This needs hushwatch to be running. If its computer is off, pause the
policy by hand.

## 1. Prepare UniFi

1. Make an API key: UniFi page, **Settings**, **Control Plane**, **Integrations**. Copy it.
2. Make a list of IPv4 addresses with one entry, `192.0.2.1`. Nobody has that address;
   the list just must not be empty.
3. Make a firewall policy, BLOCK-POLICY: action **Block**, from **External**, source is
   the list from step 2, to the network of the canary, or to all. Put it **above** the
   ones that allow something.

Menu names differ between versions. The numbers (IDs) of the site, the list and the
policy come from UniFi's API; whoever sets this up for you can read them there. The key
can change your whole network: keep it only in the file below.

## 2. Prepare the settings

```
mkdir -p local/respond && chmod 700 local && chmod 755 local/respond
cp respond/respond.toml.example local/respond/respond.toml
cp respond/never.txt.example local/respond/never.txt
```

In `local/respond/respond.toml`:

- `planted_names`: **the planted account name**, in quotes: `["PLANTED-NAME"]`. The same as
  in the settings of your decoys. Take one that nobody would guess and that nobody uses.
  It must not be a real account.
- `own_public`: your own address on the internet. A page such as "what is my IP" shows it.
- the part `[unifi]`: take away the `# ` in front of its lines and fill them in. **Leave
  `live = false`.**

Put the API key into `local/respond/unifi_key` and the certificate of the gateway into
`local/respond/unifi.pem`. This fetches the certificate; run it at home:

```
openssl s_client -connect GATEWAY:443 </dev/null 2>/dev/null | openssl x509 > local/respond/unifi.pem
chmod 644 local/respond/*
```

In `local/respond/never.txt`: the addresses on the internet you cannot do without, such
as your work's VPN. Nothing in this list is ever blocked.

In `engine/engine.toml`: take away the `# ` in front of `[respond]` and the line after
it, and add the canary's log as an input with `format = "opencanary"`.

Then start it and look:

```
docker compose -f compose.yml -f respond/compose.yml --profile respond up -d --build respond engine
respond check
respond list
```

`check` has to say **Mode: dry-run** and **Planted account names: 1**. If it says
`NO PLANTED ACCOUNT NAMES ARE SET`, the name is missing and nothing will ever happen.

## 3. Test from inside: nothing may happen

From a computer at home, log in at the canary with the planted name and any password:

```
ssh PLANTED-NAME@CANARY
```

It refuses the password. `respond list` has to say **Nothing is blocked**: the login came
from your home, and those addresses are never blocked.

## 4. Test from outside, still in dry-run

This needs a connection that is not your home's: a laptop that uses the **hotspot of a
phone, with the phone's Wi-Fi off**. And the canary has to be reachable from the
internet for the time of the test: a port forwarding in UniFi from an outside port, such
as 2222, to port 22 of the canary. Strangers will find it too; that is harmless, but take
it away after the test. If the page "what is my IP" shows an address with `:` in it on the
laptop, switch IPv6 off there: the UniFi part blocks IPv4 only.

1. On the laptop, first with **another** name: `ssh -p 2222 somebody@HOME-ADDRESS`, any
   password. Expected: `respond list` says **Nothing is blocked**.
2. Then with the planted one: `ssh -p 2222 PLANTED-NAME@HOME-ADDRESS`, any password.
   Expected within a minute: `respond list` shows the hotspot's address with **would be
   blocked (dry-run)**. The laptop still gets through: try the `ssh` line again.

If the address shown is not the hotspot's but one of your home, the gateway changes the
sender. Then it can never block the right one: stop here.

**Now leave it in dry-run for some time**, better two weeks than two days, and look at
`respond list --all` now and then. Every address there would have been blocked. If one of
them should not have been, do not go on.

## 5. Live

1. In `local/respond/respond.toml` change two lines: `mode = "live"`, and `live = true`
   below `[unifi]`. Nothing else can switch it on. For the first time also set
   `first_secs = 300`, so that a block lasts five minutes.
2. `docker compose -f compose.yml -f respond/compose.yml --profile respond restart respond`,
   then `respond check`. It has to say **Mode: live**.
3. On the laptop: the `ssh` line with the planted name. Expected within a minute:
   `respond list` says **is BLOCKED**, and a new `ssh` from the laptop gets no answer.
   At home, everything goes on working.
4. `respond undo ADDRESS`. Expected: the laptop gets an answer again. For a day this
   address is now left alone, whatever it does.
5. Get another address for the phone (flight mode on and off; check with "what is my IP")
   and do step 3 again. This time wait. Expected: after five minutes it is over by itself.
6. Once more with a new address, and then `respond stop`. Expected: **Stopped**, and the
   laptop gets an answer. Then `respond resume`.

## 6. Afterwards

- Take the port forwarding away.
- Go back to `mode = "dry-run"` and restart, or stay live with `first_secs = 3600`.
- If you ever see **HALTED**: more than ten blocks in ten minutes were asked for. That
  is not normal. Nothing new is blocked until you have looked at `respond list --all` and
  typed `respond resume`.
