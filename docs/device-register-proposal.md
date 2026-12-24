# Proposal: a device register

Status: **proposal, waiting for Evan's approval**. Nothing here is built.
Place in the order: after the message templates, before D4 (`tw-respond`)
(Evan, 2026-12-24).

## The idea

One page for each device on the network: what it is, when it was first seen,
whose it is, what it normally talks to, and what changed this week.

Three jobs stay apart:

| Job | Done by | May it raise an alarm? |
| --- | --- | --- |
| Keep the record | the register, from facts it has seen | no |
| Notice what does not fit | fixed rules over the record | yes, log-only |
| Tell the story in plain words | the LLM in `tw-triage` (D8) | **never** |

The storyteller reads text that others can choose, such as device names, and
it can be convincing and wrong. So it explains an alarm and never raises one.

Not goals: logging in to devices, changing them, scanning them, blocking
anything, or guessing who a person is. Ansible and the like need access to every
machine, cannot reach phones and cameras, and would make hushwatch a target.

## Where the facts come from

| Fact | Source | Ready? |
| --- | --- | --- |
| Address, hardware address, name it gives itself | Zeek `dhcp.log` | needs a reader in `tw-ingest` |
| Hardware address and VLAN of each connection | Zeek `conn.log` with `mac-logging` and `vlan-logging` | needs fields in `tw-event` |
| Joined or left the Wi-Fi, access point | UniFi syslog, through Wazuh | arrives today |
| What it talks to | Zeek, Suricata, IPFIX | sensor runs; not yet sent to the engine |
| Software, open ports | Wazuh agent inventory, where an agent runs | arrives where there is an agent |
| Accounts used on it | Wazuh login events | where there is an agent |
| Its real name, owner, purpose | typed in by Evan | needs a small form |

The UniFi API would give a ready client list, but the project rules allow no
call to the live controller before D4. The register must work without it.

The mirror port copies the gateway's port. Two devices that talk directly on
the same network are not seen there, and the page has to say so.

## The hard part: what is one device?

- Addresses change, so an address is never the identity.
- Phones use a different, made-up hardware address for each network and may
  change it. Such a device gets a mark, and its history may start again.
- Hardware addresses and names can be copied. Two devices that claim one
  identity are a finding, not something to merge.

Rule: the hardware address is the key; name, maker, DHCP habits and TLS
fingerprints are evidence shown beside it. The register **suggests** that two
entries are one device, and Evan confirms. It never merges by itself.

## What it reports, log-only

1. A device never seen before.
2. First contact with another device inside the network.
3. A device that starts to offer a service.
4. One identity in two places, or a known address with a different device
   behind it.
5. For devices that Evan marks as single-purpose (camera, television, plug):
   first contact with a new destination name.

For phones and computers the fifth would never be quiet, so it stays off there.

Learning takes 14 days for each device, as for templates. What is already
compromised looks normal, so Evan goes through the list once when it ends.
Findings about canaries never wait for learning.

## Privacy

The register describes the habits of everyone in the house.

- It stays on the server, under the same sign-in as the alerts. Never in the
  repo, never sent to an outside service.
- Destinations are kept as a list with first and last day, for 30 days; no
  timeline of what somebody did when.
- An owner is a label that Evan types. Nothing about a person is derived.
- Guest networks: devices are counted, not described.
- One command deletes a device and all about it.

## What can go wrong

| Risk | Handling |
| --- | --- |
| Someone floods the network with made-up devices | Fixed limits; one report with a count; confirmed devices are never pushed out |
| Text in device names attacks the page or the LLM | Escaped, shortened, shown as "calls itself"; never used as proof of identity |
| Phones with changing addresses fill the list | Kept in a group of their own, dropped after 7 days unseen |
| A silent sensor looks like a quiet network | The page shows when each source was last heard |

## Steps and gates

| Step | Built | Gate |
| --- | --- | --- |
| R1 | The sensor's logs reach the engine; reader for DHCP; hardware address and VLAN in `tw-event`; "last heard" for each source | Lines in = events out + counted rejects; a stopped sensor is reported |
| R2 | `tw-device`: the record, kept over restarts, without alarms | Generated network: every device found, none merged wrongly, limits hold under a flood |
| R3 | The page: list, one page per device, naming and confirming | Hostile names do nothing; compared by Evan with the UniFi client list |
| R4 | The five reports, log-only | Each fires once on a generated case; two weeks of false alarms counted |

R1 is worth doing early whatever is decided about the rest: it is also what
the alpha needs to see mirror traffic, and to notice a dead sensor.

## How it fits the spec

`tw-graph` (D5) needs to know which host is which; the register gives it that,
and D5 adds paths between hosts, accounts and processes. S5 later adds signs that
are heard rather than read, such as a changed hop count. Report 2 is a simple
form of detection 5, without paths.

## Decisions for Evan

1. Approve the register and the order R1 to R4?
2. Move R1 forward, before the rest of the templates (T2 to T4)?
3. Keep destinations for 30 days, or shorter?
4. Leave guest devices without a description?
