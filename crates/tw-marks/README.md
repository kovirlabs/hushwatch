# tw-marks

Holds lists of known bad marks and says which of them an event hits. A mark is an
address with or without a port, a name, a link, a certificate, a TLS client
fingerprint (JA3, JA4) or a file. There are two origins and one mechanism: lists of
abuse.ch (ThreatFox, URLhaus, Feodo Tracker, SSLBL), and the owner's own list of marks
from attacks he has confirmed.

**It fetches nothing and takes no action.** `hushwatch-lists` fetches the lists where hushwatch
runs, and `hushwatch-engine` only reads them (`[lists]`, log only). They never go into this repo.

```rust
let store = Store::open(dir, settings)?;          // a folder of its own
let offer = store.offer("threatfox", file, now, false)?;   // Taken, Unchanged or Refused(why)

let mut lists = store.load();
for hit in lists.look(&event, now) {              // usually none
    // hit.worth: Watch or Vote.  hit.weaker: why it is no vote
    // hit.host: the machine of the home that it is about
}
store.refresh(&mut lists);                        // now and then: reads only what has changed
let numbers = lists.status(now);
```

Times are microseconds since 1970 by this machine's clock.

## What a hit is worth

A hit votes only if **a machine of the home called one outside, and the two really talked**,
and the table below has Vote for this kind of mark. Everything else is Watch, and
`weaker` names each reason. These are fixed rules: nothing is weighed or added up.

Each list has its own hit, and `lists` names all that have the mark. How many they are, and how
old an entry is, changes nothing. Votes come first.

| Found | List | Own list | Why |
| --- | --- | --- | --- |
| address and port | Vote | Vote | one service on one machine |
| address and port 80 or 443 | Watch | Vote | one address serves many sites there. ThreatFox itself names a standard web port as one sign of a false entry |
| address alone, or with another port | Watch | Watch | addresses change hands |
| any address of a network that many share (CDN) | off, counted | Watch | the address says nothing about who was visited |
| name | Vote | Vote | seen in a TLS hello or an HTTP request |
| link over HTTP, with its path | Vote | Vote | exactly this was asked for |
| host of a listed link, another path | Watch | - | often a site that was broken into |
| certificate | Vote | Vote | nobody else has its key |
| file | Vote | Vote | the same content. No event says yet who asked for a file, so today it is Watch |
| JA3, JA4 | Watch | Watch | names a TLS library, not a program. SSLBL warns that its JA3 list was not tested against good traffic |

`[feed]` and `[local]` in the settings change any row, for example
`ja4 = "vote"` or `domain = "watch"`. No setting makes a vote out of these:

| `exchange` | When | |
| --- | --- | --- |
| `completed` | Zeek `conn`: SYN, answer, ACK and content from the other side in `history`. Zeek `ssl` `established`. HTTP with a status. Suricata `flow`: SYN and ACK from both and PSH from the other side; `tls` with a version; `alert` with packets both ways and a known protocol | can vote |
| `incomplete` | TCP without that: unanswered, refused, or answered without content | Watch |
| `datagram` | UDP and all else that is not TCP. QUIC in Zeek's `ssl` comes out as `incomplete` | Watch |
| `asked` | a DNS question, also over TCP | Watch |
| `unknown` | an event that does not tell | Watch |

| `way` | Who called whom | |
| --- | --- | --- |
| `out` | a machine of the home called one outside | can vote |
| `in` | somebody outside called in. He can say any name, link or fingerprint to a service here, and send it any file; that says nothing bad about the machine he called | Watch |
| `within`, `beyond` | both ends are inside, or neither is | Watch |
| `unknown` | no flow, or the event does not say who began: Suricata `fileinfo` (its source is who sent the file), and `alert` without `flow.src_ip` | Watch |

Inside is what is private and what is in `internal`, in every spelling. `host` names the
machine of the home that a hit is about: the one that called, or that was called from outside.
**A home with public IPv6 addresses has to put its network into `internal`**; without it these machines
count as outside, and what they do is never a vote.

One more reason for Watch: ThreatFox marks the site as itself attacked.

## What is never a hit

- **Private, loopback, link-local, multicast and carrier addresses**, in every spelling, and
  the networks in `internal`. No setting allows them.
- `never_networks`: by default what is reserved or for documentation, and the public
  resolvers. **Put your own public address here.**
- **Popular names** (`src/popular.txt`, with all names under them), `never_names`, and
  names of the home such as `.lan`. Where strangers have names of their own, as under
  `github.io`, only the name itself is popular. `popular_file` adds a longer list.

An entry to which its list gives less confidence than `min_confidence` (75 percent) is not taken in
either. Beyond that the value is not used.

Such entries are counted by reason in the report of the list.

Names are compared whole: `notexample.com` is not `example.com`, and
`www.example.com` is only if an entry of the own list says `under`. Case, a dot
at the end, other alphabets (IDNA), IPv4 in IPv6, and `hxxp://example[.]com` are
brought into one form first. What has no safe form is refused and counted.

## How long an entry counts

The end only switches an entry off; until then it counts in full.
The days begin when it was last seen to be bad: addresses 30, links 90, names 180,
certificates, fingerprints and files for ever. Addresses cannot be set to for ever. Lists
that hold only what is bad now (Feodo Tracker, SSLBL addresses) count from when they were
fetched. On the own list an address without an end date gets 90 days.

## Replacing a list

A list is untrusted input. It is refused, and the last good one stays, if

- it is larger than `max_bytes`, makes more than `max_marks`, or has not the format or the
  columns it should have, or not one entry that can be read;
- more than a tenth of its entries cannot be read;
- nothing in it can be used, and before there was. Only Feodo Tracker's may be empty, with its
  heading and no entry: it has been so for long, and says so;
- it has less than half or more than three times the marks of the last good one. Lists
  with no more than 100 marks may change as they like.

For all but the first point the owner can say `anyway`. A last line without an end is not
used: a cut address can look like another one. Of an entry in JSON only the seven fields that
are needed are kept, each no longer than `max_line`; the rest is skipped, whatever it is.

The list and its checksum are one file, replaced in one step. A damaged one is not used and
is named in `missing`; who runs already keeps what he has in memory.

All lists from outside together have a limit too, `max_all_bytes` and `max_all_marks`. One that does not
fit beside the others is not used and is named in `missing`, beginning with `too large`; the one
before stays in memory. After a start they are taken in the order of the settings. The own list has at most 8 MiB.

**Times:** `NAME.note` has when the source last confirmed the list, and which list it means. A time
that lies more than five minutes ahead of the clock is not believed (`clock_wrong`): the list counts as if it
were from the moment it was read, until somebody confirms it with a clock that is right.

A reader with more rights than the writer opens the folder with `Store::reading`. It makes
nothing there, takes in no file but a plain one, and no more of it than `max_bytes`, whatever the
file says of itself. `Matcher::lists` and `take` hand lists from one matcher to another, so that a
long one is read beside the one in use. What the last fetch gave is in `NAME.fetch`.

## Commands

```
cargo run -p tw-marks -- check threatfox-csv FILE              # what is in a list, in numbers
cargo run -p tw-marks -- SETTINGS DIR take NAME FILE [anyway]
cargo run -p tw-marks -- SETTINGS DIR add bad.example me "why" under days=90
cargo run -p tw-marks -- SETTINGS DIR remove bad.example       # or: list, status
```

```toml
never_networks = ["198.51.100.7/32"]   # replaces the default
min_confidence = 75
[[lists]]
name = "threatfox"
format = "threatfox-csv"
[feed]
address_web_port = "watch"
```

## Limits

- **Somebody on the same network segment can forge both sides of a connection** that is
  only seen on a mirror port. And whoever can get a harmless name or address onto a public
  list makes a vote out of a visit to it. One channel alone never leads to Act.
- **Several events tell of one connection**, and each can hit. The caller has to
  count them once, by Community ID.
- A machine that goes out through a proxy inside is only seen to call the proxy: Watch.
- The resolver or router that asks on behalf of a device is the one that is seen asking.
- Over TLS no path is seen, and with Encrypted Client Hello no name.
- **Certificates of SSLBL are SHA1. Zeek gives SHA256**, so these only match events of
  Suricata, and only up to TLS 1.2.
- Names in a certificate are not compared: one certificate can name hundreds of customers.
- The list of popular names is short and made by hand. Networks that many share are only
  Cloudflare and Fastly. Rented machines at large providers change hands, too.
- `under` for a name such as `co.uk` is not noticed; there is no list of public suffixes.
- A bit that flips in a list's file is only noticed when it is read again.
