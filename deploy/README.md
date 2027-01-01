# The hushwatch prototype

Up to seven containers under the compose project `hushwatch`:

| Service | What it does | Reached at |
| --- | --- | --- |
| `manager` | Stock Wazuh 4.14.10 manager with the UniFi decoder and rules; its own Filebeat ships the alerts | UDP 514 on `HW_LISTEN_IP` |
| `index` | hushwatch-index: storage, search API and search page, in place of the Java indexer | search page `http://127.0.0.1:5680/_ui/`, API `https://127.0.0.1:9280` |
| `flowlanes` | IPFIX collector | UDP 2055 on `HW_LISTEN_IP` |
| `engine` | hushwatch-engine: canary, spraying and stuffing, and fast reconnaissance | nothing |
| `feed` | hushwatch-feed: fetches the sensor's logs over SSH, only with `HW_SENSOR_HOST` | nothing |
| `lists` | hushwatch-lists: fetches lists of known bad marks from abuse.ch, only with `HW_LISTS=yes` | nothing |
| `dashboard` | The stock Wazuh dashboard, only with `--dashboard` | `https://127.0.0.1:5681` |

The engine only writes down what it finds. Nothing here blocks or changes
anything on the network.

## Start

```
git submodule update --init
cp deploy/env.example deploy/.env     # then set the address and the senders
deploy/start.sh                       # add --dashboard for the stock dashboard
```

`start.sh` can be run again at any time. It makes a new manager only if its settings,
decoders or rules have changed; syslog sent in that moment is lost. If a run
fails, run it again. It makes passwords and certificates
once, under `deploy/local/`, which Git ignores and other users of the machine
cannot open. The search page takes the user `reader` and the password in
`deploy/local/secrets/reader_password`. From another machine, go through SSH:

```
ssh -L 5680:127.0.0.1:5680 USER@THIS-MACHINE     # then http://127.0.0.1:5680/_ui/
```

Its page "Devices" shows the record described under "Devices on the network", and its
page "Attention" who is at Watch or Act now, as described under "What needs attention".

"Grouped by message" next to the choice of index folds alerts whose messages
differ only in names, addresses and numbers into one row for each log file or
sender, with a count and the first and last time; a click shows the alerts.
Alerts stored before this was added have no group. In a template, `<ip>` and
the like stand for what was left out, and `<<` is a plain `<`.

Indices: `wazuh-alerts-4.x-*` (alerts), `hushwatch-detections-*` (what the
engine found, with the evidence), `hushwatch-engine-status` (its counters).

A detection `table_full` means that more sources or targets were active at
once than the engine can follow, so it may have missed something.
`hushwatch-engine-status` shows what was counted and what was not.

## After the engine was stopped

It goes on where it was, and reads the alert files of the days it missed, one
after the other, also compressed ones. Reports from them carry the time of the
events, but are stored under the day on which they are made if that is more than
a day later. In `/data/status.json`:

| Field | Meaning |
| --- | --- |
| `bytes_not_read_yet` | what is left to read, for each input; compressed files count as they are |
| `files_not_read` | alert files that were too old, damaged or not readable. `docker compose --project-directory deploy logs engine` names them |
| `places_lost` | inputs whose file was gone, so the rest of it is lost. The files after it are read |
| `detections_already_stored` | reports made again that the index already had, or had stronger |
| `detections_not_compared` | reports written although the index did not say what it had |

A report that is found again with less behind it does not replace the stored
one; the two are put together. `earlier` holds what a version said that was
replaced by one about something else. Files more than `catch_up_days` (31) older
than the current one are only counted; it can be set at the top of
`deploy/engine/engine.toml`. The manager deletes its files after `HW_KEEP_DAYS`.

## Sensor

The sensor (`deploy/sensor`) reads hostile traffic, so it is not trusted: it
gets no key and no address of this machine. This machine connects to it, with
a key that can only start one program there, which only reads the logs. What
`feed` writes goes to a volume; `engine` reads it and gives the space back.

First set up `deploy/sensor/README.md` up to "Account for fetching the logs".
Then here:

1. Set `HW_SENSOR_HOST` in `deploy/.env`.
2. Write the sensor's host key to `deploy/local/secrets/feed_known_hosts`. Take
   it from the sensor's own console, not from the network:
   `echo "SENSOR-ADDRESS $(cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)"`.
   With another port than 22 the first word is `[SENSOR-ADDRESS]:PORT`.
3. Run `deploy/start.sh`. The first time it makes the key pair, and if the host
   key is missing it stops and prints the public key. That line goes to the
   sensor, as described there. Then run `deploy/start.sh` again.

```
docker compose --project-directory deploy logs feed
docker compose --project-directory deploy exec feed cat /sensor/feed-status.json
docker compose --project-directory deploy exec engine cat /data/status.json
```

The first shows why it cannot connect; that it "could not chdir to home
directory" is meant to be so. In the second, `files_missed` counts
files the sensor deleted before they were read to the end. The third has
`heard` (each source, when it was last heard) and `capture` (packets seen and
dropped, percent missed).

The first time, each log is read from the start of its newest file. After that
no line is lost or doubled when either side restarts or the connection breaks,
as long as the break is shorter than the sensor keeps its logs (72 hours). To
stop using a sensor, empty `HW_SENSOR_HOST` and run
`docker compose --project-directory deploy --profile sensor rm -sf feed`.

## Silent sources

A source that has sent before and then is silent for longer than its limit is
reported once as `source_silent`, and its return as `source_heard_again`. Both
are stored with the detections; nothing else happens. Limits: Suricata 5
minutes, Zeek and flowlanes 15 minutes, Wazuh 6 hours. Zeek and Suricata write
about themselves also when the network is quiet, so that is no silence. For a
network where nobody is at home for hours, raise the limit of `flowlanes`:
`silent_secs` in `deploy/engine/engine.toml`.

## New and rare messages

The engine learns what each source of Wazuh alerts (an agent and a log file or
syslog sender) usually says. After 14 days it stores a report with the
detections when a source says something new. Nothing else happens.

| `rule` | Meaning |
| --- | --- |
| `new_message` | a message this source has not sent before; one report for each source and hour |
| `rare_message` | a known message that this source has hardly sent lately |
| `catalogue_full` | a source has more different messages than there is room for, or there are too many sources: something new could go unnoticed there |
| `unreadable_message` | lines of the alerts file that are no alerts; what they say was not looked at |

What was learned, all of it or only what contains a word:

```
docker compose --project-directory deploy exec engine hushwatch-engine templates /etc/hushwatch/engine.toml
docker compose --project-directory deploy exec engine hushwatch-engine templates /etc/hushwatch/engine.toml sshd
```

Go through that list once the learning is over: what somebody did during the
learning counts as normal. The texts come from the network, so do not follow
what they say. `messages` in `/data/status.json` says for each source whether
it is being learned, watched or full, and for how long nothing new would be
noticed (`blind_for_secs`).

The engine can also count what each device, account and pair of addresses does in
each hour, and work out what is usual for an hour of the week. From that it
reports what has gone quiet; see the next section. **This is off**: the counts show who was active when, and the
pairs have the exact times of their contacts for 30 days. Whether that is wanted
is an open question in `docs/status/S1.md`. Before switching it on with `enabled`
under `[series]` in `engine.toml`, name the networks of guests under `[devices]`;
they are left out here too, even if `[devices]` itself is off. Set the time
zone as well. To see whose behaviour is followed, or every hour of one:

```
docker compose --project-directory deploy exec engine hushwatch-engine series /etc/hushwatch/engine.toml
docker compose --project-directory deploy exec engine hushwatch-engine series /etc/hushwatch/engine.toml "host 192.0.2.10"
```

The counts are in `/data/series` for 90 days and cannot be made again once the
events are gone. Switching it off stops the counting and keeps the files; to
delete them, stop the engine and remove that folder.

To count two weeks of reports by rule, source and day:

```
umask 077; auth=$(mktemp)
printf 'user = "reader:%s"\n' "$(cat deploy/local/secrets/reader_password)" > "$auth"
curl -sS --cacert deploy/local/certs/ca.pem -K "$auth" -H 'content-type: application/json' \
  'https://localhost:9280/hushwatch-detections-*/_search?pretty' -d @deploy/count-reports.json
rm "$auth"
```

`doc_count` is the number of reports, `messages` that of the messages in them.
Detections are deleted after `HW_KEEP_DAYS`, so set it to more than 14 first.

## What has gone quiet

With `[series]` switched on, the engine reports what was always there and is not
any more. It learns for two weeks first and says nothing meanwhile, except about
a sensor without packets and about sources whose lines are of no use. Nothing
else happens: the reports are stored with the detections.

| `rule` | Meaning |
| --- | --- |
| `agent_silent` | a Wazuh agent sends nothing any more; the text says whether its machine was still seen on the network |
| `lookups_silent` | a device gets no more answers from a DNS server, although it makes connections |
| `sensor_deaf` | a capture tool runs, but sees no packets, or far fewer than usual: the mirror port |
| `events_missing` | a source goes on, but one of its logs, such as `dns`, has stopped |
| `job_missed` | something that one machine does to another inside at set times, such as a backup, or a sign-in at set times, did not happen |
| `fading` | an agent, a log or a sensor has become less and less over weeks |
| `input_unusable` | lines of a source come, but none could be used for an hour; or, about `engine:absence`, the engine could not look for that long |

If many fall silent at once, there is one report for all. A machine that is not
always there, such as a laptop or a phone, is not reported when it goes. Whose
silence would be noticed, after how long, and what is missing now:

```
docker compose --project-directory deploy exec engine hushwatch-engine absence /etc/hushwatch/engine.toml
```

A report comes an hour after the last sign for whoever is always busy
(`gap_minutes` under `[absence]`), and later for others: after twice their
longest usual silence. Wazuh passes on alerts only, so an agent with few alerts
is judged late or not at all. What an attacker can do about it and what is not
noticed: `docs/status/S2.md`.

To count two weeks of these reports, use the command for new messages above with
`count-absence.json`.

## Devices that keep apart

Every real device makes some noise: it looks up names before it connects, announces
itself, sets its clock. With `[quiet_devices]` in `engine.toml` the engine reports a
device that does not. **This is off**; it needs `[series]`. It only listens, and nothing
else happens: the reports are stored with the detections, and are no sign for `[reflex]`.

| `rule` | Meaning |
| --- | --- |
| `connects_without_lookup` | a device connects to addresses outside that were in nobody's lookup and that nobody asked for by name: far more than is usual for it, or, once, that it never looks up anything |
| `announcements_silent` | a device used to send mDNS or SSDP and no longer does, although it is there and others go on |
| `time_sync_silent` | a device gets no more answers from a time server (NTP), although it is there |
| `time_server_new` | a device that kept to its time servers uses another one, which nobody looked up |

Each is weak evidence. A camera or a plug with addresses built in looks like an intruder's
program that has them, and a device with encrypted lookups can look as if it had none. Ask
who owns the address in the text. The last three and the one about a device that never
looks up have low confidence.

It learns for two weeks, and three days more for lookups, from the first whole day after it
was switched on. What the other rules have learned stands. If the engine is taken back to a
version without this, that reads the series, but puts `absence.json` aside if one of these
reports is noted in it; then a silence that is still there may be told again.

`hushwatch-engine absence` (above) lists who is judged, who was never seen to look up, and
how many of the last 2,016 stretches of five minutes could be judged for lookups. If that is
near 0, the sensor does not see the lookups of your network, and the first rule says nothing.

To see on recorded Zeek logs how much of each device's connections is explained, without an
engine. It only reads; what it prints has the addresses of real devices:

```
cargo run --release -p hushwatch-engine --example without_lookup -- FOLDER 192.0.2.0/24
```

What it does not notice, and what an attacker can do about it: `docs/status/S5.md`.

## What leaves slowly

Also with `[series]` switched on, the engine reports a device that sends more to the
outside than before, day after day, even if it is little on each day:

| `rule` | Meaning |
| --- | --- |
| `slow_upload` | a device began to send something to one address on most days; or in many hours that used to be empty; or more each day than on three of four days before |
| `slow_upload_udp` | the same over UDP, where one forged packet each way is enough to fake it: weaker evidence |

It needs two weeks to learn and looks once a day, at whole days (UTC). So a report
comes about a week after something began, and once as long as it goes on, unless it
grows to more than four times what was reported. A new
backup in the cloud, a new camera or a new program that sends reports of its own look
the same: ask what the device began to do on the day in the text. `absence` (above)
lists who is judged and who sends more now. The settings are under `[slow]`. How
much is found, and what is not: `docs/status/S3.md`. The sensor only listens: a machine
whose packets pass it can forge whole connections, over TCP too, and so add a report
or make an upload look usual.

## What slowly becomes something else

A device that does a little more each week, or its work at another time of day, never stands
out from the week before. So the engine can learn once what is usual for each device and
for each account, **lock it**, and compare the last 14 days with that once a day. It only tells: nothing is
blocked because of it. It is off; to switch it on, uncomment `[habits]` in `engine.toml`. It needs
`[series]`. **Name the networks of guests under `[devices]` first.** They are left out, and what was
kept of them goes when you name them later. All accounts go then too, with what you accepted for
them and why, as nobody can tell whether a guest used one. They are learned anew, so what an
account does from then on is usual, also if it is somebody who broke in. The log has a line about it, and `left_out` in the status
counts it. Devices stay, if they are surely at home: with `guest_vlans` that is only so for those still in the series.

| `rule` | Meaning |
| --- | --- |
| `habit_changed` | in 60 or more hours of the last 14 days a device had far more completed connections, or sent far more to the outside, than is usual for it at these hours. The text says how many hours, at which times of day, and since when it is compared |
| `habit_changed_unproved` | the same for what anybody on the network can fake or cause: connections that were only begun, addresses asked, DNS lookups, failed logins of an account |
| `habits_full` | there was no room for some devices or accounts, so nobody watches them. Once a day while it lasts |

Three or more devices on one day are one report that names them all.

Before you switch it on:

- **Nothing is said before 14 whole days are known** in which the sensor was never away. If `[series]`
  was on before, the days it has kept are used, so there can be reports at once, about days in the past.
- **What a device did in those two weeks counts as usual, also if somebody had already broken in.** Look
  through `habit show` (below) once when it has learned.
- **There will be reports about nothing.** In homes that were made up for the test there were 1 to
  1.3 in 40 homes a month; the aim was at most 1. How many there are in a real house is not known.
- **Something slow is found late.** With 5 percent more each week it takes three to six months, and for some devices longer.
- A device that got the address of another one is a change, too: it knows addresses only.

**If you know the reason, accept the change.** Nothing else moves what is locked, neither time nor a
restart, and until then the device stays changed. With the address from the report:

```
h="docker compose --project-directory deploy exec engine hushwatch-engine habit"
c=/etc/hushwatch/engine.toml
$h show $c                                  # who is locked since when, and what was accepted by whom and why
$h show $c 10.0.0.10                        # how far off this one is now
$h accept $c 10.0.0.10 "new backup at night"   # what was reported is meant to be so
$h also $c 10.0.0.10                        # for something that was not reported: first look,
$h also $c 10.0.0.10 "new resolver" queries    # then name it, with the word in brackets
```

An account is written as in the report, and **always in single quotes**: `'account:ann'`. Whoever tries to log
in chooses the name, and `x$(reboot)` without them, or in double quotes, is a command that your shell
runs. Never paste a name that has a single quote in it into a command, as it ends the quotes. For
such a name, and whenever you are not sure, write `-` in its place. The name is then asked for, and no shell reads it:

```
$h accept $c - "that is me"
```

It is learned anew from the next day on, and the command says which day that is. If it is not
tomorrow, the clock of the machine is wrong: set it right and accept it again. With a clock that is
behind, nothing is accepted. For the two weeks until then it is still compared with the
old one. If a device was reported in both ways, say which one you accept, as the last word:
what is unproved may be a forgery. Your reason is kept with the time and, if it is known, your name; from a
container that is only "the command line". **It is done only if the command says `accepted`.** It
waits for the engine up to 90 seconds. If nothing comes, the order is taken back and nothing was
accepted. If it says that it is not known, look with `show`.

Reflex takes both kinds of report together as one weak sign, so at most they help to a
Watch, with something else beside them: a new backup in the cloud can be a `slow_upload` and a
`habit_changed`, and that is a Watch.

`habits` in `/data/status.json` has numbers only: how many are `locked` and `learning`, `judged_to`,
`reports_waiting`, `write_errors`, and the orders. The addresses, and the names of accounts, are in
`/data/habits.json`. Switched off, the file stays, and later it goes on from there. To delete all of it and
begin anew, stop the engine and remove `/data/habits.json` and the folder `/data/habits`.

**Going back to an engine from before this**: take `[habits]` out of `engine.toml`, and `habit_changed` out of
`strong` and `holds` under `[reflex]` if you wrote it there. An older engine does not start with
them. It leaves the file alone, so it also does not remove guests from it: delete the file if you name some then.

How much is found, and what is not: `docs/status/S8.md`.

## Devices on the network

The engine keeps a record of each device it learns of from the sensor and from
UniFi's events, and reports what is new about them, log only:

| `rule` | Meaning |
| --- | --- |
| `new_device` | a device never seen before. Those with a made-up address, those of which only lone packets are known, and more than five in a day are in one report a day. Phones that seem to have changed their address are in one a week |
| `new_contact` | a device reached another one inside for the first time |
| `new_service` | a device answers on a port for the first time. From port 32768 up, only the first one |
| `device_conflict` | a device is in two places at once, begins to pass on traffic of others, or uses the address of another one without a lease |
| `device_returned` | a device is there again that was not seen for 30 days (`back_days` under `[devices]`; 0 switches it off). Also one that in all that time was only in packets that anybody can forge, and now makes a connection. One with a made-up address is forgotten after 7 days (`made_up_days`) unless it is confirmed, and is then a `new_device` |
| `new_destination` | a device with a single purpose asked for a new name; for others this is off |
| `devices_learned` | the learning is over for these devices: go through what they did |
| `devices_full` | there was no place for some devices; what they are goes unnoticed |

Each device is learned for 14 days, and so is each input. Within that time only
`devices_full` and, once the input is known, `new_device` and `device_conflict`
are reported. After a source was silent for more than a day, it is learned again
for as long as it was silent. Findings about canaries do not wait for any of this.

**When `devices_learned` comes, go through `$e :` once** (below): whatever was
done until then counts as normal, also by an intruder.

**Set `routers` first** (below). Otherwise a device that passes on connections for
three days while it is learned counts as a router, and what is seen with it is
left out.

A report says what it rests on. Anybody on the network can send a lone packet in
the name of another device, so do not blame a device for one. `reports = false`
under `[devices]` switches the reports off and keeps the record; switched on
again, they begin with 14 days of learning.

The page `http://127.0.0.1:5680/_ui/devices` shows it to the user `reader`: first
the devices that nobody has confirmed, then the rest, and for each one its names,
addresses, services and destinations. To name, confirm or delete one there, or to
say that it has a single purpose or what kind of device it is, type
the password of the user `owner` (`deploy/local/secrets/owner_password`) when it
asks. The browser stays signed in as `reader`. Who changed what and when is at the
end of the page. If the server does not answer for 15 seconds, the page says so and
goes on showing what it has, with its age.

| Role in `users` | Searches | Sees devices and what needs attention | Changes devices | Writes to indices |
| --- | --- | --- | --- | --- |
| `reader` | yes | yes | no | no |
| `owner` | yes | yes | yes | no |
| `engine` | yes | hands them over | carries it out | yes |
| `admin` | yes | no | no | yes |

- **Whoever has the password of `reader` can see the habits of the house**: which
  device was there when, and what it talked to.
- The index has the record only in memory, and the engine sends all of it every
  minute. After a restart of the index the page is empty until the engine calls,
  which takes seconds. If the engine is stopped, the page says since when, and
  takes no changes.
- **Going back to a version before the page**: the older index does not know the
  roles `owner` and `engine`, and does not start with them. Run the older
  `start.sh`, which writes the older list of users. For the same reason, do not
  use `--no-build` for the first start with the page.
- **Going back to a version before kinds of devices** loses the kinds and who set them.
  Everything else in the record stays. Take `[profiles]` out of `engine.toml` as well: an
  older engine does not start with it.

The same by command:

```
e="docker compose --project-directory deploy exec engine hushwatch-engine devices /etc/hushwatch/engine.toml"
$e                                        # all, one line each
$e printer                                # everything about those with this in a name or address
$e :                                      # everything about all
$e confirm 00:00:5e:00:53:01 "Printer"    # this one is known, and called so
$e single 00:00:5e:00:53:01               # it does one thing only, as a camera does; `no` after it takes that back
$e kind 00:00:5e:00:53:01 printer         # what kind of device it is; `none` takes that back
$e delete 00:00:5e:00:53:01               # forget it and everything about it
```

The last four work while the engine runs, and answer when it is on the disk. The
lists of the command are up to five minutes behind, the page up to one. What a device calls itself is its own
choice and proves nothing.

- The key is the hardware address. Behind a router all have the router's, so a
  router is marked as `passes on traffic of others`, and what is behind it is
  not taken for its own.
- Two devices that talk directly within one network do not pass the mirror
  port, so that is not in the record.
- Destinations are kept for 30 days. Addresses that a device made up, as phones
  do, are dropped after 7 days unseen, unless confirmed.
- **Guests are described like everybody else until `guest_networks` is set**
  under `[devices]` in `deploy/engine/engine.toml`. Then they are only counted,
  and at the next start what was written down about them is forgotten: every
  device that was never seen with an address of another network of `internal`,
  unless it is confirmed. So check the networks before you restart.
- With `guest_networks`, IPv6 is only recorded once the guests' IPv6 network is
  among them, or `guest_vlans` is set. Until then nobody can tell whose it is.
  `without_address` in the status counts what was left out for such reasons.
- An address that more than one device may be using is `disputed`: a lease runs,
  or it was seen there within a day. Names asked for from there are then written
  down for nobody. `disputed_addresses` in the status says how many there are,
  and `events_in_dispute` how many events were left out. That a device gave its
  address back is not believed, so this can last until the old lease ends.
- Set `routers` to the hardware addresses of your routers. Without it, what they
  pass on is in dispute with the devices behind them.
- Set `dhcp_servers` to the addresses of your DHCP servers (`$e ADDRESS` of any
  device shows which one it used). Then leases of others are not believed, and
  counted in `leases_from_other_servers`.
- `delete` does not reach the logs and alerts that are stored elsewhere: the
  index and the manager keep theirs for `HW_KEEP_DAYS`, the sensor for 72 hours.
  Reports about the device are among them. They name it, and for one with a
  single purpose the names it asked for.
  Nor does it reach `/data/series`, if `[series]` was ever on: that is kept by
  address, for 90 days. The same holds for what is usual for it (`[habits]`), which goes after
  90 days without a sign of the device.
  If the engine is stopped, a deletion by command reaches the page when it runs
  again, or at once if the index is restarted.
- `devices` in `/data/status.json` has numbers only. `events_without_room` above
  0 means that some devices found no place.

To count two weeks of reports by rule, day and device, use the command under
"New and rare messages" with `deploy/count-devices.json`. `doc_count` is the
number of reports, `things` that of what they name.

## Contacts at regular times

Programs that wait for orders ask for them again and again. So do updates, time
servers and push services. The engine can find both, and reports, log only, what
is regular and was not there before. It is off; to switch it on, uncomment
`[rhythms]` in `engine.toml` and name the networks of guests under `[devices]`.

| `rule` | Meaning |
| --- | --- |
| `regular_contact` | a device has begun to ask somebody outside at regular times. Once for each rhythm, with the period, the times and addresses, and up to 3 events |
| `regular_contacts` | the same for more than 20 in a day, in one report |
| `regular_contacts_learned` | the first 14 days are over; what was regular by then counts as usual and is not reported. Somebody who was there before is among it, so go through the list once |
| `regular_contacts_full` | there was no room for some contacts |

The list has everything that is regular, also what is not reported:

```
docker compose --project-directory deploy exec engine hushwatch-engine rhythms /etc/hushwatch/engine.toml
docker compose --project-directory deploy exec engine hushwatch-engine rhythms /etc/hushwatch/engine.toml 192.0.2.10
```

`usual`: there while learning. `new`: reported. `common`: at least three devices
use this address, on three days each. `same`: another line of the device tells of
the same contacts. "May be forged" means that not all were answered.

Expect a report for each new program that looks for updates, and when a device
changes its time server; put the networks of those under `ignore`. The latest 128
times of each group, with addresses, are in `/data/rhythms.json`. To delete them,
stop the engine and remove that file; it then learns anew.

## Reflex: Watch and Act

The engine can keep a level for each host, from everything it reads. **It is log only.
It says what it would have called for, and nothing is blocked because of it.**
`tw-respond` does not know of it. It is off; to switch it on, uncomment `[reflex]` in
`engine.toml` and name the networks of guests under `[devices]`.
Who has a level now is on the page "Attention"; see "What needs attention".

- **Watch** takes one strong sign, two different weak signs at the same time, or one vote.
- **Act** needs votes of two different kinds within 24 hours, or a login at a decoy
  with a planted name. One kind alone never leads to it, however often.

| Vote | What casts it |
| --- | --- |
| decoy | somebody used a service of a decoy over TCP, or tried to log in |
| signature | a signature in a completed connection, in one of the categories in `vote_categories`; or a call out of the home to something on a list of known bad marks, if it was completed (`[lists]`) |
| log | a machine with a Wazuh agent reported failed logins to 8 accounts within 10 minutes from one source |

What can be forged casts none: lone packets, port scans, UDP, and logs that reach the
manager over syslog. It is a sign at most.

| Sign | |
| --- | --- |
| strong | `host_sweep`, `port_sweep`, `decoy_touched`, `spraying`, `canary`, `device_returned`, `device_conflict` |
| weak | `signature_seen`, `stuffing`, `late_events`, `new_device`, `new_contact`, `new_service`, `new_destination`, `regular_contact`, `slow_upload`, `habit_changed`, `absence` |

Most are the reports of the same name. `signature_seen` is any signature without a vote, and any hit on a list without one,
`decoy_touched` a decoy that was only sent packets, `absence` anything that is missing
(`agent_silent`, `lookups_silent`, `sensor_deaf`, `events_missing`, `job_missed`, `fading`),
`habit_changed` also `habit_changed_unproved`.

A sign stands for an hour after it was last seen, `device_returned` and votes for a day.
Seen again, it stands longer, but it never counts for more: **a thousand signatures
without a vote are one weak sign, and no Watch.** `strong`, `hold_minutes` and `holds` in
the settings change this.

| `rule` | Meaning |
| --- | --- |
| `reflex_act` | a host came to Act, with the votes and why. Never repeated while it lasts |
| `reflex_watch` | a host came to Watch, once for a host and day, with the signs that stand, since when, until when, and who told of them |
| `reflex_watches` | how many more there were after 20 in a day |
| `reflex_lost` | more hosts had a vote than there is room for, so some were lost: once a day. Somebody may be doing that on purpose |

How much a host does is not looked at. `reflex` in
`/data/status.json` has numbers for the whole network only: for each day `act` with
`act_by`, `watch`, and `one_vote`, which is how often a rule that is content with one
vote would have acted. `votes_too_old` counts votes that were read more than a day
after they were cast, and so counted for Watch only, `votes_lost` those without room.

To let it see the decoy kit, mount the kit's folder `events/` read-only into the engine
and add its files as inputs with `format = "decoys"`, as shown in `engine.toml`.

Keep in mind:

- **Who takes over a decoy or a machine with an agent, or the address of a host on the
  local network, can bring an innocent host to Act.** So do not connect it to anything
  that blocks.
- A signature is about the host inside, also if that one was attacked. An agent that
  passes on the logs of others is taken at its word.
- There is room for 2,000 hosts inside and 2,000 outside (`inside`, `outside`), and 16 of
  one /64 outside. Nobody at Act is pushed out, and nobody with a vote by what can be forged.
  But whoever gets votes from more addresses than that pushes out the votes of others.
- Name the IPv6 network of guests, too, if they have one. Until then devices with
  IPv6 cannot be told from them in many events, and are left out there.
- `/data/reflex.json` has the addresses of hosts with a sign or vote, what stands, and salted
  hashes of accounts they failed to log in to. All of that goes after a day, when the
  file is written next. To delete it, stop the engine and remove the file.

## What needs attention

The page `http://127.0.0.1:5680/_ui/attention` shows who is at Watch or Act **now**: Act
first, and then the newest change first. For each address it says which device it is, if
that was the same one from the first sign until now, since when it has the level, every sign and vote with its times and its
sources, and what to look at first. It needs `[reflex]` in `engine.toml`; switched off, the
page says so. Nothing can be changed there, and nothing is blocked. `reader` and `owner`
see it, and nobody else.

| It says | Meaning |
| --- | --- |
| Nothing needs attention | nobody is at Watch or Act, as far as anything is looked at. What is not looked at stands below: detectors that are off or still learn, and every source with when it was last heard |
| Nothing is known that needs attention | the same, but something may be missing, and the page says what: a source is silent, was never heard though it should have been, or was not heard for longer than usual when the engine was started; no packets arrive at the sensor, or it has not said lately whether they do; a file for connections was always empty; no records of connections or no signatures are read; older records are still being read; there was no room for all that was found in the last 24 hours; or the page gets no answer from its server |
| Not known | the page has no answer yet, or none for over 30 seconds; or the engine has not called for 30 seconds, or not yet since the index was started, or is an older one. What stood last is shown as the past |
| Switched off | `[reflex]` is not switched on |
| could be made up | another device may have sent this in the name of this one, or it is only unusual. It never leads to Act |
| answered | a vote: there was an exchange with answers. See "Reflex: Watch and Act" |
| told by the machine that was tried | a vote: a machine reported failed logins that came from this address. It is not this host that said so |

- **Whose an address was.** An address can go to another device while signs still stand. If the
  record of devices does not have one and the same device for it from the first sign until now,
  no device is named in the title, and each sign says who had the address then. The record
  knows a period for each address: from when it was given or first seen until the lease ends,
  or until a day after it was last seen. So it cannot tell that an address was given back
  sooner, and then says that it may be either. It does not know what a deleted device had, nor
  more than 16 addresses of a kind for each device. A device that had more IPv4 addresses than
  that at the time may have had any, so then no other one is named in the title either. **For
  IPv6 this is not so**: phones and computers change these all the time, and hardly any device
  would keep its name here. So a wrong device can be named for an IPv6 address if another one
  used it too, and has had more than 16. Nor is it so for what seems to pass on the traffic
  of others, as a gateway does. A device that takes many addresses that nobody gave it looks
  the same, so whoever does that on purpose can have the name of another one shown in the
  title. A device in it is never proof of who did it.
- **IPv6.** "Not in the networks of the home" only means: in none of the networks under
  `internal` in `[rules]`. The public IPv6 network of your home belongs there; without it your
  own devices are shown like strangers. The record of devices may have such an address, but
  cannot tell your device from the router through which a stranger was reached, so the page
  says with what it was seen and names nobody in the title.
- **An input that you do not have** is "never heard" forever, so the page never says that
  nothing needs attention. Take it out of `engine.toml`. The shipped file names Wazuh, flowlanes,
  Zeek and Suricata. An input with `silent_secs = 0`, as those for the demo have, is never
  missed, and does not count as one that looks at anything.
- **A sensor that hears nothing.** If its cable is pulled or the switch no longer copies the
  traffic, Zeek and Suricata go on writing, and only their statistics show it. "No packets
  arrive" is said as soon as the latest ones show none: Zeek writes them every 5 minutes,
  Suricata every 8 seconds. Until each has said something of use after its first start, and if
  its latest word is older than its limit (`silent_secs`; 15 minutes for Zeek, 5 for
  Suricata), the page says that it is not known. So both have to write them, as they do with
  `deploy/sensor`: `policy/misc/stats` in Zeek with an input `zeek-stats`, and `stats` in the
  `eve-log` of Suricata.
- **Records of connections.** An input `zeek-conn` or `flowlanes` that never gave a line is
  named, also if the rest of its source is heard. Not noticed here: that one stops which gave
  some before, while the statistics go on and show packets, or that only a part of the
  traffic is copied. `[absence]` can notice more, and is switched off as shipped. That Suricata
  has no alert, nobody touches a decoy, or another file of Zeek is empty is normal and not said.
- After a start the engine needs some minutes (`silence_grace_secs`) to report that a source is silent. Until
  then the page says that it was not heard for longer than usual.
- All times are by the clock of the engine. If your computer's differs by over 2 minutes, the
  page says so.
- What to look at first is a fixed text for each kind of sign. It does not know more about
  your case than the sign does.
- The engine hands over up to 200 hosts (`page_hosts` under `[reflex]`, at most 1000) and
  512 KiB of them, those at Act first. What is left out is counted on the page.
- A sign that ends goes from an open page by itself. Which detectors are on and learn is
  looked at once a minute.
- The index has all this only in memory. A device that is deleted loses its name here, too.
  Its address stays until the signs have ended.
- The number at the link "Attention" on the other pages is how many are at Watch or Act.
  It is "not known" rather than old, "off" if reflex is, and "not sure" if nobody is there but
  something may be missing. Nothing stands there only if nothing needs attention.
- **Going back to a version before this page**: take `page_hosts` out of `engine.toml` if you
  set it; an older engine does not start with it. Engine and index can be updated one after
  the other: until both are new, the page says that it knows nothing.

## Lists of known bad marks

The engine can hold what the machines of the home do against lists of addresses, certificates
and names that are known to be bad. **It is log only: a hit is a report, and evidence for reflex.
Nothing is blocked, and `tw-respond` hears nothing of it.** There are two parts, and both are off:

- `lists` fetches Feodo Tracker and SSLBL, both of abuse.ch, once an hour.
- `[lists]` in `engine.toml` makes the engine use what lies there, and your own list.

**Read first:** the [terms of use](https://abuse.ch/terms-of-use/). As read on 2026-12-26 they put these two under CC0,
also for commercial use, but they also say that access is only for "Authenticated Users", though
the files need no key. Whether you need an account is for you to settle; `docs/status/threat-lists.md` has what else is
unclear. Whoever fetches shows abuse.ch the public address of the home, and the name and version of this
program, and nothing else. **No real file has been tried yet**: if a list does not look as
expected, it is refused and the status says so.

1. Set `HW_LISTS=yes` in `deploy/.env`.
2. Uncomment `[lists]` in `engine.toml`. Name the networks of guests under `[devices]`, and a public
   IPv6 network of the home in `internal` under `[rules]`: without it these machines count as outside.
3. Run `deploy/start.sh`, and start the engine again: it reads its settings only then.

```
docker compose --project-directory deploy logs lists
docker compose --project-directory deploy exec engine cat /data/status.json
```

`lists` in the second has a `state` for each list:

| `state` | |
| --- | --- |
| `good` | in use, and its source has confirmed it lately |
| `empty` | in use, and there is nothing on it. **For Feodo Tracker this can be right**: abuse.ch says that it has been empty since the botnets on it were taken down |
| `never_fetched` | there never was one: `lists` is not running, or does not get through |
| `too_old` | its source has not confirmed it for 48 hours. It is still used |
| `clock_wrong` | its date lies ahead of the clock of this machine, so nobody knows how old it is: the clock is wrong, or was during the fetch. It is still used, as if it were from now, and this ends with the next fetch by the right clock |
| `newer_ones_refused` | the last one fetched was not taken, for example because it is much smaller; the one before is still used |
| `damaged`, `gone` | its file cannot be used, or was taken away. What the engine has in memory is still used until it is started again |
| `too_large` | the newest one is larger than one list may be, or does not fit beside the others. The one before is still used, if there is one |

`fetching` beside it says when it was last asked for, when that worked, and what was wrong. All but `good`
and `empty` are also reported once a day, as `list_trouble`; that a list was never fetched, only after an hour.
A list that is old is reported as that too, whatever else is the matter with it.

| `rule` | Meaning |
| --- | --- |
| `list_hit` | a machine had to do with something on a list: which machine, which list, which mark, how many connections. Once for a machine, list and day. `medium` if it called out and the two really talked and the mark is of a kind that is worth a vote; otherwise `low`, with the reason. In a `medium` one the text, the first `values` and the first events are of the certain connections; those that prove little are a number of their own, and come after them. `observed` counts both, `weight` only the certain ones |
| `list_hits` | how many hits there was no room for, after 50 of a day. Those with `low` have room of their own |
| `list_trouble` | a list cannot be used, is gone, too large or old, a newer one was refused, its date cannot be right, or its source does not give it out |

A report is told again when there are twice as many, when a `low` one becomes `medium`, and once the day (in UTC) is over.

What a hit is worth follows from what was hit, who called whom, and whether they talked; the
tables are in `crates/tw-marks/README.md`. **Lists stay apart**: each has its own report, and that several have
the same mark makes nothing stronger. For reflex a list and a signature are one kind of evidence,
so a hit alone is a Watch at most, and with a signature still one.

**Your own list** is for marks of attacks that you have confirmed. It works without `lists`, and `docker compose exec` changes it
while the engine runs, which sees it within a minute:

```
e="docker compose --project-directory deploy exec engine hushwatch-engine"
c=/etc/hushwatch/engine.toml
$e marks $c
$e marks $c add - "your name" "why" days=30
$e marks $c remove -
```

With `-` it asks for the mark, and you paste it. **Do that with everything that comes from a report:** strangers choose the
names of their servers, and on the command line your shell would read them. A mark is an address
(`198.51.100.7`, `198.51.100.7:8443`), a name, a link, `cert:`, `ja3:`, `ja4:` or `file:` with the hash. `under` at the end takes in all names under it.
Your reason stands in each report.

Keep in mind:

- **It is a report about a machine, not a verdict.** A listed server may have a new owner, and a page can
  load something from it without anybody wanting it.
- Whoever can get a harmless address onto a public list makes a `medium` report out of a visit to it.
- **SSLBL's certificates are found only through Suricata**, and only up to TLS 1.2: Zeek writes
  another kind of hash, and TLS 1.3 encrypts the certificate.
- Calls from outside to a service of yours are `low`: anybody can call.
- Guests, and `ignore_sources`, are left out; `left_out` counts them.
- `sslbl-ja3` can be fetched too, but its makers say it was not tested against good traffic. Name it in
  `HW_LISTS_NAMES` and in `feeds`; it is never more than `low`.
- SSLBL and Feodo Tracker may be asked every 5 minutes at most, and `lists` keeps to that also after a crash.
  After a refusal (401, 403, 410) it waits a day, and after 429 at least 6 hours.
  `docker compose --project-directory deploy exec lists hushwatch-lists fetch` asks now.
- Is a list much smaller than the last one and you know why? `… hushwatch-lists fetch NAME anyway` takes it.
- `/data/lists.json` has which machine had to do with which mark, for 9 days; your list is
  `/data/lists/local.json`. If `[lists]` is switched off, the first is removed at the next start, and
  your list stays. **Going back to an engine from before this**: take `[lists]` out of `engine.toml` first; an
  older one does not start with it.
- **Memory:** a list has at most 16 MiB and 300,000 marks, and all together 32 MiB and 600,000 (`max_bytes`, `max_marks`,
  `max_all_bytes` and `max_all_marks` under `[lists.marks]`). Used up, and with your own list at 10,000 entries, they took 175 MB at most
  while all were replaced at once, without the rest of the engine (`runs/r440-vm/2026-12-27-lists-memory.json`). The engine may
  use 512 MB (`mem_limit` in `compose.yml`), so raise that with them. For a list of more than 16 MiB `lists` needs
  `HUSHWATCH_LISTS_MAX_MB` in its `environment` too. A list with more than 300,000 marks it does not take at all.
  After a start the lists are read in the order of `feeds`, so if they do not all fit, a later one is left out and reported.
- **If the clock was wrong during a fetch**, `lists` waits its usual pause again from when it sees that, and says so in its log.
- To stop fetching, empty `HW_LISTS` and run
  `docker compose --project-directory deploy --profile lists rm -sf lists`. The lists stay, and get `too_old`.

## Kinds of devices

A camera has no reason to log in at another machine over Telnet, and nobody from outside
should reach a printer. Say on the page about devices what kind of device each one is
(or `$e kind`), and the engine reports what does not fit that kind. **It is only a note:
nothing is blocked, reflex does not count it, and no other report changes because of
it.** It is off; to switch it on, uncomment `[profiles]` in `engine.toml` and
name the networks of guests under `[devices]`.

There are twelve kinds: camera, camera recorder, hypervisor, management port, NAS, plug or
bulb, printer, speaker, switch or access point, television, thermostat, UPS. A device has one
of them or none. Only you set it; the engine never guesses. That a device has a kind
does not confirm it, and one with a made-up address that is not confirmed is dropped after
7 days, with its kind.

| `rule` | Meaning |
| --- | --- |
| `profile_notice` | a device did what its kind never does: which device, which kind, what was seen, which rule, why, and where the rule comes from. Once for a device, rule and day, with how many times. `medium` if the device began it, data came back, and the record shows the device's own hardware address; otherwise `low` |
| `profile_unchecked` | a device that has a kind **is not checked**: which device, why, and since when. Once for a device, reason and day, always `low` |
| `profile_unchecked_more` | how many times there was no room for such a report on a day |
| `profile_notices` | how many times there was no room for a report of its own on a day |
| `profile_file` | there is a mistake in your own file, so **nothing** is checked: once a day until it is right |

A report is told again when there are twice as many, when there is more behind it, and
once after the day (in UTC) is over.

**Many devices are left out unless something tells whose address it is.** Only an address that a
DHCP server or the gateway gave to a device counts as its own. **A NAS, hypervisor, switch,
management port or UPS with a fixed address that was typed in at the device is only `seen`
with it, and nothing it does is checked, even if it has a kind.** Give it a reservation in the
DHCP server instead, and let the device ask for its address. `left_out.address_only_seen` under
`profiles` in `/data/status.json` counts such connections; the page shows for each address
whether it was given.

**Do not count on IPv6 being checked.** The leases that the engine reads are for IPv4, so an IPv6 address is only ever `seen`
with a device, unless the gateway names it in an event about the device. If only the IPv4 network of
guests is named, as above, nobody can even tell a device's IPv6 address from a guest's. Both are
counted (`ipv6_not_told_from_guests`, `ipv6_address_only_seen`) and reported for a device with a
kind. Naming the IPv6 network of guests, too, usually changes only the reason. If it matters for a device, switch off IPv6
in its network, or block IPv6 from there to the outside at the gateway.

Also left out, and counted there: guests at either end, addresses that more than one device may
be using, devices that pass on the traffic of others, `routers`, and `ignore_sources`.

**One forged packet can stop the check of a device.** A packet with the device's hardware address and an
address from outside makes it look like a router, for 7 days. One with its address and another hardware address makes
the address disputed, for about a day. Anybody on the same network can send these, also the device
itself, again and again. The engine cannot tell this from a real router or a real dispute, and rather
says nothing than blames a device for what others did. What you get is `profile_unchecked`. **Take it seriously
for a device that was checked before.** If you know that the device is no router, name it in `not_routers` under `[devices]`.

**A notice with `low` may be about the wrong device.** A lease can be forged too. So where the record does not show the device's own
hardware address, the notice is `low` and says so: behind a router in `routers`, and
for every rule about names, because records of TLS, HTTP and DNS have no hardware address. `medium` is no proof either:
who uses both the hardware address and the address of a device looks like the device.

**Your own rules and exceptions** go into a file of your own; how to write it is in
`crates/tw-profile/README.md`, "Your own file". It names your devices, so keep it out
of Git:

1. Write `deploy/local/profiles.toml`, and `chmod 644` it: the engine runs as another user.
2. Add `- ./local/profiles.toml:/etc/hushwatch/profiles.toml:ro` to the `volumes` of
   `engine` in `compose.yml`, and set `file` under `[profiles]`.
3. Check it: `docker compose --project-directory deploy run --rm engine hushwatch-engine check /etc/hushwatch/engine.toml`.
4. Start the engine again. It reads the file only then.

- **One mistake, and no device is checked, not by the shipped rules either.** Without your file,
  everything that you allowed in it would come back as a report. The log says what is wrong
  and where, `profiles.state` in the status is `failed`, `not_checked` counts what went by, the
  page says so where the kind is chosen, and `profile_file` is reported. The rest of the
  engine goes on.
- **A rule for a device goes by its name on the page**, and only holds if the device has a kind. After you
  give the device another name, the rule does nothing. The log then names the rule, and
  `rules_for_nobody` counts it.
- `leave_out` takes out all rules of a source. `job` leaves none of the shipped rules that
  forbid something; `maker` only takes away exceptions, so there may be more reports.
- Two devices that talk directly within one network do not pass the mirror port, so that is
  not checked.
- `/data/profiles.json` has the devices that did not fit, with up to 10 of the other sides for each rule, and which devices were not checked, for 9
  days. Deleting a device deletes that, too, but not the reports in the index. If `[profiles]` is
  switched off, the file is removed at the next start.

## Signature hits

Suricata's alerts, and UniFi's own threat events, are evidence. Most mean
nothing by themselves, so they are only counted (`rules.signatures` in
`/data/status.json`, with the most frequent ones). They become a report when
another rule finds something about the same host within 10 minutes, before or
after:

| `rule` | Meaning |
| --- | --- |
| `signature_and_canary`, `_spraying`, `_stuffing`, `_host_sweep`, `_port_sweep`, `_late_events` | a hit from or to a host that this other rule reports too |
| `signature_and_new_message`, `signature_and_rare_message` | a hit and a new or rare message that names the same host |
| `signature` | a hit reported by itself: severity 1, and a category that says that something has succeeded or that malware is talking |

The other rule's own report is stored as before. A report about signatures
grows under the same id, so look at it again after 20 minutes for the whole
number. "The addresses may be forged" means that no connection was followed:
anyone can send a single packet in the name of another. The names come from the
rule set, so do not take them for proof.

If one signature says nothing in this network, add its number to `ignore` under
`[rules.signatures]` in `deploy/engine/engine.toml`; it is still counted.

To count two weeks of reports by rule, day, host and signature, use the command
above with `deploy/count-signatures.json`.

## Try it

`deploy/demo.sh` sends generated attacks and ordinary events through the
engine and prints the detections. It should report one canary, one spraying,
one stuffing, one host sweep and one port sweep, and nothing for
`demo-alice` or `10.99.0.6`.

## Red tests

If you test your own network, `deploy/scorecard.sh` tells for each step whether hushwatch reported
it, how soon, and what it missed. A small script on the computer you test from keeps the
journal. Start with [red/README.md](red/README.md).

## Retention and disk use

Days older than `HW_KEEP_DAYS` (14) are deleted, and before that the oldest
days when the store grows over `HW_MAX_GB` (20). The manager deletes its own
alert files after the same number of days. Flow records are given back as soon as the
engine has read them. Container logs are kept to 30 MB for each service.

## Which events are stored

Alerts of rule level `HW_ALERT_LEVEL` and above. With Wazuh's default of 3,
little of what a quiet UniFi network sends is stored: the rules give name
lookups and address leases level 2. Set it to 2 to have those to search.

## Connections the gateway's firewall logs

A UniFi gateway can log each connection that meets a firewall policy. The entries
are stored as alerts with these fields:

| Field | Meaning |
| --- | --- |
| `rule.id` | 100622 or 100625 allowed, 100623 or 100626 blocked or rejected, 100624 anything else, such as address translation |
| `data.unifi_firewall_policy` | the name of the policy, if the gateway sends it |
| `data.unifi_firewall_rule`, `data.unifi_firewall_action` | chain, action and number, such as `LAN_WAN-D-10004`; `A` allowed, `D` or `B` blocked, `R` rejected |
| `data.srcip`, `data.srcport`, `data.dstip`, `data.dstport`, `data.protocol` | the connection; ICMP has no ports |
| `data.device_inbound_interface`, `data.device_outbound_interface` | where it came in and went out; missing if that is the gateway itself |

On the search page, `rule.groups: unifi_firewall` finds all of them, and
`unifi_firewall_allowed` or `unifi_firewall_blocked` those.

Older gateways write `kernel:` before the entry. If nothing before `IN=` has a space
there, as in `kernel: [WAN_LOCAL-D-4000] IN=eth4`, one of Wazuh's own decoders reads the
line: the alert is 100625 or 100626, and `data.action` holds the tag and the policy
instead of the fields for them and for the interfaces.

**What to switch on in UniFi:**

1. The gateway has to send its log to this machine, UDP port 514: "Integrations",
   then "SIEM Server" ([UniFi's article](https://help.ui.com/hc/en-us/articles/33349041044119-UniFi-System-Logs-SIEM-Integration)).
2. In each policy that is to be logged: "Enable Syslog Logging"
   ([UniFi's article](https://help.ui.com/hc/en-us/articles/115003173168-Zone-Based-Firewalls-in-UniFi)).
   The Zones page there counts the hits of each policy. If a policy has no hits, it has
   nothing to log.

**What is not seen:**

- Traffic that no policy with logging meets, and traffic within one network: that
  does not pass the gateway's firewall.
- How much was sent, or for how long. An entry is about one packet.
- Lines in another form. UniFi does not document this one. It is taken from
  lines that others have published, of UniFi gateways in 2025 and 2026, and was not
  compared with every model and version. A line that no decoder knows is dropped
  without a trace, because the manager keeps no archive. To see what the gateway
  sends: `sudo tcpdump -ni any -A udp port 514 | grep DESCR=`
- After `kernel:`, in the short form above: ICMP and whatever else has no ports, which
  the manager drops itself, and entries that are neither allowed nor blocked.

**What it costs.** One alert for each entry, however many there are. Log the policies
you want to look something up in, and not "allow all": the entries take space from
everything else under `HW_MAX_GB`, and syslog that comes faster than the
manager reads it is lost, whatever it says.

All of them have level 3, and no rule counts them, so a flood raises no alert of a
higher level. The engine does not learn them as messages (`firewall_not_learned` in
`/data/status.json`), does not count them as a scan or as failed logins, and they are
never a vote for a block: anybody on the network can forge them. They do count as
events of the manager under `[series]`, so switching a busy policy off can be
reported there as `fading`.

## Stop

```
docker compose --project-directory deploy down        # keeps the data
docker compose --project-directory deploy down -v     # deletes it
```

While it is stopped, syslog and IPFIX sent to this machine are lost: both are
UDP and nobody sends them again. What the manager wrote before is read later,
see "After the engine was stopped".

## Known limits

- **Cisco FTD firewalls.** Wazuh's decoder for them could take many seconds of processor
  time for one line. `start.sh` takes that file from the manager's image and corrects its
  patterns (`deploy/manager/cisco_ftd.sh`). Lines of more than 8192 characters are not read
  as lines of such a firewall. A line made to be slow can still take some tenths of a second.
  If a new version of Wazuh changes the file, `start.sh` stops and says so.
- GeoIP: the pipeline's `geoip` step is accepted and does nothing, so alerts
  have no `GeoLocation` and the dashboard's maps are empty.
- Flow records reach the engine only; they are not stored for searching.
- A scan is found when its connections are reported, which is when they end. A
  connection that never ends is never reported.
- If the sensor or the gateway sees only one direction of much of the traffic,
  answers look like traffic nobody asked for. Raise `unasked_factor` under
  `[rules]`, or name the server in `ignore_sources`.
