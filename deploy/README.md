# The hushwatch prototype

Five containers under the compose project `hushwatch`:

| Service | What it does | Reached at |
| --- | --- | --- |
| `manager` | Stock Wazuh 4.14.10 manager with the UniFi decoder and rules; its own Filebeat ships the alerts | UDP 514 on `HW_LISTEN_IP` |
| `index` | hushwatch-index: storage, search API and search page, in place of the Java indexer | search page `http://127.0.0.1:5680/_ui/`, API `https://127.0.0.1:9280` |
| `flowlanes` | IPFIX collector | UDP 2055 on `HW_LISTEN_IP` |
| `engine` | hushwatch-engine: canary, spraying and stuffing, and fast reconnaissance | nothing |
| `dashboard` | The stock Wazuh dashboard, only with `--dashboard` | `https://127.0.0.1:5681` |

The engine only writes down what it finds. Nothing here blocks or changes
anything on the network.

## Start

```
git submodule update --init
cp deploy/env.example deploy/.env     # then set the address and the senders
deploy/start.sh                       # add --dashboard for the stock dashboard
```

`start.sh` can be run again at any time. It makes passwords and certificates
once, under `deploy/local/`, which Git ignores and other users of the machine
cannot open. The search page takes the user `reader` and the password in
`deploy/local/secrets/reader_password`. From another machine, go through SSH:

```
ssh -L 5680:127.0.0.1:5680 USER@THIS-MACHINE     # then http://127.0.0.1:5680/_ui/
```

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

## Try it

`deploy/demo.sh` sends generated attacks and ordinary events through the
engine and prints the detections. It should report one canary, one spraying,
one stuffing, one host sweep and one port sweep, and nothing for
`demo-alice` or `10.99.0.6`.

## Retention and disk use

Days older than `HW_KEEP_DAYS` (14) are deleted, and before that the oldest
days when the store grows over `HW_MAX_GB` (20). The manager deletes its own
alert files after the same number of days. Flow records are given back as soon as the
engine has read them. Container logs are kept to 30 MB for each service.

## Which events are stored

Alerts of rule level `HW_ALERT_LEVEL` and above. With Wazuh's default of 3,
little of what a quiet UniFi network sends is stored: the rules give name
lookups and address leases level 2. Set it to 2 to have those to search.

## Stop

```
docker compose --project-directory deploy down        # keeps the data
docker compose --project-directory deploy down -v     # deletes it
```

While it is stopped, syslog and IPFIX sent to this machine are lost: both are
UDP and nobody sends them again.

## Known limits

- GeoIP: the pipeline's `geoip` step is accepted and does nothing, so alerts
  have no `GeoLocation` and the dashboard's maps are empty.
- Flow records reach the engine only; they are not stored for searching.
- Zeek and Suricata on live traffic need a mirror port and are not here.
