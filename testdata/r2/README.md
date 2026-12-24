# R2 test data (generated; no real network data)

| File | Made by |
| --- | --- |
| `suricata/eve.json` | Suricata 8.0.8, pinned image, offline, from `testdata/r1/mirror.pcap`, as in R1 but with `--set outputs.1.eve-log.ethernet=yes`, as the sensor has it |

`cargo test -p tw-device --test network` reads it.
