# R1 test data (generated; no real network data)

What a mirror port at a gateway shows: `crates/tw-testgen/src/mirror.rs` says
what is in it. Addresses are documentation ranges (RFC 5737, RFC 3849) and the
hardware addresses are locally administered.

| File | Made by |
| --- | --- |
| `mirror.pcap`, `flowlanes.json` | `cargo run -p tw-testgen -- mirror testdata/r1` |
| `zeek/*.log` | Zeek 9.0.2, pinned image, offline, with `deploy/sensor/hushwatch.zeek` |
| `suricata/eve.json` | Suricata 8.0.8, pinned image, offline |

`cargo test -p tw-rules --test mirror` reads them, and runs the same containers
again unless `HUSHWATCH_SKIP_LIVE=1`; the commands are in that test. Zeek's
`notice.log` and `packet_filter.log` and Suricata's own log were not kept.
