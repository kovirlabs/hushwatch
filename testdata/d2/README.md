# D2 test data (generated; no real network data)

Everything here is generated or produced from generated input. Addresses
are documentation ranges only (RFC 5737 `192.0.2.0/24`,
`198.51.100.0/24`, `203.0.113.0/24`; RFC 3849 `2001:db8::/32`), names
are under `example.com`, `example.net`, `example.org` and `.example`
(RFC 2606), MACs are locally administered (`02:00:00:...`). Times start
at 2026-12-01T10:00:00Z.

| File | Made by |
| --- | --- |
| `d2.pcap` | `cargo run -p tw-testgen -- testdata/d2` (50 packets, 7 flows: DNS over IPv4 and IPv6, HTTP to `/canary-token/...`, TLS 1.2 handshake with SNI and ALPN, SSH banners and KEXINIT, ICMP echo, HTTP to a canary) |
| `wazuh-alerts.json` | same command: Wazuh 4.x alert lines for the Windows host's four TCP flows, Sysmon event 3 fields; our own rule ID (100601) and description, no Wazuh content |
| `flowlanes.json` | same command: flowlanes `flow` events, one per direction per flow |
| `opencanary.json` | same command: one OpenCanary HTTP GET (logtype 3000) for the canary flow |
| `suricata.rules` | hand-written, one rule (sid 9000001) |
| `zeek/*.log` | Zeek 9.0.2, pinned image, offline (see below) |
| `suricata/eve.json`, `suricata/fast.log` | Suricata 8.0.8, pinned image, offline (see below) |

`generated_inputs_match_the_generator` (in `crates/tw-ingest/tests/d2_join.rs`)
fails if the generated files and the generator drift apart.

Zeek and Suricata outputs were produced with the commands below (Git Bash
on Windows: prefix `MSYS_NO_PATHCONV=1` and use `$(pwd -W)`); the test
`live_replay_joins` runs the same containers into `target/tmp/d2-live`
unless `HUSHWATCH_SKIP_LIVE=1`. Between runs only Zeek `uid`s, Suricata
`flow_id`s and the Suricata `stats` record's wall-clock time differ; the
`suricata.log` and `stats.log` files and Zeek's `packet_filter.log` were
not kept.

```
docker run --rm --memory 1g --network none -v "$PWD/testdata/d2:/data" -w /data/zeek \
  zeek/zeek@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366 \
  zeek -C -r /data/d2.pcap LogAscii::use_json=T \
  policy/protocols/conn/community-id-logging policy/protocols/ssl/ssl-log-ext

docker run --rm --memory 1g --network none --entrypoint suricata -v "$PWD/testdata/d2:/data" \
  jasonish/suricata@sha256:d5a3a1785299ab40918d465e54fedf8e3afeeedba76bb64b0cc74dbc20bda2c3 \
  -r /data/d2.pcap -l /data/suricata -k none -S /data/suricata.rules --runmode single \
  --set outputs.1.eve-log.community-id=true \
  --set app-layer.protocols.tls.ja3-fingerprints=yes \
  --set app-layer.protocols.tls.ja4-fingerprints=yes \
  --set app-layer.protocols.ssh.hassh=yes
```

Suricata's `tls.ja3` (client) appears in `eve.json` because JA3S needs the
JA3 option on; hushwatch does not use it (not in the fingerprint set).
