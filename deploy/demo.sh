#!/bin/sh
# Sends generated attacks, and ordinary events that must not be reported,
# through the running engine, and shows the detections. Addresses are
# documentation ranges and an inside range nobody here is assumed to use;
# every event has "demo" in it.
set -eu
cd "$(dirname "$0")"
now=$(date +%s)
send() { docker compose exec -T engine sh -c "cat >> /demo/$1"; }
at() { date -u -d "@$1" +"$2"; }

# 1. A canary is touched.
printf '{"dst_host":"10.99.0.9","dst_port":22,"src_host":"10.99.0.66","src_port":50000,"logtype":4002,"node_id":"demo-canary","utc_time":"%s","logdata":{"USERNAME":"demo"}}\n' \
  "$(at "$now" '%Y-%m-%d %H:%M:%S.000000')" | send opencanary.json

login() { # time address account
  printf '{"timestamp":"%s","rule":{"id":"5710","level":5,"description":"demo: failed login","groups":["sshd","authentication_failed"]},"agent":{"name":"demo-srv"},"id":"demo.%s.%s","data":{"srcip":"%s","srcuser":"%s"}}\n' \
    "$(at "$1" '%Y-%m-%dT%H:%M:%S.000+0000')" "$1" "$3" "$2" "$3"
}
{
  # 2. One address tries many accounts, and many addresses try one account.
  for i in 0 1 2 3 4 5 6 7 8; do login $((now - 60 + i)) 198.51.100.7 "demo-user$i"; done
  for i in 1 2 3 4 5 6 7 8 9; do login $((now - 40 + i)) "203.0.113.$i" demo-admin; done
  # Must not be reported: one person who forgot a password.
  for i in 1 2 3 4 5 6 7 8 9; do login $((now - 20 + i)) 10.99.0.5 demo-alice; done
} | send wazuh-alerts.json

conn() { # time source destination port
  printf '{"ts":%s.0,"uid":"Cdemo%s","id.orig_h":"%s","id.orig_p":40000,"id.resp_h":"%s","id.resp_p":%s,"proto":"tcp"}\n' "$1" "$1$4" "$2" "$3" "$4"
}
{
  # 3. One inside host tries the same port on many others, and many ports on one.
  i=1; while [ $i -le 45 ]; do conn $((now - 50 + i)) 10.99.0.67 "10.99.1.$i" 445; i=$((i + 1)); done
  i=1; while [ $i -le 45 ]; do conn $((now - 50 + i)) 10.99.0.68 10.99.1.1 $((1000 + i)); i=$((i + 1)); done
  # Must not be reported: browsing.
  i=1; while [ $i -le 45 ]; do conn $((now - 50 + i)) 10.99.0.6 "203.0.113.$i" 443; i=$((i + 1)); done
} | send conn.log

echo "sent; waiting for the engine and the index"
sleep 12
umask 077
auth=$(mktemp)
trap 'rm -f "$auth"' EXIT
printf 'user = "reader:%s"\n' "$(cat local/secrets/reader_password)" > "$auth"
port=$(sed -n 's/^HW_API_PORT=//p' .env | tail -n 1)
curl -sS --cacert local/certs/ca.pem -K "$auth" -H 'content-type: application/json' \
  "https://localhost:${port:-9280}/hushwatch-detections-*/_search?filter_path=hits.hits._source.rule,hits.hits._source.summary,hits.hits._source.entity&pretty" \
  -d "{\"size\":50,\"sort\":[{\"@timestamp\":\"asc\"}],\"query\":{\"range\":{\"@timestamp\":{\"gte\":\"now-3m\"}}}}"
