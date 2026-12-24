#!/bin/sh
# Tests the page about devices in a real browser: a throwaway index and engine
# on this machine, with generated devices, some of them with hostile names.
# Needs `cargo build -p hushwatch-index-server -p hushwatch-engine` before.
# usage: lab/index/devices.sh [FOLDER FOR SCREENSHOTS]
# BIN: folder of the programs. PLAYWRIGHT: a folder with node_modules/playwright
# to use, with its browser, instead of the container. UI_BROWSER: chromium,
# firefox or webkit.
set -eu
cd "$(dirname "$0")"
here=$(pwd) out=${1:-}
bin=$(cd "${BIN:-../../target/debug}" && pwd)
port=${UI_PORT:-19351}
browser=mcr.microsoft.com/playwright:v1.66.0-noble
password=$(openssl rand -hex 16)
work=$(mktemp -d)
index= engine= watch=
clean() {
  for p in $watch $engine $index; do kill "$p" 2> /dev/null || true; done
  wait
  rm -rf "${work:?}"
}
trap clean EXIT
for r in reader owner engine; do printf '%s:%s:%s-%s\n' $r $r "$password" $r; done > "$work/users"
printf '%s-engine' "$password" > "$work/password"
printf -- '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n' > "$work/ca"
cat > "$work/engine.toml" <<T
state = "$work/state"
[index]
url = "http://127.0.0.1:$port"
user = "engine"
password_file = "$work/password"
ca_file = "$work/ca"
T
for f in dhcp conn ssl; do
  : > "$work/$f.log"
  printf '[[input]]\npath = "%s"\nformat = "zeek-%s"\nsource = "sensor-zeek"\n' "$work/$f.log" "$f" >> "$work/engine.toml"
done
: > "$work/trap.json"
printf '[[input]]\npath = "%s"\nformat = "opencanary"\nsource = "trap"\n' "$work/trap.json" >> "$work/engine.toml"
printf '[devices]\nguest_networks = ["10.50.0.0/24"]\n' >> "$work/engine.toml"

HUSHWATCH_INDEX_DATA="$work/data" HUSHWATCH_INDEX_USERS="$work/users" HUSHWATCH_INDEX_PLAIN=1 \
  HUSHWATCH_INDEX_LISTEN="127.0.0.1:$port" HUSHWATCH_INDEX_MIN_FREE_GB=0 "$bin/hushwatch-index" 2> "$work/index.log" &
index=$!
i=0
until curl -s -o /dev/null "http://127.0.0.1:$port/_ui/icon.svg"; do
  i=$((i + 1))
  if [ $i -gt 100 ] || ! kill -0 $index; then cat "$work/index.log" >&2; exit 1; fi
  sleep 0.2
done
node "$here/devices.mjs" generate "$work" 2> /dev/null ||
  docker run --rm -v "$here:/lab:ro" -v "$work:$work" --user "$(id -u)" "$browser" node /lab/devices.mjs generate "$work"
"$bin/hushwatch-engine" run "$work/engine.toml" 2> "$work/engine.log" &
engine=$!
# The test says when the engine is to be killed; from a container it could not.
(until [ -e "$work/kill" ]; do sleep 0.2; done; kill -9 "$engine") &
watch=$!
export UI_URL="http://127.0.0.1:$port" UI_PASSWORD="$password" STATE="$work/state"
if [ -n "${PLAYWRIGHT:-}" ]; then
  OUT=$out node "$here/devices.mjs"
else
  docker run --rm --init --network host --user "$(id -u)" -e HOME=/tmp -e UI_URL -e UI_PASSWORD -e STATE -e UI_BROWSER \
    -v "$work:$work" -v "$here:/lab:ro" ${out:+-v "$out:/out" -e OUT=/out} "$browser" \
    sh -c 'mkdir /tmp/w && cd /tmp/w && npm init -y > /dev/null && npm i --silent playwright@1.66.0 && PLAYWRIGHT=/tmp/w node /lab/devices.mjs'
fi
