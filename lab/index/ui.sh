#!/bin/sh
# Tests the search page in a real browser against a throwaway index.
# usage: lab/index/ui.sh [FOLDER FOR A SCREENSHOT]
set -eu
cd "$(dirname "$0")"
here=$(pwd) out=${1:-} name=hushwatch-ui-check
port=${UI_PORT:-19341} cpus=${HW_CPUSET:-}
browser=mcr.microsoft.com/playwright:v1.66.0-noble
password=$(openssl rand -hex 16)
work=$(mktemp -d)
clean() { docker rm -f "$name" > /dev/null 2>&1 || true; rm -rf "${work:?}"; }
clean_and_say() { docker logs "$name" 2>&1 | tail -5; clean; }
trap clean_and_say EXIT
printf 'admin:admin:%s\nreader:reader:%s\n' "$password" "$password" > "$work/users"
chmod 755 "$work"; chmod 644 "$work/users"
docker run -d --name "$name" ${cpus:+--cpuset-cpus "$cpus"} --network host --tmpfs /data:uid=10001,mode=700 \
  -v "$work/users:/run/users:ro" -e HUSHWATCH_INDEX_DATA=/data -e HUSHWATCH_INDEX_USERS=/run/users \
  -e HUSHWATCH_INDEX_PLAIN=1 -e "HUSHWATCH_INDEX_LISTEN=127.0.0.1:$port" -e HUSHWATCH_INDEX_MIN_FREE_GB=0 \
  "${INDEX_IMAGE:-hushwatch/index:local}" > /dev/null
sleep 3
docker run --rm ${cpus:+--cpuset-cpus "$cpus"} --network host -v "$here:/lab:ro" ${out:+-v "$out:/out" -e OUT=/out} \
  -v hushwatch-ui-check-npm:/work -e "UI_URL=http://127.0.0.1:$port" -e "UI_PASSWORD=$password" "$browser" \
  sh -c 'cd /work && { [ -d node_modules/playwright ] || { npm init -y > /dev/null && npm i --silent playwright@1.66.0; }; } && node /lab/ui.mjs'
