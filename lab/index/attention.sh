#!/bin/sh
# Tests the page "What needs attention" in a real browser: a throwaway index and
# engine on this machine, with generated events, some of them with hostile texts.
# Needs `cargo build -p hushwatch-index-server -p hushwatch-engine` before.
# usage: lab/index/attention.sh [FOLDER FOR SCREENSHOTS]
# BIN, PLAYWRIGHT, UI_BROWSER: as for devices.sh. OLD: a folder with programs from
# before this page, to try them together with the new ones; left out without it.
set -eu
cd "$(dirname "$0")"
here=$(pwd) out=${1:-}
bin=$(cd "${BIN:-../../target/debug}" && pwd)
old=${OLD:+$(cd "$OLD" && pwd)}
port=${UI_PORT:-19361}
browser=mcr.microsoft.com/playwright:v1.66.0-noble
password=$(openssl rand -hex 16)
work=$(mktemp -d)
keeper=
clean() {
  [ -z "$keeper" ] || kill "$keeper" 2> /dev/null || true
  wait
  rm -rf "${work:?}"
}
trap clean EXIT
for r in admin reader owner engine; do printf '%s:%s:%s-%s\n' $r $r "$password" $r; done > "$work/users"
printf '%s-engine' "$password" > "$work/password"
printf -- '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n' > "$work/ca"
cat > "$work/off.toml" <<T
state = "$work/state"
[index]
url = "http://127.0.0.1:$port"
user = "engine"
password_file = "$work/password"
ca_file = "$work/ca"
T
for f in zeek-dhcp zeek-conn decoys suricata-eve wazuh-alerts; do
  : > "$work/$f"
  printf '[[input]]\npath = "%s"\nformat = "%s"\nsource = "from-%s"\n' "$work/$f" "$f" "$f" >> "$work/off.toml"
done
printf '[devices]\nguest_networks = ["10.50.0.0/24"]\n' >> "$work/off.toml"
{ cat "$work/off.toml"; printf '[reflex]\nenabled = true\npage_hosts = 40\n'; } > "$work/on.toml"
# An older engine does not start with a setting it does not know.
{ cat "$work/off.toml"; printf '[reflex]\nenabled = true\n'; } > "$work/old.toml"

# The test says in a file what is to run; from a container it could not start it.
keep() {
  index= engine=
  gone() { for p in $engine $index; do kill -9 "$p" 2> /dev/null || true; done; wait; exit 0; }
  trap gone TERM
  while :; do
    if [ -e "$work/order" ]; then
      read -r what which < "$work/order"
      from=$bin
      case $which in old*) from=$old ;; esac
      case $what in
        index)
          [ -z "$index" ] || { kill "$index" || true; wait "$index" || true; } 2> /dev/null
          HUSHWATCH_INDEX_DATA="$work/data-$from" HUSHWATCH_INDEX_USERS="$work/users" HUSHWATCH_INDEX_PLAIN=1 \
            HUSHWATCH_INDEX_LISTEN="127.0.0.1:$port" HUSHWATCH_INDEX_MIN_FREE_GB=0 \
            "$from/hushwatch-index" 2>> "$work/index.log" &
          index=$!
          ;;
        engine)
          [ -z "$engine" ] || { kill "$engine" || true; wait "$engine" || true; } 2> /dev/null
          engine=
          case $which in
            none) ;;
            *) "$from/hushwatch-engine" run "$work/$which.toml" 2>> "$work/engine.log" & engine=$! ;;
          esac
          ;;
      esac
      rm "$work/order"
    fi
    sleep 0.1
  done
}
mkdir -p "$work/data-$bin" ${old:+"$work/data-$old"}
keep &
keeper=$!
export UI_URL="http://127.0.0.1:$port" UI_PASSWORD="$password" WORK="$work" WITH_OLD="$old"
if [ -n "${PLAYWRIGHT:-}" ]; then
  OUT=$out node "$here/attention.mjs"
else
  docker run --rm --init --network host --user "$(id -u)" -e HOME=/tmp -e UI_URL -e UI_PASSWORD -e WORK -e WITH_OLD -e UI_BROWSER \
    -v "$work:$work" -v "$here:/lab:ro" ${out:+-v "$out:/out" -e OUT=/out} "$browser" \
    sh -c 'mkdir /tmp/w && cd /tmp/w && npm init -y > /dev/null && npm i --silent playwright@1.66.0 && PLAYWRIGHT=/tmp/w node /lab/attention.mjs'
fi
