#!/bin/sh
# Starts the hushwatch prototype. Safe to run again: it only makes what is
# missing. usage: ./start.sh [--dashboard] [--no-build]
set -eu
cd "$(dirname "$0")"
umask 077
profile= build=--build
for a in "$@"; do
  case $a in
    --dashboard) profile="$profile --profile dashboard" ;;
    --no-build) build= ;;
    *) sed -n '2,3p' "$0"; exit 2 ;;
  esac
done

[ -f .env ] || { echo "copy env.example to .env and fill it in first" >&2; exit 1; }
# Not run as a script: only plain NAME=value lines are taken from it.
get() { sed -n "s/^$1=//p" .env | tail -n 1; }
senders=$(get HW_SYSLOG_SENDERS)
keep=$(get HW_KEEP_DAYS)
level=$(get HW_ALERT_LEVEL)
[ -n "$senders" ] || { echo "HW_SYSLOG_SENDERS is empty in .env" >&2; exit 1; }
for v in $senders ${keep:-14} ${level:-3}; do
  case $v in *[!0-9a-fA-F.:/]*) echo "not an address or number: $v" >&2; exit 1 ;; esac
done

for f in wazuh-unifi-decoder/ubiquiti_decoders.xml wazuh-unifi-rules/ubiquiti_rules.xml; do
  [ -f "../third_party/$f" ] || { git -C .. submodule update --init third_party; break; }
done

mkdir -p local/secrets local/certs
new() { [ -s "local/secrets/$1" ] || printf '%s%s' "$(openssl rand -hex 16)" "${2:-}" > "local/secrets/$1"; }
new admin_password
new reader_password
new owner_password
new wazuh_password
new engine_password
new dashboard_password
# The Wazuh API wants upper and lower case, a digit and a symbol.
new wazuh_api_password .Aa1
s() { cat "local/secrets/$1"; }
cat > local/secrets/users.new <<X
admin:admin:$(s admin_password)
reader:reader:$(s reader_password)
owner:owner:$(s owner_password)
wazuh:admin:$(s wazuh_password)
engine:engine:$(s engine_password)
kibanaserver:admin:$(s dashboard_password)
X
cmp -s local/secrets/users.new local/secrets/users || cat local/secrets/users.new > local/secrets/users
rm local/secrets/users.new
printf 'DASHBOARD_PASSWORD=%s\nAPI_PASSWORD=%s\n' "$(s dashboard_password)" "$(s wazuh_api_password)" > local/secrets/dashboard.env

sensor=$(get HW_SENSOR_HOST)
if [ -n "$sensor" ]; then
  profile="$profile --profile sensor"
  key=local/secrets/feed_key
  [ -s $key ] || ssh-keygen -q -t ed25519 -N '' -C hushwatch-feed -f $key
  [ -s local/secrets/feed_known_hosts ] || {
    echo "The sensor's host key is missing: write it to deploy/local/secrets/feed_known_hosts." >&2
    echo "The sensor needs this key: $(cat $key.pub)" >&2
    echo "Both are described in deploy/README.md, under Sensor." >&2
    exit 1
  }
  # ssh accepts a key that others can read only if it belongs to somebody
  # else, which it does for the user in the container.
  chmod 755 local/secrets
  chmod 644 $key local/secrets/feed_known_hosts
  chmod 700 local
fi

case $(get HW_LISTS) in
  yes) profile="$profile --profile lists" ;;
  ""|no) ;;
  *) echo "HW_LISTS in .env must be yes, no or empty" >&2; exit 1 ;;
esac

ca=local/certs/ca
if [ ! -s $ca.pem ]; then
  openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -subj "/CN=hushwatch local CA" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign \
    -keyout $ca.key -out $ca.pem 2> /dev/null
fi
cert() {
  c=local/certs/$1
  [ -s "$c.pem" ] && return
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$2" -keyout "$c.key" -out "$c.csr" 2> /dev/null
  printf 'subjectAltName=DNS:%s,DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n' "$2" > "$c.ext"
  openssl x509 -req -in "$c.csr" -CA $ca.pem -CAkey $ca.key -CAcreateserial -days 1825 \
    -extfile "$c.ext" -out "$c.pem" 2> /dev/null
  rm "$c.csr" "$c.ext"
}
cert index hushwatch-index
cert manager wazuh.manager
cert dashboard wazuh.dashboard

list=$(for a in $senders; do printf '    <allowed-ips>%s</allowed-ips>\\n' "$a"; done)
sed -e "s|@SENDERS@|${list%\\n}|" -e "s|@KEEP_DAYS@|${keep:-14}|g" -e "s|@ALERT_LEVEL@|${level:-3}|" manager/ossec.conf.in > local/ossec.conf

# Wazuh's decoder for Cisco FTD firewalls, made faster: see manager/cisco_ftd.sh.
image=$(sed -n 's/^ *image: \(wazuh\/wazuh-manager:[^ ]*\).*/\1/p' compose.yml)
docker run --rm --network none --entrypoint cat "$image" /var/ossec/ruleset/decoders/0062-cisco-ftd_decoders.xml \
  | sh manager/cisco_ftd.sh > local/cisco_ftd.new
mv local/cisco_ftd.new local/cisco_ftd.xml

# The manager reads all of these when it starts. Their checksum is in its
# environment, so compose makes a new container when one has changed, and only then.
# If that fails, the old one is still different and the next run tries again.
files=$(cat local/ossec.conf local/cisco_ftd.xml ../third_party/wazuh-unifi-decoder/ubiquiti_decoders.xml \
  ../third_party/wazuh-unifi-rules/ubiquiti_rules.xml manager/decoders/*.xml manager/rules/*.xml | cksum)
printf 'INDEXER_PASSWORD=%s\nAPI_PASSWORD=%s\nHUSHWATCH_FILES=%s\n' \
  "$(s wazuh_password)" "$(s wazuh_api_password)" "$files" > local/secrets/manager.env

# The containers run as users of their own, and compose hands files over as
# they are. The folder above them is closed to other users of this machine.
chmod 700 local
chmod 755 local/secrets local/certs
chmod 644 local/secrets/users local/secrets/engine_password local/certs/*.pem local/ossec.conf local/cisco_ftd.xml
chmod 644 local/certs/index.key local/certs/manager.key local/certs/dashboard.key

# shellcheck disable=SC2086
docker compose $profile up -d $build --wait --wait-timeout 600
ui=$(get HW_UI_PORT)
echo "Search page: http://127.0.0.1:${ui:-5680}/_ui/  (user reader, password in deploy/local/secrets/reader_password)"
echo "To name, confirm or delete devices there: user owner, password in deploy/local/secrets/owner_password"
