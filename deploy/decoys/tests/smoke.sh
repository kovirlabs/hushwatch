#!/usr/bin/env bash
# Starts the decoys on a private Docker network without a way out, visits them and
# checks what was seen. Touches no real network and no container but its own.
set -euo pipefail
cd "$(dirname "$0")/.."

# A name for this run alone. Everything it starts has it in its name or label.
P="decoy-kit-test-$$"
if [ -n "$(docker ps -aq --filter "name=$P")$(docker network ls -q --filter "name=$P")$(docker volume ls -q --filter "name=$P")" ]; then
  echo "there is something called $P already"; exit 2
fi

# A subnet that neither Docker nor this machine knows, out of the range that is set
# aside for tests of network devices (RFC 2544).
NET=$( { ip -4 -o addr; ip -4 route; docker network ls -q | xargs -r docker network inspect; } | python3 -I -c '
import ipaddress, re, sys
used = [ipaddress.ip_network(x, strict=False) for x in re.findall(r"\b\d+\.\d+\.\d+\.\d+/\d+", sys.stdin.read())]
for i in range(86, 250):
    n = ipaddress.ip_network(f"198.18.{i}.0/24")
    if not any(n.overlaps(u) for u in used if u.prefixlen):
        print(f"198.18.{i}"); break
else:
    sys.exit("no free subnet")')

DIR=$(mktemp -d "${TMPDIR:-/tmp}/$P.XXXX")
mkdir -m 777 "$DIR/events"
EV="$DIR/events"
sed -e "s/192\.0\.2\./$NET./" -e "s/^ALLOW_SRC=.*/ALLOW_SRC=$NET.50/" env.example > "$DIR/env"
{ echo "EVENTS_DIR=$DIR/events"; echo "DECOY_TAG=$P"; echo "SILENT_AFTER=25"; } >> "$DIR/env"

compose() { docker compose -p "$P" --env-file "$DIR/env" -f compose.yaml -f compose.practice.yaml "$@"; }
finish() {
  docker ps -aq --filter "label=$P" | xargs -r docker rm -f >/dev/null 2>&1 || true
  compose down -v >/dev/null 2>&1 || true
  docker image rm "hushwatch-decoys/sentry:$P" "hushwatch-decoys/watcher:$P" >/dev/null 2>&1 || true
  if [ -n "${SMOKE_KEEP:-}" ]; then cat "$EV"/*.jsonl > "$SMOKE_KEEP" || true; fi
  rm -rf "$DIR"
}
trap finish EXIT

PY=$(sed -n 's/^FROM //p' watcher/Dockerfile)
CANARY=$(sed -n 's/^  image: \(thinkst.*\)/\1/p' compose.yaml)
fails=0; n=0
check() { # text, command; tries for up to $3 seconds
  n=$((n + 1)); local until=$((SECONDS + ${3:-0}))
  while ! eval "$2"; do
    if [ $SECONDS -ge $until ]; then echo "FAIL  $1"; fails=$((fails + 1)); return; fi
    sleep 1
  done
  echo "ok    $1"
}
visit() { # last number of the address, what
  docker run --rm --label "$P" --name "$P-visitor-$1" --network "${P}_lan" --ip "$NET.$1" -e "NET=$NET" \
    -v "$PWD/tests/visitor.py:/visitor.py:ro" "$PY" python3 /visitor.py "$2" 2>&1
}
# has SRC KIND [python expression about e]
has() {
  python3 -I - "$EV" "$1" "$2" "${3:-True}" <<'PY'
import glob, json, sys
folder, src, kind, more = sys.argv[1:]
events = [json.loads(x) for path in glob.glob(folder + "/*.jsonl") for x in open(path)]
sys.exit(not any(e["kind"] == kind and (src in ("", e["src"])) and eval(more) for e in events))
PY
}
state() { docker inspect -f '{{.State.Running}} {{.RestartCount}}' "$P-$1-1"; }

echo "practice network $NET.0/24, project $P"
compose up -d --build --quiet-pull >"$DIR/up.log" 2>&1 || { tail -30 "$DIR/up.log"; compose logs; exit 1; }
check "every decoy gives a sign of life" '[ "$(compose exec -T watcher sh -c "ls /guard/*/beat 2>/dev/null | wc -l")" = 3 ]' 60
sleep 5
check "nobody there, no visits seen" '! grep -q "\"src\": \"" "$EV" 2>/dev/null'

check "SSH greets as Ubuntu" 'visit 10 ssh-banner | grep -q "OpenSSH_9.6p1 Ubuntu"'
check "of ports 1 to 499, the PC has 135 and 445 open" '[ "$(visit 11 sweep)" = "[135, 445]" ]'
check "FTP greets with the configured name and refuses a login" 'visit 12 ftp-login | tr "\n" " " | grep -q "example-nas FTP.*rejected"'
check "the NAS page takes a login" 'visit 13 planted-form | grep -q 200'
check "Remote Desktop answers" 'visit 15 rdp | grep -q True'
check "Redis refuses a password" 'visit 16 redis | grep -qE "NOAUTH|WRONGPASS"'
docker run --rm --label "$P" --name "$P-ssh" --network "${P}_lan" --ip "$NET.17" --entrypoint python3 \
  -v "$PWD/tests/ssh_login.py:/ssh_login.py:ro" "$CANARY" /ssh_login.py "$NET.242" root TYPED-PASSWORD >/dev/null 2>&1 || true
check "a closed UDP port answers as closed" 'visit 18 udp | grep -q refused'
visit 50 touch

check "first packet: touch, not confirmed" 'has "$NET.10" touch "e[\"charge\"] == 4 and e[\"confirmed\"] == 0"' 10
check "scan: sweep, not confirmed" 'has "$NET.11" sweep "e[\"charge\"] == 4 and e[\"confirmed\"] == 0"' 10
check "FTP login: login_attempt, confirmed" 'has "$NET.12" login_attempt "e[\"user\"] == \"admin\" and e[\"confirmed\"] == 6"' 10
check "SSH login: login_attempt" 'has "$NET.17" login_attempt "e[\"user\"] == \"root\" and e[\"code\"] == 4002"' 10
check "Redis login: login_attempt, without what was typed" 'has "$NET.16" login_attempt "e[\"user\"] is None and e[\"code\"] == 17001"' 10
check "planted name on the web page: lead_used" 'has "$NET.13" lead_used "e[\"confirmed\"] == 16"' 10
check "planted name in Remote Desktop: lead_used" 'has "$NET.15" lead_used "e[\"code\"] == 14001"' 10
check "allowlisted: recorded with charge 0" 'has "$NET.50" touch "e[\"allowlisted\"] and e[\"charge\"] == 0"' 10

check "a login with a very long name is not missed" 'visit 19 long-name >/dev/null; has "$NET.19" login_attempt "e.get(\"cut\")"' 10
check "what was too long for the log is counted" 'has "" unreadable "e[\"tree\"] == \"nas\""' 45
check "and the logins after it are seen" 'visit 21 planted-form | grep -q 200 && has "$NET.21" lead_used' 30
# OpenCanary fails on such a name and records nothing: see Limits in the README.
visit 20 odd-name >/dev/null || true
check "a name that is not UTF-8: a touch at least" 'has "$NET.20" touch' 10

# 20,000 packets in the names of others.
docker run --rm --label "$P" --name "$P-flood" --cap-add NET_RAW --network "${P}_lan" --ip "$NET.40" -e "NET=$NET" \
  -v "$PWD/tests/visitor.py:/visitor.py:ro" "$PY" python3 /visitor.py flood
visit 22 touch
check "forged sources: counted" 'has "" flood "e[\"src\"] is None and e[\"dropped\"] > 0"' 15
check "a new visitor right after them is seen" 'has "$NET.22" touch' 15
check "the sentry lives on" '[ "$(state dev-sentry)" = "true 0" ]'

check "no password in the events" '! grep -q TYPED-PASSWORD "$DIR"/events/* "$DIR"/events/.offsets.json'
check "no password in what Docker keeps" '! compose logs 2>&1 | grep -q TYPED-PASSWORD'

# A decoy that was taken over must not reach anybody.
OUTBOUND="import socket, sys
for ip, p in (('$NET.242', 22), ('$NET.1', 80), ('1.1.1.1', 443)):
    try: socket.create_connection((ip, p), 2); sys.exit('reached ' + ip)
    except OSError: pass
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try: s.sendto(b'x', ('$NET.242', 53)); sys.exit('UDP left')
except OSError: pass
try: socket.getaddrinfo('example.com', 80); sys.exit('DNS works')
except OSError: pass
print('kept in')"
check "a decoy cannot begin a connection" 'compose exec -T nas-tree python3 -c "$OUTBOUND" | grep -q "kept in"'
check "nor change its firewall" '! compose exec -T --user 65534 nas-sentry iptables -F OUTPUT 2>/dev/null'
check "nor write the records of its sentry" '! compose exec -T nas-tree sh -c "ls /guard" >/dev/null 2>&1'

# Where no sentry has set up a firewall, a decoy waits. Docker starts containers in
# any order after a reboot.
docker run -d --label "$P" --name "$P-bare" --network "${P}_lan" "$PY" sleep 300 >/dev/null
docker run -d --label "$P" --name "$P-early" --network "container:$P-bare" --user 65534:65534 --entrypoint python3 \
  -v "$PWD/trees/wait.py:/wait.py:ro" "$CANARY" /wait.py python3 -c 'print("started")' >/dev/null
sleep 4
check "without a firewall a decoy does not start" '[ "$(docker inspect -f "{{.State.Running}}" "$P-early")" = true ] && [ -z "$(docker logs "$P-early" 2>&1)" ]'

# With a way out, example settings do not start: here on a second network of this run.
sentry_alone() { # PRACTICE
  docker run --rm --label "$P" --name "$P-guard" -e "PRACTICE=$1" -e TREE=x -e PORTS=1 \
    -e NAMES=example-nas,b,c -e MACS=00:00:5e:00:53:01,b,c -e ADDRESSES=198.18.0.1 -e HONEY_USERS=example-user-1 \
    --network "$2" "hushwatch-decoys/sentry:$P" 2>&1 || true
}
docker network create --label "$P" --subnet "${NET%.*}.$((${NET##*.} + 1)).0/24" "$P-open" >/dev/null
check "published examples stop the start" 'sentry_alone "" "$P-open" | grep -q "not starting: published examples.*example-nas"'
check "PRACTICE does not help on a network with a way out" 'sentry_alone 1 "$P-open" | grep -q "not starting: PRACTICE"'
docker network rm "$P-open" >/dev/null

# The sentry of the PC ends by itself, and gets a new network when Docker starts it.
compose exec -T --user 65534 pc-sentry kill -INT 1 || true
sleep 5
check "after a crash of its sentry a decoy comes back by itself" \
  '[ "$(state pc-sentry)" = "true 1" ] && visit 23 rdp | grep -q True' 90

mark=$(date +%s)
compose stop dev-tree >/dev/null 2>&1
check "a dead decoy is reported" 'has "" tree_silent "e[\"tree\"] == \"dev\" and e[\"ts\"] > $mark"' 60
# Not the PC: its sentry has just crashed, and that may be reported, too.
check "a living one is not" '! has "" tree_silent "e[\"tree\"] == \"nas\" and e[\"ts\"] > $mark"'
compose start dev-tree >/dev/null 2>&1
check "and so is its return" 'has "" tree_recovered "e[\"tree\"] == \"dev\" and e[\"ts\"] > $mark"' 45

compose stop >/dev/null 2>&1; compose start >/dev/null 2>&1
check "seen again after all was stopped and started" 'visit 14 touch >/dev/null 2>&1; has "$NET.14" touch' 60
compose restart watcher >/dev/null 2>&1; sleep 4
check "no event twice" '[ -z "$(grep -oh "\"id\": \"[^\"]*\"" "$EV"/*.jsonl | sort | uniq -d)" ]'

# A decoy that was taken over puts something else in the place of its log.
compose exec -T dev-tree sh -c 'rm -f /raw/canary.log /raw/canary.log.1; mkfifo /raw/canary.log'
check "a pipe instead of a log is reported" 'has "" unreadable "e[\"tree\"] == \"dev\""' 45
check "and does not hold up the others" 'visit 25 planted-form | grep -q 200 && has "$NET.25" lead_used' 15
# Or fills its log with short lines as fast as it can.
compose exec -T dev-tree sh -c 'rm -f /raw/canary.log; yes "" | head -c 3000000 > /raw/canary.log'
check "nor do three million empty lines" 'visit 26 planted-form | grep -q 200 && has "$NET.26" lead_used' 15
check "each decoy has files of its own" '[ -s "$EV/nas.jsonl" ] && [ -s "$EV/nas.packets.jsonl" ] && ! grep -q "\"tree\": \"dev\"" "$EV"/nas.*'
check "the watcher goes round" 'docker inspect -f "{{.State.Health.Status}}" "$P-watcher-1" | grep -qx healthy' 45

if [ "$fails" = 0 ]; then echo "all $n checks passed"; else echo "$fails of $n checks failed"; exit 1; fi
