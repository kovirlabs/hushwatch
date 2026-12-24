#!/bin/bash
# Dummy files only, in a throwaway folder.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
mkdir "$t/zeek" "$t/suricata"; cd "$t"
mk() { head -c "$3" /dev/zero > "$1"; touch -d "$2" "$1"; }
mk zeek/conn.log '9 days ago' 10
mk zeek/conn.2026-01-01-10-00-00.log '4 days ago' 10
mk zeek/dns.2026-01-03-10-00-00.log '5 hours ago' 3M
mk zeek/dns.2026-01-03-11-00-00.log '4 hours ago' 3M
mk suricata/eve-2026-01-01-10.json '4 days ago' 10
mk suricata/eve-2026-01-03-15.json '1 minute ago' 10
mk suricata/suricata.log '9 days ago' 10
KEEP_HOURS=72 MAX_MB=5 bash "$here/clean-logs.sh" "$t"
got=$(find . -type f | sort | tr '\n' ' ')
want='./suricata/eve-2026-01-03-15.json ./suricata/suricata.log ./zeek/conn.log ./zeek/dns.2026-01-03-11-00-00.log '
[ "$got" = "$want" ] || { echo "FAIL: $got"; exit 1; }
if MAX_MB=0 bash "$here/clean-logs.sh" "$t" 2>/dev/null; then echo "FAIL: no error when nothing can go"; exit 1; fi
[ -e zeek/conn.log ] && [ -e suricata/eve-2026-01-03-15.json ] && echo ok
