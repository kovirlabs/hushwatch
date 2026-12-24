#!/bin/bash
# Deletes finished sensor logs: first those older than KEEP_HOURS, then the
# oldest until all are under MAX_MB. Never the files being written.
set -euo pipefail
dir=${1:?log folder}; keep=${KEEP_HOURS:-72}; max=${MAX_MB:-40000}
cd "$dir"
finished() { # Zeek: name.<date>.log; Suricata: eve-<date>-<hour>.json, quiet for 2 hours
  find zeek suricata -maxdepth 1 -type f "$@" \( -name '*.20??-??-??-*.log' -o -name 'eve-20??-??-??-??.json' -mmin +120 \)
}
finished -mmin +$((keep * 60)) | while IFS= read -r f; do rm -f -- "$f"; done
while [ "$(du -sm . | cut -f1)" -gt "$max" ]; do
  old=$(finished | xargs -rd '\n' ls -tr -- | head -n1 || true)
  [ -n "$old" ] || { echo "over ${max} MB and nothing finished to delete" >&2; exit 1; }
  rm -f -- "$old"
done
