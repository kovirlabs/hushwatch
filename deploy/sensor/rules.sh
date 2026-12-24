#!/bin/bash
# New signatures, then a reload without a gap in listening.
set -euo pipefail
cd "${1:?folder of compose.yml}"
docker compose run --rm -T suricata-rules
docker compose kill -s USR2 suricata
