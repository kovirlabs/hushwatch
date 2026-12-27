#!/bin/sh
# What hushwatch reported of a test of your own network; see README.md, "Red tests".
#   ./scorecard.sh build                      once, and after an update
#   ./scorecard.sh watch                      before the test, until 15 minutes after it
#   ./scorecard.sh table JOURNAL [OPTIONS]    afterwards
# The journal and the results are in local/scorecard, which git ignores.
set -eu
cd "$(dirname "$0")"
umask 077
case ${1:-} in
  build) exec docker compose --profile scorecard build scorecard ;;
  watch | table | help) ;;
  *) echo "usage: scorecard.sh build | watch | table JOURNAL | help" >&2; exit 2 ;;
esac
[ -s local/secrets/reader_password ] || { echo "start hushwatch first: ./start.sh" >&2; exit 1; }
mkdir -p local/scorecard
# As the user who starts it: the password and the results are only for that one.
exec docker compose --profile scorecard run --rm --no-deps --user "$(id -u):$(id -g)" scorecard "$@"
