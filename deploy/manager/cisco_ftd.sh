#!/bin/sh
# Reads Wazuh's decoder file for Cisco FTD firewalls, and writes it so that no line can
# take it seconds. start.sh takes the file from the manager's image: it is Wazuh's, under
# a licence of its own, and so not in this repo.
#
# Its patterns begin with "any text without %, then %FTD", and may begin anywhere. A line
# without that is read again from each of its characters. A match can always begin at the
# start of the line or behind a %, so now only those places are tried.
# An address, as in (\S+)/(\S+), could be divided at each / in it, and all of them were
# tried, together with all of the next address. What follows is the same for each, so now
# the first that fits is kept: (?>...). The same for a name before it, as in (\S+):(\S+)/.
# What is still slow with length is held down by taking no line of more than 8192
# characters for one of such a firewall.
set -eu
name='(?>\1:(?=\\S+/\\S))' address='(?>(\\S+)@(?=\\S))'
new=$(sed -E \
  -e 's#>\[\^%\]\*%FTD-#>^(?!.{8193}).*?%FTD-#' \
  -e 's#>\(\[\^%\]\+\)\?%\(FTD\)-#>(?:^|%)([^%]+)?%(FTD)-#' \
  -e "s#(\\(\\\\S\\+\\)|\\\\S\\+):\\(\\\\S\\+\\)/#$name$address#g" \
  -e "s#\\(\\\\S\\+\\)/#$address#g" -e 's#@\(\?=#/(?=#g')
has() { printf '%s\n' "$new" | grep -cF -- "$1" || true; }
first=$(has '<prematch type="pcre2">') then=$(has '<regex')
# Every pattern is one of the two, or the file is not as it was when this was written.
if [ "$first" = 0 ] || [ "$(has '<prematch type="pcre2">^(?!.{8193}).*?%FTD-')" != "$first" ] ||
   [ "$then" = 0 ] || [ "$(has '<regex type="pcre2">(?:^|%)([^%]+)?%(FTD)-')" != "$then" ]; then
  echo "Wazuh's decoder for Cisco FTD firewalls is not as expected: see deploy/manager/cisco_ftd.sh" >&2
  exit 1
fi
printf '%s\n' "$new"
