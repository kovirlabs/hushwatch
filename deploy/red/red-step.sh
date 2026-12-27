#!/bin/sh
# Keeps a journal of what you test on your own network, for hushwatch-scorecard.
# It brings no tools and starts nothing by itself: it runs the command you give
# it, and writes down when it began and ended. It never writes the command or
# what it prints, as both can hold passwords: only the label you type.
#
#   red-step.sh clock [SECONDS]
#   red-step.sh run -l LABEL -k KIND -s OWN-ADDRESS -t TARGET[,TARGET] [-e RULE[,RULE]] -- COMMAND...
#
# The journal is red-journal.txt in this folder, or the file in RED_JOURNAL.
# How to use it and what the kinds are: deploy/README.md, "Red tests".
set -eu
umask 077
LC_ALL=C
export LC_ALL
journal=${RED_JOURNAL:-red-journal.txt}
kinds="port-scan host-scan login-attempts decoy listed-address new-device new-connection
regular-contact slow-upload log-message other"

fail() { printf 'red-step: %s\n' "$1" >&2; exit 2; }
usage() { sed -n '7,8p' "$0" | cut -c 5- >&2; exit 2; }
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# One line of printable text: a line of its own could pretend to be an entry.
line() { # name text most
  case $2 in *[![:print:]]*) fail "$1: only plain letters, digits and signs on one line" ;; esac
  [ ${#2} -le "$3" ] || fail "$1: at most $3 characters"
}

# In one write, so that two of these at the same time do not mix.
put() { printf '%s\n\n' "$1" >> "$journal" || fail "cannot write the journal"; }

clock() {
  within=${1:-3}
  case $within in '' | *[!0-9]* | ?????*) fail "SECONDS is a whole number" ;; esac
  [ "$within" -ge 1 ] || fail "SECONDS is 1 or more"
  echo "Look at the clock of hushwatch's machine, for example with: date -u +%Y-%m-%dT%H:%M:%SZ"
  echo "Type a time that will come in a moment, such as $(now)"
  printf 'and press Enter when that clock shows it: '
  read -r there || fail "nothing was typed"
  here=$(now)
  case $there in
    [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z) ;;
    *) fail "not a time like $here; nothing was written" ;;
  esac
  put "[clock]
here = $here
hushwatch = $there
within = $within"
  echo "Written: $here here is $there there, give or take $within s."
}

step() {
  label='' kind='' source=${RED_SOURCE:-} target='' expect=''
  while [ $# -gt 0 ]; do
    case $1 in
      --) shift; break ;;
      -l | -k | -s | -t | -e)
        [ $# -ge 2 ] || usage
        case $1 in
          -l) label=$2 ;; -k) kind=$2 ;; -s) source=$2 ;; -t) target=$2 ;; -e) expect=$2 ;;
        esac
        shift 2 ;;
      # Not shown: it may be a part of the command.
      *) fail "there must be -- before the command" ;;
    esac
  done
  [ $# -gt 0 ] || usage
  [ -n "$label" ] || fail "a label is missing (-l)"
  [ -n "$source" ] || fail "the address of this computer is missing (-s, or RED_SOURCE)"
  line label "$label" 120
  line source "$source" 200
  line target "$target" 1000
  line expect "$expect" 300
  known=
  for k in $kinds; do [ "$k" != "$kind" ] || known=1; done
  [ -n "$known" ] || fail "the kind (-k) is one of: $(echo $kinds)"

  begin=$(now)
  about="id = $begin-$$
label = $label
kind = $kind
source = $source
target = $target
expect = $expect
start = $begin"
  # If this computer is switched off now, at least the beginning is known.
  put "[begun]
$about"
  # Ctrl-C ends the command, and not the journal.
  trap : INT TERM HUP
  code=0
  "$@" || code=$?
  put "[step]
$about
end = $(now)
exit = $code"
  exit "$code"
}

[ $# -gt 0 ] || usage
what=$1
shift
case $what in
  clock) clock "$@" ;;
  run) step "$@" ;;
  *) usage ;;
esac
