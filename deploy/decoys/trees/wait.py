"""Runs a decoy for as long as the firewall is on in the network it is in.

The sentry holds this name after it has installed the firewall. Names that begin
with a zero byte belong to a network namespace, so this one can only come from
the sentry of this decoy, and goes when that ends. A sentry that starts again gets
a new network; this then ends too, and Docker starts the decoy again in the new one.

It also keeps the log small. OpenCanary writes a line of any length, and its own
rotation keeps the file that has it: one login with a name of many megabytes would
fill the memory for the log, and nothing would be recorded from then on. So no file
may grow beyond LIMIT, and if one gets there the decoy starts again with a new log.
"""
import os
import resource
import signal
import socket
import subprocess
import sys
import time

LOG = "/raw/canary.log"
# Docker does not start this again, ever, if the sentry is not back by then.
AWAY = 20
LIMIT = 3_000_000  # its own rotation is at 1 MB; two files must fit into 8 MB


def firewall_on():
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.connect("\0hushwatch-decoy-firewall-on")
        return True
    except OSError:
        return False


def log_is_full():
    try:
        return os.stat(LOG).st_size >= LIMIT
    except FileNotFoundError:
        return False


def run(command):
    """Until it ends, the firewall goes or the log is full. True for the last."""
    decoy = subprocess.Popen(command)
    try:
        while decoy.poll() is None and firewall_on():
            if log_is_full():
                return True
            time.sleep(1)
        return False
    finally:
        decoy.terminate()
        try:
            decoy.wait(5)
        except subprocess.TimeoutExpired:
            decoy.kill()
            decoy.wait()


def main():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (LIMIT, LIMIT))
    while not firewall_on():
        time.sleep(0.2)
    if log_is_full():
        os.replace(LOG, LOG + ".1")
    while run(sys.argv[1:]):
        os.replace(LOG, LOG + ".1")
    if not firewall_on():
        time.sleep(AWAY)
    sys.exit(1)


if __name__ == "__main__":
    main()
