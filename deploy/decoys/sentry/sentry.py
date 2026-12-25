"""Guards one decoy: firewall, first packets, proof that it answers.

Starts with just enough privilege to install the firewall and open a raw socket,
then gives it up for good. If a published example is left in the settings, or the
firewall cannot be installed, it ends, and the decoy does not start.
"""
import ipaddress
import json
import os
import select
import socket
import struct
import subprocess
import sys
import time

OUT = "/guard/touch.log"
BEAT = "/guard/beat"
MAX_BYTES = 1_000_000
FORGET = 300.0  # a source that was quiet for so long is new again
SUMMARY = 5.0  # seconds between two looks at who tried more ports
BEAT_EVERY = 15.0
READY = "\0hushwatch-decoy-firewall-on"  # see trees/wait.py

EXAMPLE_MACS = "00:00:5e:00:53:"  # RFC 7042, for documentation
EXAMPLE_NETS = [ipaddress.ip_network(n)
                for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def left_from_examples(env):
    """What in the settings is still as published."""
    def items(key):
        return [x.strip().lower() for x in env.get(key, "").split(",")]

    found = [x for x in items("NAMES") + items("HONEY_USERS") if "example" in x or not x]
    found += [x for x in items("MACS") if x.replace("-", ":").startswith(EXAMPLE_MACS) or not x]
    for x in items("ADDRESSES"):
        if any(ipaddress.ip_address(x) in net for net in EXAMPLE_NETS):
            found.append(x)
    return [x or "(empty)" for x in found]


def way_out(routes):
    """Whether /proc/net/route has a default route."""
    rows = [line.split() for line in routes.splitlines()[1:]]
    return any(len(r) > 7 and r[1] == "00000000" and r[7] == "00000000" for r in rows)


def check_settings(env, routes):
    """Why this must not start, or None."""
    if env.get("PRACTICE") == "1":
        # Example names are right for practice, but only where nobody else is.
        return "PRACTICE is set on a network with a way out" if way_out(routes) else None
    found = left_from_examples(env)
    return f"published examples in .env: {', '.join(found)}" if found else None


def firewall():
    """The decoy may answer. It may never begin."""
    out = ["-A", "OUTPUT", "-m", "conntrack", "--ctdir", "REPLY", "--ctstate"]
    for rule in (
        ["-P", "OUTPUT", "DROP"],
        ["-P", "FORWARD", "DROP"],
        ["-F", "OUTPUT"],
        ["-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"],
        [*out, "ESTABLISHED", "-j", "ACCEPT"],
        # "Port unreachable". RELATED for all would let a helper open connections.
        [*out, "RELATED", "-p", "icmp", "-j", "ACCEPT"],
    ):
        subprocess.run(["iptables", *rule], check=True)
    # No IPv6 at all, unless the machine has none.
    if os.path.exists("/proc/net/if_inet6"):
        for chain in ("INPUT", "OUTPUT", "FORWARD"):
            subprocess.run(["ip6tables", "-P", chain, "DROP"], check=True)


def drop_privileges():
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)


def write(record):
    """A full disk must not end the sentry: the decoy would go with it."""
    record.setdefault("ts", time.time())
    try:
        if os.path.exists(OUT) and os.path.getsize(OUT) > MAX_BYTES:
            os.replace(OUT, OUT + ".1")
        with open(OUT, "a") as f:
            f.write(json.dumps(record) + "\n")
    except OSError as e:
        print(f"cannot write: {e.strerror}", flush=True)


def parse(pkt):
    """(source, protocol, port) of a packet that begins something, else None."""
    if len(pkt) < 20 or pkt[0] >> 4 != 4:
        return None
    ihl = (pkt[0] & 15) * 4
    if ihl < 20 or struct.unpack("!H", pkt[6:8])[0] & 0x1FFF:
        return None  # malformed, or not the first fragment
    src, body = socket.inet_ntoa(pkt[12:16]), pkt[ihl:]
    if pkt[9] == 6 and len(body) >= 14:
        flags = body[13]
        # SYN, and the probes of quiet scanners: FIN, none, FIN+PSH+URG.
        if flags & 0x17 == 0x02 or flags & 0x3F in (0x00, 0x01, 0x29):
            return src, "tcp", struct.unpack("!H", body[2:4])[0]
    elif pkt[9] == 17 and len(body) >= 8:
        return src, "udp", struct.unpack("!H", body[2:4])[0]
    elif pkt[9] == 1 and body[:1] == b"\x08":
        return src, "icmp", 0
    return None


class Sources:
    """Who has been here. Sources can be forged by the thousand, so what is kept and
    what is written are both limited, and a new source is never turned away for
    the forged ones before it: those that were quiet the longest go."""

    def __init__(self, limit=1024, ports=128, burst=200, per_second=1.0):
        self.limit, self.max_ports = limit, ports
        self.burst, self.per_second = burst, per_second
        self.tokens, self.filled = float(burst), None
        self.seen = {}  # the quietest first
        self.untold = 0  # sources that went before they could be reported

    def _may_write(self, now):
        if self.filled is not None:
            gone = max(0.0, now - self.filled)
            self.tokens = min(self.burst, self.tokens + gone * self.per_second)
        self.filled = now
        if self.tokens < 1:
            return False
        self.tokens -= 1
        return True

    def packet(self, now, wall, src, mac, proto, port):
        """The records to write for it."""
        key = {"tcp": 0, "udp": 1, "icmp": 2}[proto] << 16 | port
        s = self.seen.pop(src, None)
        if s and now - s["last"] > FORGET:
            self._gone(s)
            s = None
        if s is None:
            if len(self.seen) >= self.limit:
                self._gone(self.seen.pop(next(iter(self.seen))))
            touch = {"event": "touch", "src": src, "mac": mac, "proto": proto,
                     "dport": port, "ts": wall}
            s = {"ports": {key}, "count": 1, "new": 0, "touch": touch}
        elif key not in s["ports"]:
            if len(s["ports"]) >= self.max_ports:
                s["ports"].clear()  # a long scan goes on being noticed
            s["ports"].add(key)
            s["count"] += 1
            s["new"] += 1
        s["last"] = now
        self.seen[src] = s
        return self._tell(now, s)

    def _tell(self, now, s):
        if s["touch"] and self._may_write(now):
            touch, s["touch"] = s["touch"], None
            return [touch]
        return []

    def _gone(self, s):
        self.untold += bool(s["touch"])

    def summary(self, now):
        records = []
        for src, s in reversed(list(self.seen.items())):  # those still here first
            records += self._tell(now, s)
            if s["new"] >= 3 and not s["touch"] and self._may_write(now):
                records.append({"event": "sweep", "src": src, "ports": s["count"]})
                s["new"] = 0
            elif now - s["last"] > FORGET:
                self._gone(self.seen.pop(src))
        if self.untold:
            records.append({"event": "flood", "src": None, "dropped": self.untold})
            self.untold = 0
        return records


def alive(ports):
    """Every service must answer, asked from the decoy's own network."""
    for port in ports:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=2).close()
        except OSError:
            return False
    return True


def forever(look, pause=1.0):
    """A fault must not end the sentry: its network, and the decoy, go with it."""
    while True:
        try:
            look()
        except Exception as e:  # noqa: BLE001 - whatever it is, go on
            print(f"fault: {type(e).__name__}", flush=True)
            time.sleep(pause)


class Watch:
    def __init__(self, raw, ports):
        self.raw, self.ports = raw, ports
        self.sources = Sources()
        self.next_beat = self.next_summary = 0.0

    def look(self):
        """At one packet, or at none for a second."""
        readable, _, _ = select.select([self.raw], [], [], 1.0)
        now = time.monotonic()
        if readable:
            pkt, (iface, _, kind, _, mac) = self.raw.recvfrom(256)
            # kind 0: sent to us
            hit = parse(pkt) if kind == 0 and iface != "lo" else None
            if hit:
                src, proto, port = hit
                for r in self.sources.packet(now, time.time(), src, mac.hex(":"), proto, port):
                    write(r)
        if now >= self.next_summary:
            self.next_summary = now + SUMMARY
            for r in self.sources.summary(now):
                write(r)
        if now >= self.next_beat:
            self.next_beat = now + BEAT_EVERY
            if alive(self.ports):
                try:
                    with open(BEAT, "w") as f:
                        f.write(str(time.time()))
                except OSError as e:
                    print(f"cannot write: {e.strerror}", flush=True)


def main():
    with open("/proc/net/route") as f:
        wrong = check_settings(os.environ, f.read())
    if wrong:
        print(f"not starting: {wrong}", flush=True)
        time.sleep(10)  # Docker starts it again at once
        sys.exit(1)
    ports = [int(p) for p in os.environ["PORTS"].split(",")]
    firewall()
    raw = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
    ready = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    ready.bind(READY)
    open("/run/ready", "w").close()
    drop_privileges()
    print(f"{os.environ['TREE']}: firewall on, watching", flush=True)

    forever(Watch(raw, ports).look)


if __name__ == "__main__":
    main()
