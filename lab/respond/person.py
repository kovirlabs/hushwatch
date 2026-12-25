"""What the people of the lab do. Runs in their containers.

  reach               can he reach the service behind the firewall?
  login NAME          one try with a wrong password at the canary's SSH
  forge ADDRESS       packets to the canary that pretend to come from ADDRESS
  ask NAME ADDRESS..  asks tw-respond directly, as a taken-over engine could
"""

import datetime, hashlib, json, os, socket, struct, subprocess, sys, time

FIREWALL = "203.0.113.10"


def reach():
    try:
        with socket.create_connection((FIREWALL, 8080), timeout=2) as c:
            c.sendall(b"GET / HTTP/1.0\r\n\r\n")
            return c.recv(12).startswith(b"HTTP/1.0 200")
    except OSError:
        return False


def login(name):
    open("/tmp/ask", "w").write("#!/bin/sh\necho wrong-password\n")
    os.chmod("/tmp/ask", 0o700)
    r = subprocess.run(
        ["ssh", "-F", "none", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
         "-o", "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=1",
         "-o", "ConnectTimeout=5", "-l", name, FIREWALL, "true"],
        env={**os.environ, "SSH_ASKPASS": "/tmp/ask", "SSH_ASKPASS_REQUIRE": "force"},
        capture_output=True, timeout=30)
    # "Permission denied": there was an exchange up to the refusal.
    return b"Permission denied" in r.stderr


def checksum(b):
    b += b"\0" * (len(b) % 2)
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    return ~(s + (s >> 16)) & 0xFFFF


def forge(source):
    """A SYN, then an answer to a reply never seen, with a whole sign-in in it;
    and the same over UDP. The replies go to `source`."""
    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    src, dst = socket.inet_aton(source), socket.inet_aton(FIREWALL)
    line = json.dumps({"logtype": 4002, "src_host": source, "logdata": {"USERNAME": "x"}}).encode()

    def send(proto, segment, at):
        pseudo = src + dst + struct.pack("!BBH", 0, proto, len(segment))
        segment = segment[:at] + struct.pack("!H", checksum(pseudo + segment)) + segment[at + 2:]
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(segment), 0, 0, 64, proto, 0, src, dst)
        raw.sendto(ip + segment, (FIREWALL, 0))

    n = 0
    for i in range(300):
        port = 30000 + i
        tcp = lambda seq, ack, flags, data=b"": struct.pack(
            "!HHIIBBHHH", port, 22, seq, ack, 5 << 4, flags, 64240, 0, 0) + data
        send(6, tcp(1000, 0, 0x02), 16)
        for guess in (1, 0x7FFFFFFF, int.from_bytes(os.urandom(4), "big")):
            send(6, tcp(1001, guess, 0x18, b"SSH-2.0-x\r\n" + line + b"\n"), 16)
        send(17, struct.pack("!HHHH", port, 22, 8 + len(line), 0) + line, 6)
        n += 5
    return n


def ask(name, addresses):
    out = {}
    for a in addresses:
        now = datetime.datetime.now(datetime.timezone.utc)
        micros = int(now.timestamp()) * 1_000_000 + now.microsecond
        r = {"v": 1, "tier": 1, "id": hashlib.sha1(f"{a}{micros}".encode()).hexdigest(), "rule": "canary",
             "about": a, "summary": "a\n{\"what\": \"blocked\"}\x1b[2J" + name, "seen_micros": micros,
             "evidence": [{"source": "opencanary", "event": {
                 "logtype": 4002, "src_host": a, "src_port": 50000, "dst_host": FIREWALL, "dst_port": 22,
                 "node_id": "lab", "utc_time": now.strftime("%Y-%m-%d %H:%M:%S.%f"),
                 "logdata": {"USERNAME": name}}}]}
        # As the engine: until there is an answer.
        for _ in range(300):
            try:
                with socket.socket(socket.AF_UNIX) as c:
                    c.settimeout(5)
                    c.connect("/respond/socket")
                    c.sendall(json.dumps(r).encode() + b"\n")
                    said = json.loads(c.makefile().readline())
                if said["verdict"] != "later":
                    out[a] = said
                    break
            except (OSError, ValueError):
                pass
            time.sleep(0.1)
    return out


if __name__ == "__main__":
    what, *rest = sys.argv[1:]
    print(json.dumps({"reach": reach, "login": login, "forge": forge,
                      "ask": lambda n, *a: ask(n, a)}[what](*rest)))
