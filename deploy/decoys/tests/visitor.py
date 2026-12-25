"""Plays the visitor in tests/smoke.sh. Only for the practice network."""
import ftplib
import os
import socket
import struct
import sys
import time
import urllib.parse
import urllib.request

NET = os.environ["NET"]  # the first three numbers
NAS, DEV, PC = f"{NET}.241", f"{NET}.242", f"{NET}.243"
PASSWORD = "TYPED-PASSWORD"


def talk(ip, port, data=b""):
    with socket.create_connection((ip, port), 5) as s:
        if data:
            s.sendall(data)
        return s.recv(500)


def form(**fields):
    url = f"http://{NAS}:5000/index.html"
    return urllib.request.urlopen(url, urllib.parse.urlencode(fields).encode(), 10).status


def checksum(b):
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    return ~(s + (s >> 16)) & 0xFFFF


def forge(ip, src, port):
    """A SYN in somebody else's name."""
    a, b = socket.inet_aton(src), socket.inet_aton(ip)
    tcp = struct.pack("!HHIIBBHHH", 40000, port, 1, 0, 0x50, 2, 1024, 0, 0)
    c = checksum(a + b + struct.pack("!BBH", 0, 6, len(tcp)) + tcp)
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 1, 0, 64, 6, 0, a, b) \
        + tcp[:16] + struct.pack("!H", c) + tcp[18:]


def main(what):
    if what == "ssh-banner":
        print(talk(DEV, 22))
    elif what == "ftp-login":
        f = ftplib.FTP(timeout=5)
        print(f.connect(NAS, 21))
        try:
            f.login("admin", PASSWORD)
        except ftplib.error_perm:
            print("rejected")
    elif what == "planted-form":
        print(form(username="example-user-1", password=PASSWORD))
    elif what == "rdp":
        cookie = b"Cookie: mstshash=example-user-2\r\n"
        x224 = bytes([6 + len(cookie), 0xE0, 0, 0, 0, 0, 0]) + cookie
        print(talk(PC, 3389, struct.pack("!BBH", 3, 0, 4 + len(x224)) + x224)[:1] == b"\x03")
    elif what == "redis":
        print(talk(DEV, 6379, f"AUTH {PASSWORD}\r\n".encode()))
    elif what == "sweep":
        found = []
        for p in range(1, 500):
            with socket.socket() as s:
                s.settimeout(0.5)
                if s.connect_ex((PC, p)) == 0:
                    found.append(p)
        print(found)
    elif what == "udp":
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(5)
            s.connect((DEV, 9))
            s.send(b"x")
            try:
                s.recv(1)
            except ConnectionRefusedError:
                print("refused")
    elif what == "touch":
        socket.create_connection((DEV, 22), 5).close()
    elif what == "flood":
        raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        for i in range(20_000):
            src = f"{NET}.{i % 200 + 1}" if i % 2 else f"198.19.{i // 250 % 250}.{i % 250 + 1}"
            raw.sendto(forge(DEV, src, 1000 + i % 3000), (DEV, 0))
            if i % 100 == 0:
                time.sleep(0.01)
    elif what == "long-name":
        # The last two are more than the memory for the log can take, one as it
        # is sent and one as it is written: six characters for each of these.
        for name in ("n" * 300_000, "n" * 9_000_000, "\x01" * 900_000):
            try:
                print(form(username=name, password=PASSWORD))
            except OSError as e:
                print(type(e).__name__)
    elif what == "odd-name":
        url = f"http://{NAS}:5000/index.html"
        try:
            print(urllib.request.urlopen(url, b"username=%FF%FE&password=" + PASSWORD.encode(), 10).status)
        except OSError as e:
            print(e)


main(sys.argv[1])
