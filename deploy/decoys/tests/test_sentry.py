"""python3 -m unittest discover -s tests   (from deploy/decoys)"""
import json
import os
import socket
import struct
import sys
import tempfile
import tracemalloc
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "sentry"))
import sentry  # noqa: E402


def packet(src="198.18.0.9", proto=6, port=22, flags=2, frag=0, ihl=5):
    body = struct.pack("!HH", 40000, port) + bytes(9) + bytes([flags]) + bytes(6)
    if proto == 1:
        body = bytes([8]) + bytes(7)
    head = struct.pack("!BBHHHBBH4s4s", 0x40 | ihl, 0, 40, 1, frag, 64, proto, 0,
                       socket.inet_aton(src), socket.inet_aton("198.18.0.1"))
    return head + body


def ip(i):
    return socket.inet_ntoa(struct.pack("!I", 0xC6120000 + i))


class Parse(unittest.TestCase):
    def test_first_packets(self):
        self.assertEqual(sentry.parse(packet()), ("198.18.0.9", "tcp", 22))
        for flags in (0x00, 0x01, 0x29, 0xC2):
            self.assertIsNotNone(sentry.parse(packet(flags=flags)))
        for flags in (0x10, 0x12, 0x18, 0x11, 0x04, 0x14):  # part of a conversation
            self.assertIsNone(sentry.parse(packet(flags=flags)))
        self.assertEqual(sentry.parse(packet(proto=17, port=53))[1:], ("udp", 53))
        self.assertEqual(sentry.parse(packet(proto=1))[1:], ("icmp", 0))

    def test_nonsense(self):
        self.assertIsNone(sentry.parse(packet(frag=5)))
        self.assertIsNone(sentry.parse(packet(ihl=2)))
        for n in range(len(packet())):
            sentry.parse(packet()[:n])
        for i in range(3000):
            sentry.parse(os.urandom(i % 80))


class SourcesTest(unittest.TestCase):
    def go(self, s, now, src, port=22):
        return s.packet(now, 1e9 + now, src, "02:00:00:00:00:01", "tcp", port)

    def test_touch_once_and_again_after_quiet(self):
        s = sentry.Sources()
        r, = self.go(s, 0, "a")
        self.assertEqual((r["event"], r["src"], r["dport"], r["ts"]), ("touch", "a", 22, 1e9))
        self.assertEqual(self.go(s, 1, "a"), [])
        self.assertEqual(self.go(s, 290, "a"), [])
        self.assertEqual(len(self.go(s, 600, "a")), 1)

    def test_sweep(self):
        s = sentry.Sources()
        for p in range(1, 4):
            self.go(s, 0, "a", p)
        self.assertEqual(s.summary(1), [])
        self.go(s, 2, "a", 4)
        self.assertEqual(s.summary(3), [{"event": "sweep", "src": "a", "ports": 4}])
        self.assertEqual(s.summary(4), [])

    def test_a_long_scan_goes_on_being_noticed(self):
        s = sentry.Sources()
        for p in range(1, 5000):
            self.go(s, 0, "a", p)
        self.assertEqual(s.summary(1)[0]["ports"], 4999)
        for p in range(5000, 5005):
            self.go(s, 2, "a", p)
        self.assertEqual(s.summary(3)[0]["event"], "sweep")

    def test_forged_sources_do_not_shut_out_a_new_one(self):
        s = sentry.Sources()
        for i in range(5000):
            self.go(s, i * 0.0001, ip(i))
        self.assertEqual(len(s.seen), 1024)
        told = self.go(s, 0.5, "real")
        self.assertEqual(told, [])  # no room to write just now
        told = s.summary(3)  # one packet is enough: the latest come first
        self.assertIn("real", [r["src"] for r in told if r["event"] == "touch"])

    def test_every_source_is_told_or_counted(self):
        s = sentry.Sources()
        told = dropped = 0
        for i in range(20_000):
            told += len(self.go(s, i * 0.01, ip(i)))
            if i % 500 == 0:
                for r in s.summary(i * 0.01):
                    told += r["event"] == "touch"
                    dropped += r.get("dropped", 0)
        waiting = sum(1 for x in s.seen.values() if x["touch"])
        self.assertEqual(told + dropped + s.untold + waiting, 20_000)
        self.assertLess(told, 200 + 200 + 2)  # 200 at once, then 1 a second

    def test_memory_when_every_source_tries_every_port(self):
        # The container has 64 MB. This is what 1,024 forged sources can fill.
        s = sentry.Sources()
        tracemalloc.start()
        for i in range(1024):
            for p in range(1, 400):
                self.go(s, 0, ip(i), p)
        used = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        self.assertLess(used, 24_000_000)


class Settings(unittest.TestCase):
    MINE = {"NAMES": "a,b,c", "MACS": "02:11:22:33:44:01,02:11:22:33:44:02,02:11:22:33:44:03",
            "ADDRESSES": "198.18.1.1,198.18.1.2,198.18.1.3", "HONEY_USERS": "x1,x2"}
    HEAD = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\n"
    NET = "eth0\t0056120A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\n"
    OUT = "eth0\t00000000\t0156120A\t0003\t0\t0\t0\t00000000\t0\n"

    def test_own_values(self):
        self.assertIsNone(sentry.check_settings(self.MINE, self.HEAD + self.OUT + self.NET))

    def test_each_example_alone_stops_it(self):
        example = {}
        path = os.path.join(os.path.dirname(__file__), "..", "env.example")
        with open(path) as f:
            lines = f.readlines()
        for line in lines:
            if "=" in line and not line.startswith("#"):
                k, v = line.strip().split("=", 1)
                example[k] = v
        for key, parts in (("NAMES", ("NAS_NAME", "DEV_NAME", "PC_NAME")),
                           ("MACS", ("NAS_MAC", "DEV_MAC", "PC_MAC")),
                           ("ADDRESSES", ("NAS_IP", "DEV_IP", "PC_IP"))):
            for i, part in enumerate(parts):
                values = self.MINE[key].split(",")
                values[i] = example[part]
                env = {**self.MINE, key: ",".join(values)}
                self.assertIn(example[part], sentry.check_settings(env, self.HEAD) or "", part)
        for name in example["HONEY_USERS"].split(","):
            self.assertIn(name, sentry.check_settings({**self.MINE, "HONEY_USERS": "x1," + name}, ""))
        self.assertIn("(empty)", sentry.check_settings({**self.MINE, "HONEY_USERS": ""}, ""))

    def test_practice_only_without_a_way_out(self):
        env = {"PRACTICE": "1"}
        self.assertIsNone(sentry.check_settings(env, self.HEAD + self.NET))
        self.assertIn("way out", sentry.check_settings(env, self.HEAD + self.NET + self.OUT))


class Loop(unittest.TestCase):
    def test_a_fault_does_not_end_it(self):
        calls = []

        def look():
            calls.append(1)
            if len(calls) < 3:
                raise ValueError("a fault of ours")
            raise KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            sentry.forever(look, pause=0)
        self.assertEqual(len(calls), 3)


class Write(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.old = sentry.OUT
        sentry.OUT = os.path.join(self.dir.name, "touch.log")
        self.addCleanup(lambda: setattr(sentry, "OUT", self.old))

    def test_rotates(self):
        for i in range(12_000):
            sentry.write({"event": "touch", "src": "x" * 90, "n": i})
        self.assertEqual(sorted(os.listdir(self.dir.name)), ["touch.log", "touch.log.1"])
        with open(sentry.OUT) as f:
            self.assertEqual(json.loads(f.readlines()[-1])["n"], 11_999)

    def test_a_full_disk_does_not_end_it(self):
        sentry.OUT = "/dev/full"
        sentry.write({"event": "touch"})


if __name__ == "__main__":
    unittest.main()
