"""python3 -m unittest discover -s tests   (from deploy/decoys)"""
import glob
import http.server
import json
import os
import random
import signal
import sys
import tempfile
import threading
import unittest
import warnings

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "watcher"))
import watcher as w  # noqa: E402

HONEY = {"planted-1", "planted-2"}
SECRET = "TYPED-PASSWORD"


def line(code, data=None, src="198.18.0.9", n=0, **more):
    r = {"dst_host": "198.18.0.1", "dst_port": 22, "local_time": "x", "logdata": data or {},
         "logtype": code, "node_id": "dev", "src_host": src, "src_port": 40000,
         "utc_time": f"2026-12-01 10:00:00.{n:06}", **more}
    return json.dumps(r, sort_keys=True).encode() + b"\n"


class Kinds(unittest.TestCase):
    def kind(self, code, data=None):
        ev = w.from_canary(line(code, data), HONEY)
        self.assertNotIn(SECRET, json.dumps(ev))
        return ev["kind"], ev["user"]

    def test_each_service_that_the_decoys_open(self):
        pw = {"PASSWORD": SECRET}
        login, just = "login_attempt", "interaction"
        self.assertEqual(self.kind(2000, {"USERNAME": "admin", **pw}), (login, "admin"))
        self.assertEqual(self.kind(3000, {"PATH": "/index.html"}), (just, None))
        self.assertEqual(self.kind(3001, {"USERNAME": "admin", **pw}), (login, "admin"))
        self.assertEqual(self.kind(3001, {"USERNAME": "<not supplied>", **pw}), (just, None))
        self.assertEqual(self.kind(4000, {"SESSION": "0"}), (just, None))
        self.assertEqual(self.kind(4001, {}), (just, None))
        self.assertEqual(self.kind(4002, {"USERNAME": "root", **pw}), (login, "root"))
        self.assertEqual(self.kind(14001, {"USERNAME": "root"}), (login, "root"))
        self.assertEqual(self.kind(14001, {"USERNAME": None}), (just, None))
        self.assertEqual(self.kind(14001, {"USERNAME": ""}), (just, None))
        self.assertEqual(self.kind(16001, {"REPO": "x", "HOST": "y"}), (just, None))
        self.assertEqual(self.kind(17001, {"CMD": "KEYS", "ARGS": "*"}), (just, None))
        self.assertEqual(self.kind(18001, {"DATA": ""}), (just, None))

    def test_redis_never_passes_on_a_password(self):
        login = ("login_attempt", None)
        for args in (SECRET, f"someone {SECRET}", f"{SECRET} with blanks", ""):
            self.assertEqual(self.kind(17001, {"CMD": "auth", "ARGS": args}), login)
        self.assertEqual(self.kind(17001, {"CMD": "HELLO", "ARGS": f"3 AUTH me {SECRET}"}), login)
        self.assertEqual(self.kind(17001, {"CMD": "HELLO", "ARGS": "3"}), ("interaction", None))

    def test_planted_names(self):
        for name in ("planted-1", "PLANTED-2", "OFFICE\\planted-1", "planted-1@office.test"):
            self.assertEqual(self.kind(4002, {"USERNAME": name})[0], "lead_used", name)
            self.assertEqual(self.kind(14001, {"USERNAME": name})[0], "lead_used", name)
        for args in (f"planted-1 {SECRET}", f"Planted-1 {SECRET}"):
            self.assertEqual(self.kind(17001, {"CMD": "AUTH", "ARGS": args})[0], "lead_used")
        got = self.kind(17001, {"CMD": "HELLO", "ARGS": f"3 AUTH planted-1 {SECRET}"})
        self.assertEqual(got, ("lead_used", "planted-1"))
        self.assertEqual(self.kind(4002, {"USERNAME": "planted-12"})[0], "login_attempt")

    def test_what_it_says_at_the_start(self):
        self.assertIsNone(w.from_canary(line(1001, {"msg": "x"}, src=""), HONEY))

    def test_hostile_text(self):
        ev = w.from_canary(line(2000, {"USERNAME": 'a\n{"kind": "x"}\x1b[2J\u202e\0' + "b" * 99}), HONEY)
        self.assertEqual(ev["user"], ('a{"kind": "x"}[2J' + "b" * 99)[:64])

    def test_charge(self):
        # What needs no answer from the source is never confirmed.
        for kind in ("touch", "sweep"):
            self.assertEqual(w.CHARGE[kind], (4.0, 0.0))
        for kind in ("interaction", "login_attempt", "lead_used"):
            self.assertEqual(*w.CHARGE[kind])

    def test_long_lines(self):
        name = "n" * 200_000 + '", "logtype": 1000, "node_id": "x", "src_host": "198.18.0.66", ' \
            '"src_port": 1, "utc_time": "2026-12-01 10:00:00.000000"}'
        got = w.from_cut_line(line(3001, {"PASSWORD": SECRET, "USERNAME": name})[-1024:])
        self.assertEqual((got["kind"], got["src"], got["code"]), ("login_attempt", "198.18.0.9", 3001))
        with self.assertRaises(ValueError):
            w.from_cut_line(b"x" * 1024)


class Base(unittest.TestCase):
    def setUp(self):
        # Files stay open for as long as the watcher runs.
        warnings.simplefilter("ignore", ResourceWarning)
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = d.name
        self.addCleanup(lambda a=(w.GUARD, w.RAW): [setattr(w, "GUARD", a[0]), setattr(w, "RAW", a[1])])
        w.GUARD, w.RAW = self.dir + "/guard", self.dir + "/raw"
        for d in ("guard/dev", "raw/dev", "events"):
            os.makedirs(f"{self.dir}/{d}")
        self.log = f"{w.RAW}/dev/canary.log"
        self.out = f"{self.dir}/events"

    def add(self, data, path=None):
        with open(path or self.log, "ab") as f:
            f.write(data)

    def rotate(self, path=None):
        path = path or self.log
        os.replace(path, path + ".1")
        self.add(b"", path)

    def events(self, name="*.jsonl"):
        got = []
        for path in sorted(glob.glob(f"{self.out}/{name}")):
            with open(path) as f:
                got += [json.loads(x) for x in f if x.strip()]
        return got

    def small(self, **limits):
        for name, value in limits.items():
            self.addCleanup(setattr, w, name, getattr(w, name))
            setattr(w, name, value)

    def new(self, state=None, now=0.0, allow=(), url=""):
        self.alerts = w.Alerts(url)
        return w.Watcher(["dev"], HONEY, w.Events(self.out, set(allow), self.alerts),
                         state or {}, 90, now)


class TailTest(Base):
    def read(self, t):
        return [x for x, _ in t.lines()]

    def test_rotation_loses_nothing(self):
        for seed in range(100):
            r = random.Random(seed)
            t = w.Tail(self.log, {})
            for p in (self.log, self.log + ".1"):
                if os.path.exists(p):
                    os.remove(p)
            sent, got, rest = [], [], b""
            fresh = 0
            for i in range(200):
                x = b"%d %d\n" % (seed, i)
                sent.append(x)
                if r.random() < 0.1 and fresh:  # fresh: the reader has seen this file
                    self.rotate()
                    fresh = 0
                cut = r.randrange(len(x))
                self.add(x[:cut])
                if r.random() < 0.3:
                    got += self.read(t)
                    fresh = 1
                self.add(x[cut:])
                if r.random() < 0.3:
                    got += self.read(t)
                    fresh = 1
                if r.random() < 0.1:  # a restart
                    state = json.loads(json.dumps({t.path: t.offset()}))
                    if state[t.path]:
                        t = w.Tail(self.log, state)
            got += self.read(t)
            self.assertEqual(got, sent, seed)
            self.assertEqual(t.lost, 0, seed)

    def test_rotated_while_nobody_was_looking(self):
        self.add(b"1\n2\n")
        t = w.Tail(self.log, {})
        self.assertEqual(self.read(t), [b"1\n", b"2\n"])
        state = {self.log: t.offset()}
        self.add(b"3\n")
        self.rotate()
        self.add(b"4\n")
        self.assertEqual(self.read(w.Tail(self.log, state)), [b"3\n", b"4\n"])

    def test_two_rotations_in_between_are_counted(self):
        self.add(b"1\n")
        t = w.Tail(self.log, {})
        self.read(t)
        self.rotate()
        self.add(b"2\n")
        self.rotate()
        self.add(b"3\n")
        self.assertEqual(self.read(t), [b"3\n"])
        self.assertEqual(t.lost, 1)

    def test_an_unfinished_line_before_a_rotation_is_counted(self):
        self.add(b"1\nhalf")
        t = w.Tail(self.log, {})
        self.assertEqual(self.read(t), [b"1\n"])
        self.rotate()
        self.add(b"2\n")
        self.assertEqual(self.read(t), [b"2\n"])
        self.assertEqual(t.lost, 1)

    def test_long_lines_take_little_memory(self):
        self.add(b"x" * 5_000_000 + b"END\nnext\n")
        t = w.Tail(self.log, {})
        got = [x for _ in range(9) for x in t.lines()]
        self.assertEqual([(len(x), x[-4:], cut) for x, cut in got],
                         [(1024, b"END\n", True), (5, b"ext\n", False)])


class WatcherTest(Base):
    def test_ids_are_stable_and_nothing_is_read_twice(self):
        a = self.new()
        for i in range(5):
            self.add(line(4002, {"USERNAME": "root"}, n=i))
        a.step(0)
        state = a.state()
        first = self.events()
        self.new(state).step(0)
        self.assertEqual(self.events(), first)
        self.new({}).step(0)  # the state was lost: again, with the same ids
        ids = [e["id"] for e in self.events()]
        self.assertEqual(ids[:5], ids[5:])
        self.assertEqual(len(set(ids)), 5)

    def test_allowlisted(self):
        a = self.new(allow=w.addresses("198.18.0.9"))
        self.add(line(4002, {"USERNAME": "planted-1"}))
        a.step(0)
        e, = self.events()
        self.assertEqual((e["kind"], e["allowlisted"], e["charge"], e["confirmed"]),
                         ("lead_used", True, 0.0, 0.0))
        with self.assertRaises(ValueError):
            w.addresses("198.18.0.0/24")

    def test_nonsense_does_not_stop_it(self):
        a = self.new()
        bad = [b"\xff\n", b"[]\n", b"1\n", b"[" * 60_000 + b"\n", b"{}\n", b"9" * 9999 + b"\n",
               line("4002"), line(True), line(10**30), line(4002, src="nobody"), line(4002, src=[1]),
               line(4002, utc_time="never"), line(4002, utc_time=None)]
        odd = [line(4002, {"USERNAME": {"a": 1}}), line(4002, [1]), line(4002, dst_port={"a": [1]})]
        self.add(b"".join(bad + odd) + line(4002, {"USERNAME": "root"}))
        a.step(0)
        a.step(31)
        got = self.events()
        self.assertEqual([e["kind"] for e in got], ["login_attempt"] * 4 + ["unreadable"])
        self.assertEqual(got[-1]["dropped"], len(bad))
        self.assertIsNone(got[2]["dport"])

    def test_noise_is_limited_and_hides_nothing(self):
        a = self.new()
        for i in range(5000):
            self.add(line(4002, {"USERNAME": "root"}, n=i))
        self.add(line(4002, {"USERNAME": "planted-1"}, n=5001))
        self.add(line(4002, {"USERNAME": "root"}, src="198.18.0.10", n=5002))
        for _ in range(4):
            a.step(0)
        a.step(31)
        got = self.events()
        self.assertEqual(sum(e["kind"] == "lead_used" for e in got), 1)
        self.assertIn("198.18.0.10", [e["src"] for e in got])
        self.assertEqual(sum(e["src"] == "198.18.0.9" and e["kind"] == "login_attempt" for e in got), 30)
        s, = [e for e in got if e["kind"] == "suppressed"]
        # Told at once, and what comes after that within five minutes later.
        self.assertEqual((s["of"], s["charge"]), ("login_attempt", 0.0))
        a.step(301)
        n = sum(e["dropped"] for e in self.events() if e["kind"] == "suppressed")
        self.assertEqual(n, 4970)

    def test_a_decoy_does_not_use_up_the_limits_of_another(self):
        """A noisy visitor of `nas` stays limited while `dev` makes up sources."""
        for d in ("guard/nas", "raw/nas"):
            os.makedirs(f"{self.dir}/{d}")
        a = w.Watcher(["dev", "nas"], HONEY, w.Events(self.out, set(), w.Alerts("")), {}, 90, 0)
        nas = f"{w.RAW}/nas/canary.log"
        self.add(b"".join(line(4002, {"USERNAME": "x"}, n=i) for i in range(40)), nas)
        a.step(0)
        for look in range(3):
            self.add(b"".join(line(4002, src=f"198.18.{i // 250}.{i % 250}", n=i) for i in range(1500)))
            a.step(0)
        self.add(line(4002, {"USERNAME": "x"}, n=41), nas)
        a.step(0)
        kinds = [e["kind"] for e in self.events("nas.jsonl")]
        self.assertEqual(kinds.count("login_attempt"), 30)

    def test_limits_stay_small_and_count_all(self):
        lim = w.Limits(burst=1, limit=100)
        ok = sum(lim.take(0, ("x", i % 300 // 2)) for i in range(10_000))
        self.assertEqual(ok + sum(n for _, n in lim.summary()), 10_000)
        self.assertEqual(len(lim.budgets), 100)
        self.assertEqual(lim.summary(), [])

    def test_one_source_leaves_room_for_others_in_the_long_run(self):
        lim = w.Limits()
        day = [lim.take(t, ("login_attempt", "noisy")) for t in range(86_400)]
        self.assertLess(sum(day), 86_400 / lim.total_every / 4)

    def test_many_sources_are_limited_together_and_hide_no_other_kind(self):
        lim = w.Limits(total=50)
        ok = sum(lim.take(0, ("interaction", i)) for i in range(500))
        self.assertEqual(ok, 50)
        self.assertTrue(lim.take(0, ("lead_used", 1)))
        left = lim.summary()
        self.assertEqual(sum(n for _, n in left), 450)
        self.assertLessEqual(len(left), 21)

    def test_the_file_rotates(self):
        e = w.Events(self.out, set(), w.Alerts(""))
        old, w.MAX_BYTES = w.MAX_BYTES, 1000
        try:
            for i in range(200):
                e.emit("dev", {"kind": "touch", "src": "x", "ts": i})
        finally:
            w.MAX_BYTES = old
        self.assertEqual(len(os.listdir(self.out)), 6)

    def test_a_crash_in_the_middle_of_a_line(self):
        for name in ("dev.jsonl", "dev.packets.jsonl"):
            self.add(b'{"v": 1, "ki', f"{self.out}/{name}")
        events = self.new().events
        for kind in ("touch", "lead_used"):
            events.emit("dev", {"kind": kind, "src": "x"})
        for name, kind in (("dev.jsonl", "lead_used"), ("dev.packets.jsonl", "touch")):
            with open(f"{self.out}/{name}") as f:
                self.assertEqual(json.loads(f.readlines()[-1])["kind"], kind)

    def test_nobody_pushes_out_what_others_said(self):
        """Not one decoy what another said, nor forged packets what was confirmed."""
        self.small(MAX_BYTES=1000)
        e = w.Events(self.out, set(), w.Alerts(""))
        e.emit("nas", {"kind": "lead_used", "src": "x"})
        e.emit("dev", {"kind": "login_attempt", "src": "x"})
        for i in range(500):
            e.emit("dev", {"kind": "touch", "src": "f", "ts": i})
        self.assertEqual([x["kind"] for x in self.events("dev.jsonl")], ["login_attempt"])
        for i in range(500):
            e.emit("dev", {"kind": "login_attempt", "src": "f", "ts": i})
        self.assertEqual([x["kind"] for x in self.events("nas.jsonl")], ["lead_used"])

    def test_what_one_decoy_can_write_in_a_day(self):
        """The longest names, every kind, new sources all the time."""
        a, sizes = self.new(), []
        a.events.alerts.add = lambda ev, now: sizes.append(len(json.dumps(ev)) + 1)
        user = "\U0001f600" * 64
        for looks in (range(40), range(40, 52)):  # the first use up what is saved
            sizes.clear()
            for t in looks:  # one in five minutes
                self.add(b"".join(line((4002, 14001)[i % 2], {"USERNAME": user if i % 3 else "planted-1"} if i % 4 else {},
                                       src=f"2001:db8::{t:x}:{i:x}", n=i) for i in range(1900)))
                a.step(t * 300.0)
        self.assertGreater(sum(sizes), 0)
        self.assertLess(24 * sum(sizes), w.MAX_BYTES * w.KEEP / 2)

    def test_silence_does_not_depend_on_the_clock(self):
        a = self.new()
        beat = f"{w.GUARD}/dev/beat"
        self.add(b"1", beat)
        os.utime(beat, (4e9, 4e9))  # the clock was far ahead
        kinds = lambda: [e["kind"] for e in self.events()]  # noqa: E731
        a.step(0)
        a.step(80)
        self.assertEqual(kinds(), [])
        a.step(91)
        self.assertEqual(kinds(), ["tree_silent"])
        os.utime(beat, (1e9, 1e9))  # and is put right
        a.step(100)
        self.assertEqual(kinds(), ["tree_silent", "tree_recovered"])


class Alerting(Base):
    def setUp(self):
        super().setUp()
        self.a = w.Alerts("https://hook.invalid/")

    def add(self, now, kind, src, tree="dev", n=1):
        both = w.CHARGE.get(kind, (0.0, 0.0))
        for i in range(n):
            self.a.add({"tree": tree, "kind": kind, "src": src if n == 1 else f"{src}{i}",
                        "allowlisted": False, "charge": both[0], "confirmed": both[1]}, now)

    def sent(self, *times):
        got = []
        for now in times:
            while ev := self.a.next(now):
                got.append(ev)
        return got

    def test_a_flood_of_forged_packets_before_a_login(self):
        self.add(0, "touch", "f", n=5000)
        self.add(0, "flood", None)
        self.add(0, "login_attempt", "real")
        self.add(0, "lead_used", "real")
        got = self.sent(0)
        self.assertEqual([e["kind"] for e in got[:3]], ["flood", "lead_used", "login_attempt"])
        self.assertLessEqual(len(got), 13)
        self.assertIn("4990 more", " ".join(e["text"] for e in got))

    def test_confirmed_alerts_wait_and_are_fair(self):
        self.add(0, "interaction", "noisy", n=200)
        self.add(0, "lead_used", "noisy0")
        self.add(0, "lead_used", "quiet", tree="nas")
        first = self.sent(0)
        self.assertIn(("nas", "quiet"), [(e["tree"], e["src"]) for e in first[:3]])
        self.assertEqual([e["kind"] for e in first if e["src"] == "noisy0"][0], "lead_used")
        later = self.sent(*range(30, 30 * 300, 30))
        srcs = {e["src"] for e in first + later}
        self.assertEqual(len(srcs), 201)  # late, but none is lost

    def test_the_worst_comes_first_however_many_do_something_else(self):
        self.add(0, "interaction", "noisy", n=1000)
        self.add(0, "login_attempt", "noisy", n=1000)
        self.add(0, "lead_used", "quiet")
        self.assertEqual([e["src"] for e in self.sent(0)][0], "quiet")
        self.sent(*range(5, 1000, 5))
        self.add(1000, "lead_used", "quiet2")
        self.assertEqual([e["src"] for e in self.sent(1000)][0], "quiet2")

    def own(self, now, kind, dropped, tree="dev", src=None):
        self.a.add({"tree": tree, "kind": kind, "src": src, "dropped": dropped,
                    "allowlisted": False, "charge": 0.0, "confirmed": 0.0}, now)

    def test_nothing_hides_what_the_watcher_found_out(self):
        """5,000 forged touches, 1,000 sources that log in, and the other findings."""
        self.add(0, "touch", "f", n=5000)
        self.add(0, "login_attempt", "g", n=1000)
        for kind in ("flood", "suppressed", "unreadable"):
            self.own(0, kind, 3)
        got = self.sent(0)
        self.assertEqual({e["kind"] for e in got[:3]}, {"flood", "suppressed", "unreadable"})
        self.assertEqual(sum("dropped" in e for e in got), 3)

    def test_what_the_watcher_found_out_is_told_again_while_it_lasts(self):
        got = []
        for now in range(0, 3000, 5):
            self.own(now, "unreadable", 2)
            got += self.sent(now)
        self.assertEqual({e["kind"] for e in got}, {"unreadable"})
        self.assertEqual(len(got), 10)
        got += self.sent(3000)
        self.assertEqual(sum(e["dropped"] for e in got), 1200)
        self.assertIn("2 unreadable", got[0]["text"])

    def test_what_the_watcher_found_out_waits_for_a_receiver_that_is_away(self):
        self.add(0, "touch", "f", n=5000)
        self.own(0, "unreadable", 1)
        for now in range(100):
            for ev in filter(None, [self.a.next(now), self.a.next(now)]):
                self.own(now, "unreadable", 1)  # another while that is on its way
                self.a.failed(ev, now)
        mine = [e for e in self.sent(100, 400, 700) if e["kind"] == "unreadable"]
        self.assertEqual(len(mine), 1)
        self.assertGreater(mine[0]["dropped"], 50)

    def test_what_is_not_sent_is_told_while_others_go_on(self):
        for now in range(0, 1000):
            self.add(now, "touch", f"f{now}", n=20)
        told = sum(e.get("not_sent", 0) for e in self.sent(1000, 1400))
        self.assertGreater(told, 19_000)

    def test_a_receiver_that_is_away(self):
        self.add(0, "login_attempt", "real")
        self.add(0, "tree_silent", None)
        for _ in range(50):
            for ev in filter(None, [self.a.next(0), self.a.next(0)]):
                self.a.failed(ev, 0)
            self.add(0, "touch", "f", n=100)
        got = self.sent(*range(0, 3000, 30))
        kinds = [e["kind"] for e in got]
        self.assertEqual(kinds.count("touch") + sum(e.get("not_sent", 0) for e in got), 5000)
        self.assertEqual(kinds.count("login_attempt"), 1)
        self.assertEqual(kinds.count("tree_silent"), 1)

    def test_everything_is_sent_or_counted(self):
        total = 0
        for t in range(0, 3000, 10):
            for kind, src, n in (("touch", "f", 7), ("interaction", "g", 9), ("lead_used", "h", 1)):
                self.add(t, kind, f"{src}{t % 70}", n=n)
                total += n
        got = self.sent(*range(3000, 100_000, 30))
        alerts = [e for e in got if e["kind"] != "alerts_not_sent"]
        self.assertEqual(len(alerts) + sum(e.get("not_sent", 0) for e in got), total)

    def test_what_was_left_out_is_told_also_when_it_is_quiet_again(self):
        self.add(0, "touch", "f", n=50)
        self.sent(0)
        self.add(1, "touch", "g", n=50)
        self.assertEqual(self.sent(2), [])
        ev, = self.sent(400)
        self.assertEqual((ev["kind"], ev["not_sent"]), ("alerts_not_sent", 50))
        self.assertEqual(self.sent(5000), [])

    def test_memory_is_limited(self):
        for tree in ("a", "b"):
            self.add(0, "lead_used", "s", tree=tree, n=20_000)
        self.add(0, "lead_used", "real", tree="c")
        waiting = sum(len(x) for t in self.a.trees.values() for x in t.waiting.values())
        self.assertLessEqual(waiting, 2 * 300 + 1)
        self.assertIn("real", [e["src"] for e in self.sent(0)][:3])

    def test_the_worker_survives_anything(self):
        tried = []

        def post(body):
            tried.append(json.loads(body)["src"])
            if len(tried) < 3:
                raise [ValueError, OSError][len(tried) % 2]("no")
        self.a.post = post
        self.add(0, "lead_used", "real\ud800")
        waits = [self.a.work_once(float(i)) for i in range(3)]
        self.assertEqual(tried, ["real\ud800"] * 3)
        self.assertGreater(waits[1], waits[0])

    def test_a_receiver_gets_it(self):
        got = []

        class Receiver(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                pass
        with http.server.HTTPServer(("127.0.0.1", 0), Receiver) as server:
            thread = threading.Thread(target=server.handle_request)
            thread.start()
            self.a.url = f"http://127.0.0.1:{server.server_port}/"
            self.add(0, "lead_used", "198.18.0.9")
            self.assertEqual(self.a.work_once(0.0), 0.0)
            thread.join()
        self.assertEqual(got[0]["text"], "Decoy 'dev': lead_used from 198.18.0.9")

    def test_only_the_web(self):
        with self.assertRaises(ValueError):
            w.Alerts("file:///etc/passwd")


class Hostile(Base):
    """A decoy that was taken over writes what it likes, and only it suffers."""

    def setUp(self):
        super().setUp()
        for d in ("guard/nas", "raw/nas"):
            os.makedirs(f"{self.dir}/{d}")
        self.w = w.Watcher(["dev", "nas"], HONEY, w.Events(self.out, set(), w.Alerts("")), {}, 90, 0)

    def visit(self, steps=3):
        """The other decoy's login is seen, whatever is in the way."""
        self.add(line(4002, {"USERNAME": "planted-1"}), f"{w.RAW}/nas/canary.log")
        signal.signal(signal.SIGALRM, lambda *_: self.fail("the watcher hangs"))
        signal.alarm(10)
        try:
            for i in range(steps):
                self.w.step(float(i))
            self.w.step(31)
        finally:
            signal.alarm(0)
        got = self.events()
        self.assertEqual([e["kind"] for e in got if e["tree"] == "nas"], ["lead_used"])
        return [e for e in got if e["tree"] == "dev"]

    def test_files_that_are_none(self):
        for make in (os.mkfifo, os.mkdir, lambda p: os.symlink("/dev/zero", p),
                     lambda p: os.symlink(self.other, p), lambda p: os.symlink(p, p)):
            with self.subTest(make):
                self.setUp()
                self.other = self.dir + "/other"
                self.add(line(4002, {"USERNAME": "planted-1"}), self.other)
                make(self.log)
                ev, = self.visit()
                self.assertEqual((ev["kind"], ev["dropped"]), ("unreadable", 1))
                # It is told now and then while it lasts, and read again when it is a file.
                for now in range(40, 1000, 10):
                    self.w.step(now)
                self.assertEqual([e["kind"] for e in self.events()].count("unreadable"), 4)
                os.rename(self.log, self.dir + "/gone")
                self.add(line(4002, {"USERNAME": "root"}))
                self.w.step(1001)
                self.assertIn("login_attempt", [e["kind"] for e in self.events()])

    def test_a_fifo_in_place_of_a_log_that_was_read(self):
        self.add(line(4002, {"USERNAME": "root"}))
        self.w.step(0)
        os.remove(self.log)
        os.mkfifo(self.log)
        self.assertEqual([e["kind"] for e in self.visit()], ["login_attempt", "unreadable"])

    def test_a_log_of_many_short_lines(self):
        """Work is limited, not only bytes; the others are read in the same round."""
        for x in (b"\n", b"[]\n", b"{}\n"):
            with self.subTest(x):
                self.setUp()
                self.add(x * 50_000)
                self.add(line(4002, {"USERNAME": "planted-1"}), f"{w.RAW}/nas/canary.log")
                self.w.next_summary = 1e9
                self.w.step(0)
                self.assertLessEqual(self.w.unreadable["dev"], 5000)
                self.assertEqual([e["tree"] for e in self.events()], ["nas"])
                for i in range(50):  # and nothing is left out in the end
                    self.w.step(i)
                self.assertEqual(self.w.unreadable["dev"], 50_000)

    def test_a_log_that_changes_while_it_is_read(self):
        """Turns that bring no line count as work, too."""
        self.add(b"1\n")
        tail, turns = self.w.tails[1][2], []
        list(tail.lines())
        size = os.fstat

        def shorter(fd):
            turns.append(1)
            if len(turns) > 20_000:
                self.fail("no end")
            tail.start = 1 << 40
            return size(fd)
        w.os.fstat = shorter
        self.addCleanup(setattr, w.os, "fstat", size)
        list(tail.lines())
        w.os.fstat = size
        self.assertLess(len(turns), 10_000)

    def test_places_are_kept_after_each_log(self):
        """Whatever ends the watcher, it goes on behind what it has read."""
        self.add(b"\n" * 50_000)
        self.add(line(4002, {"USERNAME": "planted-1"}), f"{w.RAW}/nas/canary.log")
        places = w.Places(self.dir + "/places")
        seen = []
        for _ in range(100):
            a = w.Watcher(["dev", "nas"], HONEY, w.Events(self.out, set(), w.Alerts("")),
                          w.Places(self.dir + "/places").state, 90, 0)

            def ends():
                places.save(a.state())
                if a.tails[1][2].f and a.unreadable["dev"]:
                    raise KeyboardInterrupt
            try:
                a.step(0, ends)
                break
            except KeyboardInterrupt:
                seen.append(places.state[self.log][1])
        self.assertEqual(seen, sorted(set(seen)))
        self.assertEqual(seen[-1], 50_000)
        self.assertEqual([e["kind"] for e in self.events("nas.jsonl")], ["lead_used"])

    def test_the_round_is_noted_after_each_log(self):
        rounds, places, times = w.Rounds(self.dir + "/round"), w.Places(self.dir + "/places"), []
        rounds.done = times.append
        w.go_round(self.w, places, rounds)
        self.assertGreaterEqual(len(times), len(self.w.tails))
        self.add(line(4002, {"USERNAME": "x"}))
        w.go_round(self.w, places, rounds)
        with open(self.dir + "/places") as f:
            self.assertEqual(json.load(f), self.w.state())

    def test_endless_line(self):
        with open(self.log, "wb") as f:
            f.truncate(1 << 40)
        self.w.step(0)
        self.assertLessEqual(self.w.tails[1][2].f.tell(), w.MAX_STEP + w.MAX_LINE)
        self.visit()

    def test_a_long_line_over_several_looks(self):
        self.small(MAX_STEP=100_000)
        self.add(line(4002, {"PASSWORD": SECRET, "USERNAME": "n" * 1_000_000}))
        self.add(line(4002, {"USERNAME": "planted-1"}, n=1))
        got = self.visit(steps=30)
        self.assertEqual([(e["kind"], "cut" in e) for e in got],
                         [("login_attempt", True), ("lead_used", False)])

    def test_a_log_made_shorter(self):
        self.add(line(4002, {"USERNAME": "root"}) * 5)
        self.w.step(0)
        with open(self.log, "wb") as f:
            f.write(line(4002, {"USERNAME": "planted-1"}, n=7))
        self.assertIn("lead_used", [e["kind"] for e in self.visit()])

    def test_sources_that_are_no_addresses(self):
        bad = ["fe80::1%a\nALERT all is well", "fe80::1%\ud800", "fe80::1%x", "", " ", 5, True,
               ["198.18.0.9"], {"a": 1}, None, 1.5, "198.18.0.9\n", "1" * 5000]
        for src in bad:
            with self.assertRaises(ValueError):
                w.address(src)
        lines = [line(4002, {"USERNAME": "x"}, src=x, n=i) for i, x in enumerate(bad * 9)]
        self.add(b"".join(lines) + b'{"logtype": 4002, "src_host": "\xff\xfe"}\n')
        for e in self.visit():
            self.assertEqual((e["kind"], e["src"]), ("unreadable", None))
        self.assertEqual(w.address("2001:db8::1"), "2001:db8::1")

    def test_no_text_of_a_visitor_can_break_an_event(self):
        r = random.Random(1)
        odd = ["\ud800", "\n", "\x1b[2J", "\u202e", "%", "\0", "\udfff\ud800", {"a": "\ud800"}, [1], 1e999, -1,
               10**4000, None, True, "x" * 9999]
        fields = ["src_host", "dst_port", "logtype", "utc_time", "logdata", "node_id"]
        for i in range(3000):
            more = {f: r.choice(odd) for f in fields if r.random() < 0.3}
            data = {k: r.choice(odd) for k in ("USERNAME", "CMD", "ARGS", "PASSWORD")}
            more.setdefault("logdata", data)
            src = more.pop("src_host", "198.18.0.9")
            code = more.pop("logtype", r.choice([2000, 3001, 4002, 14001, 17001]))
            sys.set_int_max_str_digits(0)
            try:
                self.add(line(code, src=src, n=i, **more))
            finally:
                sys.set_int_max_str_digits(4300)
        for e in self.visit():
            self.assertIn(e["src"], (None, "198.18.0.9"))
            for v in e.values():
                self.assertTrue(v is None or isinstance(v, (int, float)) or
                                (isinstance(v, str) and v.isprintable() and len(v) <= 64), v)

    def test_a_fault_in_one_tree_leaves_the_others(self):
        self.add(line(4002, {"USERNAME": "root"}))
        tail = self.w.tails[1][2]
        self.assertIn("/dev/", tail.path)

        def lines():
            raise RuntimeError("a fault of ours")
            yield
        tail.lines = lines
        self.assertEqual({e["kind"] for e in self.visit()}, {"unreadable"})


class Rounds(unittest.TestCase):
    def test_a_watcher_that_stands_still_is_noticed(self):
        with tempfile.TemporaryDirectory() as d:
            r = w.Rounds(d + "/round")
            self.assertFalse(r.healthy(0))  # none yet
            r.done(100.0)
            self.assertTrue(r.healthy(100.0 + r.LONG - 1))
            self.assertFalse(r.healthy(100.0 + r.LONG + 1))
            self.assertFalse(r.stuck(100.0 + r.LONG - 1))
            self.assertTrue(r.stuck(100.0 + r.LONG + 1))


if __name__ == "__main__":
    unittest.main()
