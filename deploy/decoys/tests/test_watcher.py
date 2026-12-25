"""python3 -m unittest discover -s tests   (from deploy/decoys)"""
import json
import os
import random
import sys
import tempfile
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
        self.out = f"{self.dir}/events/events.jsonl"

    def add(self, data, path=None):
        with open(path or self.log, "ab") as f:
            f.write(data)

    def rotate(self, path=None):
        path = path or self.log
        os.replace(path, path + ".1")
        self.add(b"", path)

    def events(self):
        if not os.path.exists(self.out):
            return []
        with open(self.out) as f:
            return [json.loads(x) for x in f if x.strip()]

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
        got = list(w.Tail(self.log, {}).lines())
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
               line("4002"), line(True), line(4002, src="nobody"), line(4002, src=[1]),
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
        a.step(0)
        a.step(31)
        got = self.events()
        self.assertEqual(sum(e["kind"] == "lead_used" for e in got), 1)
        self.assertIn("198.18.0.10", [e["src"] for e in got])
        self.assertEqual(sum(e["src"] == "198.18.0.9" and e["kind"] == "login_attempt" for e in got), 30)
        s, = [e for e in got if e["kind"] == "suppressed"]
        self.assertEqual((s["of"], s["dropped"], s["charge"]), ("login_attempt", 4970, 0.0))

    def test_limits_stay_small_and_count_all(self):
        lim = w.Limits(burst=1, limit=100)
        ok = dropped = 0
        for i in range(10_000):
            took, gone = lim.take(0, ("dev", "x", i % 300 // 2))
            ok += took
            dropped += sum(n for _, n in gone)
        dropped += sum(n for _, n in lim.summary())
        self.assertEqual(ok + dropped, 10_000)
        self.assertEqual(len(lim.budgets), 100)

    def test_the_file_rotates(self):
        e = w.Events(self.out, set(), w.Alerts(""))
        old, w.MAX_BYTES = w.MAX_BYTES, 1000
        try:
            for i in range(200):
                e.emit("dev", {"kind": "touch", "src": "x", "ts": i})
        finally:
            w.MAX_BYTES = old
        self.assertEqual(len(os.listdir(os.path.dirname(self.out))), 6)

    def test_a_crash_in_the_middle_of_a_line(self):
        self.add(b'{"v": 1, "ki', self.out)
        self.new().events.emit("dev", {"kind": "touch", "src": "x"})
        with open(self.out) as f:
            self.assertEqual(json.loads(f.readlines()[-1])["kind"], "touch")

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

    def test_forged_sources_do_not_flood_the_webhook(self):
        a = self.new(url="https://hook.invalid/")
        for i in range(1000):
            a.events.emit("dev", {"kind": "touch", "src": str(i)})
        self.assertEqual(self.alerts.queue.qsize(), 20)
        a.events.emit("dev", {"kind": "tree_silent"})
        self.assertIn("980 others not sent", list(self.alerts.queue.queue)[-1]["text"])
        with self.assertRaises(ValueError):
            w.Alerts("file:///etc/passwd")


if __name__ == "__main__":
    unittest.main()
