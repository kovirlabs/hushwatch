"""Turns the logs of the decoys into one stream of events.

Passwords are not copied out of the logs. Text that a visitor chose loses its
control characters and is cut short. What cannot be read, or is left out because
there is too much of it, is counted in events of its own.

A decoy may have been taken over. So its log is read as if an attacker had written
it, down to what kind of file it is, and whatever it does ends with that decoy.
"""
import hashlib
import ipaddress
import json
import os
import re
import stat
import sys
import threading
import time
import urllib.request
from collections import deque
from datetime import datetime, timezone

GUARD, RAW, OUT = "/guard", "/raw", "/events/events.jsonl"
STATE = "/events/.offsets.json"
MAX_BYTES, KEEP = 10_000_000, 5
MAX_LINE = 65_536
MAX_STEP = 4_000_000  # so much of one log at a time, then it is the others' turn

# Charge, and how much of it is confirmed. A touch and a sweep are only packets
# that need no answer, so their source can be forged. OpenCanary reports what
# happened on a connection, so there the source received our answers.
CHARGE = {
    "touch": (4.0, 0.0),
    "sweep": (4.0, 0.0),
    "interaction": (2.0, 2.0),
    "login_attempt": (6.0, 6.0),
    "lead_used": (16.0, 16.0),
}

# Codes of opencanary/logger.py that always are an attempt to log in: FTP, HTTP,
# SSH, Telnet, HTTP proxy, MySQL, MSSQL (2), VNC, MongoDB. RDP and Redis have one
# code for everything; see `login`.
LOGINS = {2000, 3001, 4002, 6001, 7001, 8001, 9001, 9002, 12001, 20001}
RDP, REDIS = 14001, 17001


def clean(value, limit=64):
    return "".join(c for c in str(value) if c.isprintable())[:limit]


def names(text):
    return {u.strip().lower() for u in text.split(",") if u.strip()}


def address(value):
    """An address as text. `ip_address` alone also takes numbers, and any text at all
    after the % of an IPv6 address."""
    if not isinstance(value, str) or "%" in value:
        raise ValueError("no address")
    return str(ipaddress.ip_address(value))


def addresses(text):
    """Only single addresses: a network here would never match anything."""
    return {address(a.strip()) for a in text.split(",") if a.strip()}


def planted(user, honey):
    """`DOMAIN\\name` and `name@domain` are the name, too."""
    user = user.strip().lower()
    bare = user.rsplit("\\", 1)[-1]
    return bool({user, bare, bare.split("@", 1)[0]} & honey)


def login(code, data, honey):
    """(whether somebody tried to log in, the account name or None)"""
    user = data.get("USERNAME")
    user = user if isinstance(user, str) and user not in ("", "<not supplied>") else None
    if code == REDIS:
        # AUTH password | AUTH name password | HELLO 3 AUTH name password. What is
        # the password cannot be told for sure, so only a planted name is passed on.
        words = str(data.get("ARGS", "")).split()
        command = str(data.get("CMD", "")).upper()
        upper = [w.upper() for w in words]
        if command == "HELLO" and "AUTH" in upper:
            words = words[upper.index("AUTH") + 1:]
        elif command != "AUTH":
            return False, None
        return True, words[0] if words and planted(words[0], honey) else None
    if code == RDP or code == 3001:
        # A connection without a name, a form sent without one.
        return user is not None, user
    return code in LOGINS, user


def canary_time(text):
    t = datetime.strptime(text, "%Y-%m-%d %H:%M:%S.%f")
    return t.replace(tzinfo=timezone.utc).timestamp()


def port(value):
    return value if type(value) is int and 0 < value < 65536 else None


def from_canary(line, honey):
    r = json.loads(line)
    code = r["logtype"]
    if type(code) is not int or not 0 <= code < 100_000:
        raise ValueError("logtype")
    if code < 2000 or not r.get("src_host"):
        return None  # what it says when it starts
    data = r.get("logdata")
    tried, user = login(code, data if isinstance(data, dict) else {}, honey)
    kind = "login_attempt" if tried else "interaction"
    if user and planted(user, honey):
        kind = "lead_used"
    return {"kind": kind, "src": address(r["src_host"]),
            "dport": port(r.get("dst_port")), "user": clean(user) if user else None,
            "code": code, "ts": canary_time(r["utc_time"])}


# The end of a line whose middle was too long to keep. A visitor cannot write
# these quotes: JSON puts a backslash before each one in a value.
END = re.compile(
    rb'"logtype": (\d{4,5}), "node_id": "[^"\\]*", "src_host": "([0-9.]+)", '
    rb'"src_port": -?\d+, "utc_time": "([0-9 :.-]+)"\}\n$')


def from_cut_line(tail):
    """An event from a line that is too long. A long name must not hide a login."""
    m = END.search(tail)
    if not m:
        raise ValueError("too long")
    code = int(m[1])
    if code < 2000:
        return None
    return {"kind": "login_attempt" if code in LOGINS else "interaction",
            "src": address(m[2].decode()), "dport": None,
            "user": None, "code": code, "ts": canary_time(m[3].decode()), "cut": True}


def from_sentry(line):
    r = json.loads(line)
    kind, src = r["event"], r.get("src")
    if kind not in ("touch", "sweep", "flood"):
        raise ValueError("event")
    ev = {"kind": kind, "src": None if src is None else address(src), "ts": float(r["ts"])}
    ev.update({k: clean(r[k]) for k in ("mac", "proto") if k in r})
    ev.update({k: int(r[k]) for k in ("dport", "ports", "dropped") if k in r})
    return ev


class NoFile(OSError):
    pass


def open_log(path):
    """Only a file. A pipe would hold up the watcher, a link would lead elsewhere."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise NoFile("not a regular file")
    return os.fdopen(fd, "rb")


class Tail:
    """Follows a file that is rotated to `.1`, and goes on where it was after a
    restart. `lost` counts the times when something could not be read."""

    def __init__(self, path, state):
        self.path, self.f, self.ino = path, None, None
        self.saved = state.get(path)
        self.lost = 0
        self.bad = False  # told already
        self.start = 0  # of the line that is being read
        self.end = None  # what is kept of a line that is too long

    @staticmethod
    def _head(f):
        """The first line has a time in it, so it tells files apart. The number of
        the file does not: in memory it is used again after a reboot."""
        f.seek(0)
        return hashlib.sha256(f.readline(4096)).hexdigest()

    def _open(self):
        saved, self.saved = self.saved, None
        # It may have been rotated while nobody was looking.
        for path in (self.path, self.path + ".1") if saved else ():
            try:
                f = open_log(path)
            except OSError:
                continue
            if self._head(f) == saved[0]:
                return self._use(f, saved[1])
            f.close()
        try:
            f = open_log(self.path)
        except FileNotFoundError:
            self.saved = saved
            return False
        return self._use(f, 0)

    def _use(self, f, start):
        self.f, self.ino = f, os.fstat(f.fileno()).st_ino
        self.start, self.end = start, None
        f.seek(start)
        return True

    def close(self):
        if self.f:
            self.f.close()
        self.f = None

    def lines(self):
        """Yields (line, False), or (its end, True) if it is too long. Stops after
        MAX_STEP bytes; the next call goes on from there."""
        try:
            yield from self._lines()
            self.bad = self.bad and self.f is None
        except OSError:
            self.close()
            self.lost += not self.bad
            self.bad = True

    def _lines(self):
        if self.f is None and not self._open():
            return
        ended = False
        left = MAX_STEP
        while left > 0:
            part = self.f.readline(MAX_LINE)
            left -= len(part)
            if self.end is not None:
                self.end = (self.end + part)[-1024:]
            elif len(part) == MAX_LINE and not part.endswith(b"\n"):
                self.end = part[-1024:]
            if part.endswith(b"\n"):
                line, cut = (part, False) if self.end is None else (self.end, True)
                self.start, self.end = self.f.tell(), None
                yield line, cut
                continue
            if self.end is not None and part:
                continue
            if self.end is None:
                self.f.seek(self.start)  # not finished: wait for the rest
            size = os.fstat(self.f.fileno()).st_size
            if size < self.start:  # somebody made it shorter
                self.lost += 1
                self._use(self.f, 0)
                continue
            if not self._rotated():
                return
            if not ended:
                ended = True  # something may have come just before that
                continue
            # A line without an end, or a whole file in between, is lost.
            unfinished = size > self.start
            self.lost += unfinished + (self._number(self.path + ".1") != self.ino)
            self.close()
            if not self._open():
                return
            ended = False

    @staticmethod
    def _number(path):
        try:
            return os.lstat(path).st_ino
        except FileNotFoundError:
            return None

    def _rotated(self):
        return self._number(self.path) not in (None, self.ino)

    def offset(self):
        """[first line, place], or None as long as no line was read."""
        if self.f is None or self.start == 0:
            return self.saved
        pos = self.f.tell()
        head = self._head(self.f)
        self.f.seek(pos)
        return [head, self.start]


class Budget:
    """So many at once, and then one in so many seconds."""

    def __init__(self, burst, every):
        self.burst, self.every = burst, every
        self.left, self.at, self.dropped = float(burst), None, 0

    def take(self, now):
        if self.at is not None:
            self.left = min(self.burst, self.left + max(0.0, now - self.at) / self.every)
        self.at = now
        if self.left < 1:
            self.dropped += 1
            return False
        self.left -= 1
        return True


class Limits:
    """A budget for each decoy, kind and source, so that one visitor who makes a lot
    of noise can neither push older events out of the files nor hide what others
    do, or what it does otherwise. And one for each decoy and kind, for a visitor
    with many addresses, or a decoy that was taken over and makes them up."""

    TOLD = 20  # sources by name in one summary of a decoy; the others together

    def __init__(self, burst=30, every=10.0, limit=2048, total=2000, total_every=1.0):
        self.burst, self.every, self.limit = burst, every, limit
        self.total, self.total_every = total, total_every
        self.budgets = {}
        self.totals = {}
        self.dropped = {}

    def take(self, now, key):
        b = self.budgets.pop(key, None)
        if b is None:
            b = Budget(self.burst, self.every)
            if len(self.budgets) >= self.limit:
                self.budgets.pop(next(iter(self.budgets)))
        self.budgets[key] = b
        total = self.totals.get(key[:2])
        if total is None:
            total = self.totals[key[:2]] = Budget(self.total, self.total_every)
        if b.take(now) and total.take(now):
            return True
        if key not in self.dropped and len(self.dropped) >= self.limit:
            key = (*key[:2], None)
        self.dropped[key] = self.dropped.get(key, 0) + 1
        return False

    def summary(self):
        """[((decoy, kind, source), how many)] since the last time."""
        dropped, self.dropped = self.dropped, {}
        told, out, rest = {}, [], {}
        for key, n in sorted(dropped.items(), key=lambda x: -x[1]):
            told[key[0]] = told.get(key[0], 0) + 1
            if key[2] is not None and told[key[0]] <= self.TOLD:
                out.append((key, n))
            else:
                key = (*key[:2], None)
                rest[key] = rest.get(key, 0) + n
        return out + list(rest.items())


class Beat:
    """Whether a decoy gave a sign of life lately, by the time that has passed and
    not by the clock, which may be set."""

    def __init__(self, now):
        self.mark, self.since = None, now

    def silent(self, mark, now, after):
        if mark is not None and mark != self.mark:
            self.mark, self.since = mark, now
        return now - self.since > after


class TreeAlerts:
    """What waits to be sent about one decoy."""

    def __init__(self):
        self.health = None  # the latest of tree_silent and tree_recovered
        self.waiting = {}  # confirmed: source -> kind -> event
        self.others = deque()
        self.last = {}, {}  # when each alert was accepted: others, confirmed
        self.budgets = Budget(10, 30.0), Budget(10, 30.0)


class Alerts:
    """To the webhook, if there is one. Never waits, never fails.

    Forged packets must not make a phone ring a thousand times, and must not keep
    an alert back that somebody has to see. So what a source did with our answers
    has a budget of its own, and waits for its turn while others are dropped. Each
    decoy has its own budgets, since one that was taken over can make up anything,
    and its sources take turns. What is not sent is counted, and that is told."""

    REPEAT = 300.0  # the same again within this time is counted only
    SOURCES = 300  # so many of one decoy can wait
    OTHERS = 50

    def __init__(self, url):
        if url and not url.startswith(("https://", "http://")):
            raise ValueError("WEBHOOK_URL must begin with https:// or http://")
        self.url = url
        self.lock = threading.Lock()
        self.trees = {}
        self.left_out, self.since = 0, 0.0
        self.failures = 0

    def start(self):
        if self.url:
            threading.Thread(target=self._work, daemon=True).start()

    def _leave_out(self, now, n=1):
        if not self.left_out:
            self.since = now
        self.left_out += n

    def add(self, ev, now):
        kind, src = ev["kind"], ev["src"]
        health = kind in ("tree_silent", "tree_recovered")
        if not self.url or ev["allowlisted"]:
            return
        if not (ev["charge"] or health or kind in ("flood", "unreadable")):
            return
        with self.lock:
            t = self.trees.setdefault(ev["tree"], TreeAlerts())
            if health:
                if t.health:
                    self._leave_out(now)
                t.health = ev
                return
            confirmed = ev["confirmed"] > 0
            last, key = t.last[confirmed], (src, kind)
            if now - last.get(key, -1e9) < self.REPEAT:
                self._leave_out(now)
                return
            if confirmed:
                ok = kind not in t.waiting.get(src, {}) and (
                    src in t.waiting or len(t.waiting) < self.SOURCES)
                if ok:
                    t.waiting.setdefault(src, {})[kind] = ev
            else:
                ok = len(t.others) < self.OTHERS and t.budgets[0].take(now)
                if ok:
                    t.others.append(ev)
            if not ok:
                self._leave_out(now)
                return
            last.pop(key, None)
            last[key] = now
            if len(last) > 2000:
                last.pop(next(iter(last)))

    def next(self, now):
        """What to send now, or None. The decoy that was served goes to the end."""
        with self.lock:
            for pick in (self._health, self._confirmed, self._other):
                for tree, t in list(self.trees.items()):
                    if ev := pick(t, now):
                        self.trees[tree] = self.trees.pop(tree)
                        return self._told({**ev, "text": (
                            f"Decoy '{ev['tree']}': {ev['kind']} from {ev['src'] or 'unknown'}")})
            if self.left_out and now - self.since >= self.REPEAT:
                return self._told({"tree": None, "kind": "alerts_not_sent", "src": None,
                                   "text": "Decoys: alerts not sent"})
            return None

    def _told(self, ev):
        if self.left_out:
            ev["not_sent"] = self.left_out
            ev["text"] += f" ({self.left_out} more not sent, see events.jsonl)"
            self.left_out = 0
        return ev

    @staticmethod
    def _health(t, now):
        ev, t.health = t.health, None
        return ev

    @staticmethod
    def _confirmed(t, now):
        if not t.waiting or not t.budgets[1].take(now):
            return None
        src = next(iter(t.waiting))
        kinds = t.waiting.pop(src)
        ev = kinds.pop(max(kinds, key=lambda k: kinds[k]["charge"]))
        if kinds:
            t.waiting[src] = kinds  # at the end
        return ev

    @staticmethod
    def _other(t, now):
        return t.others.popleft() if t.others else None

    def failed(self, ev, now):
        """It could not be sent. What is confirmed, or about a decoy, waits on."""
        with self.lock:
            if n := ev.pop("not_sent", 0):
                self._leave_out(now, n)
            t = self.trees.get(ev["tree"])
            if t is None:
                return
            if ev["kind"] in ("tree_silent", "tree_recovered"):
                t.health = t.health or ev
            elif ev["confirmed"] > 0:
                t.waiting = {ev["src"]: {**t.waiting.pop(ev["src"], {}), ev["kind"]: ev}, **t.waiting}
            else:
                self._leave_out(now)

    def post(self, body):
        req = urllib.request.Request(self.url, body, {"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=5).close()

    def work_once(self, now):
        """Sends one, and says how long to wait then."""
        ev = self.next(now)
        if ev is None:
            return 0.5
        try:
            self.post(json.dumps(ev).encode())
        except Exception as e:  # noqa: BLE001 - whatever it is, go on
            print(f"webhook failed: {type(e).__name__}", flush=True)
            self.failed(ev, now)
            self.failures += 1
            return min(60.0, 2.0 ** min(self.failures, 6))
        self.failures = 0
        return 0.0

    def _work(self):
        while True:
            time.sleep(self.work_once(time.monotonic()))


class Rounds:
    """Whether the watcher still goes round. Docker asks (`--healthy`) and shows it;
    it does not start an unhealthy container again, so the watcher ends itself."""

    LONG = 60.0

    def __init__(self, path="/run/round"):
        self.path, self.last = path, None

    def done(self, now):
        self.last = now
        with open(self.path, "w") as f:
            f.write(str(now))

    def healthy(self, now):
        try:
            with open(self.path) as f:
                return now - float(f.read()) <= self.LONG
        except (OSError, ValueError):
            return False

    def stuck(self, now):
        return now - self.last > self.LONG

    def watch(self):
        while not self.stuck(time.monotonic()):
            time.sleep(5)
        print("no progress: ending, to be started again", flush=True)
        os._exit(1)


class Events:
    """The file of events."""

    def __init__(self, path, allow, alerts):
        self.path, self.allow, self.alerts = path, allow, alerts
        # After a crash in the middle of a line, the next one must not be glued to it.
        try:
            with open(path, "rb+") as f:
                f.seek(-1, os.SEEK_END)
                if f.read(1) != b"\n":
                    f.write(b"\n")
        except OSError:
            pass  # no file yet, or an empty one

    def emit(self, tree, ev, line=b""):
        ev.setdefault("ts", time.time())
        allowed = ev.get("src") in self.allow
        charge, confirmed = (0.0, 0.0) if allowed else CHARGE.get(ev["kind"], (0.0, 0.0))
        # The same line always has the same id, also when it is read again.
        what = line or f"{ev['kind']} {ev['ts']} {ev.get('src')} {ev.get('of')}".encode(errors="backslashreplace")
        ident = hashlib.sha256(tree.encode() + b"|" + what).hexdigest()[:16]
        full = {"v": 1, "id": ident, "tree": tree, "src": None, **ev,
                "allowlisted": allowed, "charge": charge, "confirmed": confirmed}
        if os.path.exists(self.path) and os.path.getsize(self.path) > MAX_BYTES:
            for i in range(KEEP - 1, 0, -1):
                if os.path.exists(f"{self.path}.{i}"):
                    os.replace(f"{self.path}.{i}", f"{self.path}.{i + 1}")
            os.replace(self.path, self.path + ".1")
        with open(self.path, "a") as f:
            f.write(json.dumps(full) + "\n")
        self.alerts.add(full, time.monotonic())


class Watcher:
    def __init__(self, trees, honey, events, state, silent_after, now):
        self.trees, self.honey, self.events = trees, honey, events
        self.silent_after = silent_after
        self.tails = []
        for t in trees:
            self.tails.append((t, True, Tail(f"{GUARD}/{t}/touch.log", state)))
            self.tails.append((t, False, Tail(f"{RAW}/{t}/canary.log", state)))
        self.limits = Limits()
        self.beats = {t: Beat(now) for t in trees}
        self.silent = set()
        self.unreadable = dict.fromkeys(trees, 0)
        self.next_summary = now

    def _read(self, now, tree, sentry, tail):
        """Yields (event, line). Nothing that is in the log gets out as an error."""
        lines = tail.lines()
        while True:
            try:
                line, cut = next(lines)
            except StopIteration:
                return
            except Exception as e:  # noqa: BLE001 - one decoy must not stop the others
                print(f"{tree}: {type(e).__name__} while reading", flush=True)
                self.unreadable[tree] += 1
                tail.close()
                return
            try:
                if sentry:
                    ev = from_sentry(line)
                elif cut:
                    ev = from_cut_line(line)
                else:
                    ev = from_canary(line, self.honey)
            except Exception:  # noqa: BLE001 - the same
                self.unreadable[tree] += 1
                continue
            # The sentry has limits of its own.
            if ev and (sentry or self.limits.take(now, (tree, ev["kind"], ev["src"]))):
                yield ev, line

    def step(self, now):
        """One look at everything. An event that cannot be written ends the watcher:
        it is read again after the restart."""
        for tree, sentry, tail in self.tails:
            for ev, line in self._read(now, tree, sentry, tail):
                self.events.emit(tree, ev, line)
            self.unreadable[tree] += tail.lost
            tail.lost = 0
        for tree, beat in self.beats.items():
            try:
                mark = os.stat(f"{GUARD}/{tree}/beat").st_mtime_ns
            except OSError:
                mark = None
            silent = beat.silent(mark, now, self.silent_after)
            if silent and tree not in self.silent:
                self.silent.add(tree)
                self.events.emit(tree, {"kind": "tree_silent"})
            elif not silent and tree in self.silent:
                self.silent.discard(tree)
                self.events.emit(tree, {"kind": "tree_recovered"})
        if now >= self.next_summary:
            self.next_summary = now + 30.0
            for (tree, kind, src), n in self.limits.summary():
                self.events.emit(tree, {"kind": "suppressed", "src": src, "of": kind, "dropped": n})
            for tree, n in self.unreadable.items():
                if n:
                    self.events.emit(tree, {"kind": "unreadable", "dropped": n})
                    self.unreadable[tree] = 0

    def state(self):
        return {t.path: o for _, _, t in self.tails if (o := t.offset())}


def main():
    if sys.argv[1:] == ["--healthy"]:
        sys.exit(not Rounds().healthy(time.monotonic()))
    env = os.environ
    try:
        alerts = Alerts(env.get("WEBHOOK_URL", ""))
        allow = addresses(env.get("ALLOW_SRC", ""))
    except ValueError as e:
        print(f"not starting: {e}", flush=True)
        time.sleep(10)
        sys.exit(1)
    try:
        with open(STATE) as f:
            state = json.load(f)
    except (FileNotFoundError, ValueError):
        state = {}
    trees = [t for t in env["TREES"].split(",") if t]
    watcher = Watcher(trees, names(env.get("HONEY_USERS", "")), Events(OUT, allow, alerts),
                      state, float(env.get("SILENT_AFTER", "90")), time.monotonic())
    alerts.start()
    print(f"watching {', '.join(trees)}", flush=True)
    rounds = Rounds()
    rounds.done(time.monotonic())
    threading.Thread(target=rounds.watch, daemon=True).start()
    while True:
        watcher.step(time.monotonic())
        new = watcher.state()
        if new != state:
            state = new
            with open(STATE + ".tmp", "w") as f:
                json.dump(state, f)
            os.replace(STATE + ".tmp", STATE)
        rounds.done(time.monotonic())
        time.sleep(0.25)


if __name__ == "__main__":
    main()
