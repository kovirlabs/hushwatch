"""Turns the logs of the decoys into one stream of events.

Passwords are not copied out of the logs. Text that a visitor chose loses its
control characters and is cut short. What cannot be read, or is left out because
there is too much of it, is counted in events of its own.
"""
import hashlib
import ipaddress
import json
import os
import queue
import re
import sys
import threading
import time
import urllib.request
from datetime import datetime, timezone

GUARD, RAW, OUT = "/guard", "/raw", "/events/events.jsonl"
STATE = "/events/.offsets.json"
MAX_BYTES, KEEP = 10_000_000, 5
MAX_LINE = 65_536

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


def addresses(text):
    """Only single addresses: a network here would never match anything."""
    return {str(ipaddress.ip_address(a.strip())) for a in text.split(",") if a.strip()}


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
    if type(code) is not int:
        raise ValueError("logtype")
    if code < 2000 or not r.get("src_host"):
        return None  # what it says when it starts
    data = r.get("logdata")
    tried, user = login(code, data if isinstance(data, dict) else {}, honey)
    kind = "login_attempt" if tried else "interaction"
    if user and planted(user, honey):
        kind = "lead_used"
    return {"kind": kind, "src": str(ipaddress.ip_address(r["src_host"])),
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
            "src": str(ipaddress.ip_address(m[2].decode())), "dport": None,
            "user": None, "code": code, "ts": canary_time(m[3].decode()), "cut": True}


def from_sentry(line):
    r = json.loads(line)
    ev = {"kind": r["event"], "src": r.get("src"), "ts": float(r["ts"])}
    ev.update({k: r[k] for k in ("mac", "proto", "dport", "ports", "dropped") if k in r})
    return ev


class Tail:
    """Follows a file that is rotated to `.1`, and goes on where it was after a
    restart. `lost` counts the times when something could not be read."""

    def __init__(self, path, state):
        self.path, self.f, self.ino = path, None, None
        self.saved = state.get(path)
        self.lost = 0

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
                f = open(path, "rb")
            except FileNotFoundError:
                continue
            if self._head(f) == saved[0]:
                f.seek(saved[1])
                return self._use(f)
            f.close()
        try:
            f = open(self.path, "rb")
        except FileNotFoundError:
            self.saved = saved
            return False
        return self._use(f)

    def _use(self, f):
        self.f, self.ino = f, os.fstat(f.fileno()).st_ino
        return True

    def lines(self):
        """Yields (line, False), or (its end, True) if it is too long."""
        if self.f is None and not self._open():
            return
        ended = False
        while True:
            pos = self.f.tell()
            line = part = self.f.readline(MAX_LINE)
            cut = False
            while part and not part.endswith(b"\n"):
                part = self.f.readline(MAX_LINE)
                cut = cut or bool(part)
                line = line[-1024:] + part if cut else line
            if part:
                yield (line[-1024:], True) if cut else (line, False)
                continue
            self.f.seek(pos)  # not finished: wait for the rest
            if not self._rotated():
                return
            if not ended:
                ended = True  # something may have come just before that
                continue
            # A line without an end, or a whole file in between, is lost.
            self.lost += bool(line) + (self._number(self.path + ".1") != self.ino)
            self.f.close()
            self.f = None
            if not self._open():
                return
            ended = False

    @staticmethod
    def _number(path):
        try:
            return os.stat(path).st_ino
        except FileNotFoundError:
            return None

    def _rotated(self):
        return self._number(self.path) not in (None, self.ino)

    def offset(self):
        """[first line, place], or None as long as no line was read."""
        if self.f is None or self.f.tell() == 0:
            return self.saved
        pos = self.f.tell()
        head = self._head(self.f)
        self.f.seek(pos)
        return [head, pos]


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
    do, or what it does otherwise."""

    def __init__(self, burst=30, every=10.0, limit=2048):
        self.burst, self.every, self.limit = burst, every, limit
        self.budgets = {}

    def take(self, now, key):
        b = self.budgets.pop(key, None)
        gone = []
        if b is None:
            b = Budget(self.burst, self.every)
            if len(self.budgets) >= self.limit:
                old = next(iter(self.budgets))
                gone = self._dropped(old, self.budgets.pop(old))
        self.budgets[key] = b
        return b.take(now), gone

    @staticmethod
    def _dropped(key, b):
        n, b.dropped = b.dropped, 0
        return [(key, n)] if n else []

    def summary(self):
        return [x for key, b in self.budgets.items() for x in self._dropped(key, b)]


class Beat:
    """Whether a decoy gave a sign of life lately, by the time that has passed and
    not by the clock, which may be set."""

    def __init__(self, now):
        self.mark, self.since = None, now

    def silent(self, mark, now, after):
        if mark is not None and mark != self.mark:
            self.mark, self.since = mark, now
        return now - self.since > after


class Alerts:
    """To the webhook, if there is one. Never waits, never fails."""

    REPEAT = 300.0

    def __init__(self, url):
        if url and not url.startswith(("https://", "http://")):
            raise ValueError("WEBHOOK_URL must begin with https:// or http://")
        self.url = url
        self.queue = queue.Queue(maxsize=100)
        self.last = {}
        # Forged sources must not make a phone ring a thousand times.
        self.budget = Budget(20, 30.0)

    def start(self):
        if self.url:
            threading.Thread(target=self._work, daemon=True).start()

    def add(self, ev, now):
        about_tree = ev["kind"] in ("tree_silent", "tree_recovered")
        if not self.url or ev["allowlisted"]:
            return
        if not (ev["charge"] or about_tree or ev["kind"] in ("flood", "unreadable")):
            return
        key = (ev["tree"], ev["src"], ev["kind"])
        if not about_tree:
            if now - self.last.get(key, -1e9) < self.REPEAT:
                return
            if not self.budget.take(now):
                return
            if len(self.last) > 5000:
                self.last.clear()
            self.last[key] = now
        text = f"Decoy '{ev['tree']}': {ev['kind']} from {ev['src'] or 'unknown'}"
        if self.budget.dropped:
            text += f" ({self.budget.dropped} others not sent)"
            self.budget.dropped = 0
        try:
            self.queue.put_nowait({"text": text, **ev})
        except queue.Full:
            self.budget.dropped += 1

    def _work(self):
        while True:
            body = json.dumps(self.queue.get()).encode()
            for attempt in range(3):
                try:
                    req = urllib.request.Request(
                        self.url, body, {"Content-Type": "application/json"})
                    urllib.request.urlopen(req, timeout=5).close()
                    break
                except Exception as e:  # noqa: BLE001 - whatever it is, go on
                    print(f"webhook failed: {type(e).__name__}", flush=True)
                    time.sleep(2 ** attempt)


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
        what = line or f"{ev['kind']} {ev['ts']} {ev.get('src')} {ev.get('of')}".encode()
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

    def step(self, now):
        """One look at everything; whether there was something new."""
        moved = False
        for tree, sentry, tail in self.tails:
            for line, cut in tail.lines():
                moved = True
                try:
                    if sentry:
                        ev = from_sentry(line)
                    elif cut:
                        ev = from_cut_line(line)
                    else:
                        ev = from_canary(line, self.honey)
                except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
                    self.unreadable[tree] += 1
                    continue
                if ev is None:
                    continue
                # The sentry has limits of its own.
                ok, gone = (True, []) if sentry else self.limits.take(
                    now, (tree, ev["kind"], ev["src"]))
                self._suppressed(gone)
                if ok:
                    self.events.emit(tree, ev, line)
            self.unreadable[tree] += tail.lost
            tail.lost = 0
        for tree, beat in self.beats.items():
            try:
                mark = os.stat(f"{GUARD}/{tree}/beat").st_mtime_ns
            except FileNotFoundError:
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
            self._suppressed(self.limits.summary())
            for tree, n in self.unreadable.items():
                if n:
                    self.events.emit(tree, {"kind": "unreadable", "dropped": n})
                    self.unreadable[tree] = 0
        return moved

    def _suppressed(self, dropped):
        for (tree, kind, src), n in dropped:
            self.events.emit(tree, {"kind": "suppressed", "src": src, "of": kind, "dropped": n})

    def state(self):
        return {t.path: o for _, _, t in self.tails if (o := t.offset())}


def main():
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
    while True:
        if watcher.step(time.monotonic()):
            with open(STATE + ".tmp", "w") as f:
                json.dump(watcher.state(), f)
            os.replace(STATE + ".tmp", STATE)
        time.sleep(0.25)


if __name__ == "__main__":
    main()
