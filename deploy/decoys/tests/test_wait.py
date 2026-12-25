"""python3 -m unittest discover -s tests   (from deploy/decoys)"""
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest

WAIT = os.path.join(os.path.dirname(__file__), "..", "trees", "wait.py")


class Wait(unittest.TestCase):
    """The launcher as it is, with its own names for the socket and the log."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.log = d.name + "/canary.log"
        self.name = f"\0decoy-kit-test-{os.getpid()}-{self.id()}"
        with open(WAIT) as f:
            code = f.read()
        for old, new in (('"\\0hushwatch-decoy-firewall-on"', repr(self.name)),
                         ('"/raw/canary.log"', repr(self.log)), ("3_000_000", "3000"), ("AWAY = 20", "AWAY = 3")):
            self.assertIn(old, code)
            code = code.replace(old, new)
        self.script = d.name + "/wait.py"
        with open(self.script, "w") as f:
            f.write(code)

    def start(self, decoy):
        p = subprocess.Popen([sys.executable, "-I", self.script, sys.executable, "-c", decoy])
        self.addCleanup(p.wait)
        self.addCleanup(p.terminate)
        return p

    def firewall(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(s.close)
        s.bind(self.name)
        return s

    def until(self, what, seconds=15):
        end = time.monotonic() + seconds
        while not what():
            self.assertLess(time.monotonic(), end)
            time.sleep(0.05)

    @staticmethod
    def children(pid):
        with open(f"/proc/{pid}/task/{pid}/children") as f:
            return f.read().split()

    def test_waits_for_the_firewall_and_ends_with_it(self):
        p = self.start(f"import time; open({self.log!r}, 'w').write('on'); time.sleep(60)")
        time.sleep(1)
        self.assertFalse(os.path.exists(self.log))
        s = self.firewall()
        self.until(lambda: os.path.exists(self.log))
        self.assertIsNone(p.poll())
        s.close()
        # The decoy stops at once. The launcher ends later: Docker gives up on it for
        # good if the sentry is not back by then.
        self.until(lambda: not self.children(p.pid), 2.5)
        self.assertIsNone(p.poll())
        self.assertEqual(p.wait(15), 1)

    def test_a_full_log_is_put_away_and_the_decoy_starts_again(self):
        self.firewall()
        # The first time it writes too much, the second time little.
        p = self.start(f"""
import os, time
n = 10 if os.path.exists({self.log + '.1'!r}) else 9000
f = open({self.log!r}, 'w')
try:
    f.write('x' * n); f.flush()
except OSError:
    pass
time.sleep(60)""")
        self.until(lambda: os.path.exists(self.log + ".1") and os.path.exists(self.log)
                   and os.path.getsize(self.log) == 10)
        self.assertEqual(os.path.getsize(self.log + ".1"), 3000)
        self.assertIsNone(p.poll())


if __name__ == "__main__":
    unittest.main()
