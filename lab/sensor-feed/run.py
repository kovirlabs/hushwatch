"""End to end, in throwaway containers: a stand-in sensor with sshd whose logs
change files every few seconds, the real hushwatch-feed, hushwatch-engine and a
stand-in index. Kills and cuts off everything in turn, and fails unless every
line has arrived exactly once, in order, and the engine's count adds up; then
checks the reports of a silent source, and what the sensor's account refuses.

usage: python3 lab/sensor-feed/run.py [--keep]      (needs Docker and openssl)
Needs the images hushwatch-r1-e2e/{sensor-feed,feed,engine}:
  for t in sensor-feed feed engine; do
    docker build -f deploy/Dockerfile --target $t -t hushwatch-r1-e2e/$t .; done
HW_CPUSET limits the processors, as in deploy/env.example.
"""
import json, os, signal, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
WORK = tempfile.mkdtemp(prefix="sensor-feed-")
ENV = {**os.environ, "WORK": WORK}
PROJECT = "hushwatch-r1-e2e"
LOGS = {"zeek/conn": "zeek-conn.log", "zeek/dns": "zeek-dns.log", "zeek/dhcp": "zeek-dhcp.log",
        "zeek/stats": "zeek-stats.log", "suricata/eve": "suricata-eve.json"}
failed = []


def sh(*a, ok=True, data=None):
    r = subprocess.run(a, capture_output=True, env=ENV, input=data)
    if ok and r.returncode:
        sys.exit(f"{' '.join(a)}\n{r.stderr.decode()}")
    return r


def compose(*a, **k):
    return sh("docker", "compose", "-f", HERE + "/compose.yml", *a, **k)


def check(what, good, more=""):
    print(("pass  " if good else "FAIL  ") + what + (f"  ({more})" if more else ""), flush=True)
    if not good:
        failed.append(what)


def write_logs(seconds):
    return subprocess.Popen(["docker", "compose", "-f", HERE + "/compose.yml", "exec", "-T", "sensor",
                             "python3", "/write_logs.py", str(seconds)], env=ENV)


def sent():
    """The sensor's files one after the other, a cut-off last line ended."""
    code = """
import glob, os, sys, json
out = {}
for log in sys.argv[1:]:
    tool, name = log.split('/')
    d = '/home/sensor/hushwatch/logs/' + tool + '/'
    files = sorted(glob.glob(d + (name + '.2*.log' if tool == 'zeek' else name + '-*.json')))
    files += [d + name + '.log'] if os.path.exists(d + name + '.log') else []
    text = b''
    for f in files:
        b = open(f, 'rb').read()
        if text and not text.endswith(b'\\n') and b:
            text += b'\\n'
        text += b
    out[log] = [len(files), text.decode()]
print(json.dumps(out))
"""
    return json.loads(compose("exec", "-T", "sensor", "python3", "-c", code, *LOGS).stdout)


def spool(log):
    return compose("exec", "-T", "engine", "cat", "/sensor/" + LOGS[log]).stdout.decode()


def status():
    r = compose("exec", "-T", "engine", "cat", "/data/status.json", ok=False)
    return json.loads(r.stdout) if r.stdout else {}


def found():
    out = compose("logs", "--no-log-prefix", "index").stdout.decode()
    return [json.loads(x[6:]) for x in out.splitlines() if x.startswith("FOUND ")]


def wait(what, f, secs=90, progress=lambda: 0):
    """Until f says yes, or nothing has moved for so long. The disk may be slow:
    every change of files is forced to disk, and here they change all the time."""
    last, since, begin = progress(), time.time(), time.time()
    while time.time() - since < secs:
        if f():
            print(f"      {what}: after {time.time() - begin:.0f} s", flush=True)
            return True
        time.sleep(1)
        now = progress()
        if now != last:
            last, since = now, time.time()
    print(f"      {what}: gave up, at {last}", flush=True)
    return False


def main():
    os.chmod(WORK, 0o700)
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "e2e", "-f", WORK + "/feed_key")
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=e2e",
       "-keyout", WORK + "/ca.key", "-out", WORK + "/ca.pem")
    open(WORK + "/password", "w").write("e2e")
    config = 'state = "/data"\nsilence_grace_secs = 5\n[index]\nurl = "http://index:9200"\nuser = "engine"\n' \
             'password_file = "/run/secrets/password"\nca_file = "/run/secrets/ca"\n'
    for log, name in LOGS.items():
        tool, kind = log.split("/")
        form = "suricata-eve" if tool == "suricata" else "zeek-" + kind
        config += f'[[input]]\npath = "/sensor/{name}"\nformat = "{form}"\nsource = "sensor-{tool}"\n' \
                  "silent_secs = 45\nmax_line_bytes = 262144\nconsume = true\n"
    open(WORK + "/engine.toml", "w").write(config)
    open(WORK + "/known_hosts", "w").write("")

    compose("build", "sensor")
    compose("up", "-d", "sensor", "index")
    host = compose("exec", "-T", "sensor", "cat", "/etc/ssh/ssh_host_ed25519_key.pub").stdout.decode().split()
    open(WORK + "/known_hosts", "w").write(f"sensor {host[0]} {host[1]}\n")
    key = open(WORK + "/feed_key.pub").read()
    # As deploy/sensor/README.md has it.
    compose("exec", "-T", "sensor", "sh", "-c", "cat > /etc/ssh/hushwatch-feed.keys; chmod 644 /etc/ssh/hushwatch-feed.keys",
            data=("restrict " + key).encode())
    for f in os.listdir(WORK):
        os.chmod(f"{WORK}/{f}", 0o644)
    compose("up", "-d", "feed", "engine")
    check("the feed connects", wait("feed", lambda: b'"connected": true' in
          compose("exec", "-T", "feed", "cat", "/sensor/feed-status.json", ok=False).stdout))

    # ---- everything breaks while logs are written ----
    lan = PROJECT + "_lan"
    box = lambda s: compose("ps", "-q", s).stdout.decode().strip()
    w = write_logs(1000)
    time.sleep(6)
    for turn in range(3):
        for s in ["feed", "engine"]:
            compose("kill", "-s", "KILL", s)
            time.sleep(1 + 2 * turn)
            compose("start", s)
            time.sleep(5)
        # sshd's side of the connection.
        compose("exec", "-T", "sensor", "pkill", "-KILL", "-u", "hushwatch-feed", ok=False)
        time.sleep(4)
    sh("docker", "network", "disconnect", lan, box("sensor"))
    time.sleep(20)
    sh("docker", "network", "connect", "--alias", "sensor", lan, box("sensor"))
    time.sleep(5)
    # The whole sensor, in the middle of a line.
    compose("kill", "-s", "KILL", "sensor")
    w.wait()
    time.sleep(3)
    compose("start", "sensor")
    # The feed is away for several changes of files.
    compose("kill", "-s", "KILL", "feed")
    write_logs(15).wait()
    compose("start", "feed")
    write_logs(10).wait()

    s = sent()
    sizes = lambda: [len(spool(l)) for l in LOGS]
    wait("all lines arrived", lambda: all(a >= len(s[l][1]) for a, l in zip(sizes(), LOGS)), progress=sizes)
    for log in LOGS:
        files, text = s[log]
        got = spool(log)
        check(f"{log}: every line once and in order", got == text, f"{text.count(chr(10))} lines from {files} files, {len(got)} of {len(text)} bytes")
    total = sum(s[l][1].count("\n") for l in LOGS)
    # After a restart the engine reads the last quarter of an hour again, so
    # its count is only that of all lines when it starts from nothing.
    compose("rm", "-sf", "engine")
    sh("docker", "volume", "rm", PROJECT + "_state")
    compose("up", "-d", "engine")
    count = lambda: sum(x["lines_in"] for x in status().get("sources", {}).values())
    wait("all lines read", lambda: count() == total, progress=count)
    st = status()
    check("the engine has read every line once", count() == total, f"{count()} of {total}")
    if not st:
        sys.exit("the engine has no status")
    check("lines in = events out + counted rejects", st["balanced"] is True, json.dumps(st["sources"])[:300])
    check("packets of both tools are in the status", len(st["capture"]) == 2)

    # ---- silence ----
    write_logs(5).wait()
    kinds = lambda: [(r, e) for _, r, e in found() if r.startswith("source_")]
    both = {"source:sensor-zeek", "source:sensor-suricata"}
    wait("silent", lambda: {e for r, e in kinds() if r == "source_silent"} == both)
    time.sleep(10)
    k = kinds()
    check("a silent source is reported once", sorted(k) == sorted(("source_silent", e) for e in both), str(k))
    write_logs(5).wait()
    wait("heard", lambda: len(kinds()) >= 4)
    check("and so is its return", sorted(kinds()) == sorted((r, e) for e in both for r in ["source_silent", "source_heard_again"]))

    # ---- what the account can do ----
    def ssh(*a, data=None):
        base = ["exec", "-T", "feed", "timeout", "8", "ssh", "-F", "none", "-o", "BatchMode=yes", "-o",
                "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=/run/secrets/feed_known_hosts", "-i", "/run/secrets/feed_key"]
        return compose(*base, *a, ok=False, data=data)
    me = "hushwatch-feed@sensor"
    r = ssh(me, "id; touch /tmp/was-here")
    check("a command is ignored", b"uid=" not in r.stdout, r.stderr.decode().strip()[:80])
    r = ssh("-tt", me)
    check("no terminal", b"PTY allocation request failed" in r.stderr, r.stderr.decode().strip()[:80])
    r = ssh("-o", "ExitOnForwardFailure=yes", "-N", "-R", "9999:localhost:22", me)
    check("no forwarding back", b"forwarding failed" in r.stderr, r.stderr.decode().strip()[:80])
    r = ssh("-W", "localhost:22", me)
    check("no forwarding onwards", b"SSH-2.0" not in r.stdout and r.returncode not in (0, 124), r.stderr.decode().strip()[:80])
    r = ssh("-s", me, "sftp")
    check("no file transfer", r.returncode not in (0, 124), r.stderr.decode().strip()[:80])
    r = ssh(me, data=b'{"logs":[{"name":"zeek/../../../../../etc/passwd","at":null,"since":null}]}\n')
    check("no other files", r.stdout == b"", r.stderr.decode().strip()[:80])
    r = ssh("root@sensor", "id")
    check("no other account", b"Permission denied" in r.stderr)
    r = compose("exec", "-T", "sensor", "sh", "-c", "find / -xdev -user hushwatch-feed 2>/dev/null; ls /tmp/was-here", ok=False)
    check("nothing was written on the sensor", r.stdout.strip() == b"")
    r = compose("exec", "-T", "feed", "getent", "hosts", "index", ok=False)
    check("the feed cannot see the index", r.returncode != 0)


# So that it also cleans up when it is told to stop.
signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
try:
    main()
finally:
    if failed or sys.exc_info()[0]:
        print(compose("logs", "--tail", "25", "feed", "engine", ok=False).stdout.decode())
    if "--keep" not in sys.argv:
        compose("down", "-v", "--timeout", "2", ok=False)
        subprocess.run(["rm", "-rf", WORK])
print("FAILED: " + ", ".join(failed) if failed else "all passed")
sys.exit(bool(failed))
