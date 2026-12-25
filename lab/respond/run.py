"""The gate of tw-respond, in throwaway containers without a way out: a real
canary, the real engine, tw-respond, CrowdSec, and its firewall bouncer with
nftables. All addresses are from ranges for documentation, and the account name
that is planted is made up anew each time.

usage: python3 lab/respond/run.py [--keep] [--out FILE]      (needs Docker)
Needs the images hushwatch-respond-lab/{engine,respond}:
  for t in engine respond; do
    docker build -f deploy/Dockerfile --target $t -t hushwatch-respond-lab/$t .; done
HW_CPUSET limits the processors, as in deploy/env.example.
"""
import json, os, random, re, secrets, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
WORK = tempfile.mkdtemp(prefix="respond-lab-")
NAME = "svc-" + secrets.token_hex(4)
ENV = {**os.environ, "WORK": WORK, "MACHINE_PASSWORD": secrets.token_hex(16), "BOUNCER_KEY": secrets.token_hex(16)}
ATTACKER, CURIOUS, BYSTANDER = "203.0.113.66", "203.0.113.77", "203.0.113.88"
FIRST = 40  # seconds a first block lasts here
results = []


def sh(*a, ok=True, secs=180):
    r = subprocess.run(a, capture_output=True, env=ENV, timeout=secs, text=True)
    if ok and r.returncode:
        raise RuntimeError(f"{' '.join(a)}\n{r.stdout}\n{r.stderr}")
    return r


def compose(*a, **k):
    return sh("docker", "compose", "-f", HERE + "/compose.yml", *a, **k)


def inside(service, *a, **k):
    return compose("exec", "-T", service, *a, **k)


def person(who, *a):
    return json.loads(inside(who, "python3", "/person.py", *a).stdout)


def respond(*a, ok=True):
    r = inside("respond", "tw-respond", *a, ok=ok)
    return r if not ok else r.stdout


def check(what, good, more=""):
    print(("pass  " if good else "FAIL  ") + what + (f"  ({more})" if more != "" else ""), flush=True)
    results.append({"check": what, "pass": bool(good), "seen": str(more)})


def wait(f, secs=120):
    """How long until f says yes, or None."""
    begin = time.time()
    while time.time() - begin < secs:
        if f():
            return round(time.time() - begin, 1)
        time.sleep(0.5)
    return None


def rules():
    return inside("firewall", "nft", "list", "ruleset").stdout


def enforced():
    """Addresses in the firewall's own sets."""
    return sorted(set(re.findall(r"203\.0\.113\.\d+(?= (?:timeout|expires))", rules())))


def decisions():
    out = inside("crowdsec", "cscli", "decisions", "list", "-o", "json").stdout
    return [d for a in json.loads(out) or [] for d in a["decisions"]]


def record():
    out = inside("respond", "cat", "/data/state.json", ok=False).stdout
    return json.loads(out)["actions"] if out else []


def log(name):
    out = inside("respond", "sh", "-c", f"cat /data/{name}.jsonl 2>/dev/null || true").stdout
    return [json.loads(x) for x in out.splitlines()]


def about(address, what=None):
    return [x for x in log("requests") if x.get("about") == address and what in (None, x["what"])]


def settings(mode, names=True, first=FIRST, never="203.0.113.1  # nobody\n"):
    d = WORK + "/respond"
    os.makedirs(d, exist_ok=True)
    with open(d + "/respond.toml", "w") as f:
        f.write(f"""mode = "{mode}"
state = "/data"
socket = "/respond/socket"
never_touch = "/etc/hushwatch/never.txt"
own_public = ["203.0.113.10"]
{f'planted_names = ["{NAME}"]' if names else ''}
first_secs = {first}
repeat_secs = 600
[crowdsec]
url = "http://crowdsec:8080"
machine = "tw-respond"
password_file = "/etc/hushwatch/password"
plain_http = true
live = {"true" if mode == "live" else "false"}
[lab]
documentation_addresses = true
""")
    with open(d + "/never.txt", "w") as f:
        f.write(never)
    open(d + "/password", "w").write(ENV["MACHINE_PASSWORD"])


def never(text):
    # In place: the running program sees the same file.
    with open(WORK + "/respond/never.txt", "w") as f:
        f.write(text)


def restart(*a, **k):
    settings(*a, **k)
    compose("restart", "-t", "0", "respond")
    assert wait(lambda: respond("health", ok=False).returncode == 0), "tw-respond does not start"


def host():
    """What can be read of this machine's network settings without root."""
    out = {}
    for name, a in {"addresses": ["ip", "-o", "addr"], "routes": ["ip", "route", "show", "table", "all"],
                    "routes6": ["ip", "-6", "route", "show", "table", "all"], "policy": ["ip", "rule"],
                    "nftables": ["nft", "list", "ruleset"], "iptables": ["iptables-save"]}.items():
        try:
            r = subprocess.run(a, capture_output=True, text=True, timeout=20)
        except FileNotFoundError:
            out[name] = None
            continue
        lines = [re.sub(r"(valid_lft|preferred_lft|expires) \S+|^\d+: ", "", x) for x in r.stdout.splitlines()]
        out[name] = sorted(lines) if r.returncode == 0 else None
    sysctl = {}
    for d, _, files in os.walk("/proc/sys/net"):
        for f in files:
            try:
                sysctl[d + "/" + f] = open(d + "/" + f).read()
            except OSError:
                pass
    # Counters and random numbers that change by themselves.
    out["sysctls"] = {k: v for k, v in sysctl.items() if not re.search(r"nf_conntrack_count|/random|stable_secret", k)}
    return out


def host_differs(a, b):
    out = []
    for k in a:
        if a[k] != b[k]:
            x, y = (set(map(str, v.items() if isinstance(v, dict) else v or [])) for v in (a[k], b[k]))
            out.append(f"{k}: {sorted(x ^ y)[:4]}")
    return out


# ---- the gate ----

def dry_run():
    before, asked = rules(), decisions()
    check("dry-run: the attacker signs in at the canary with the planted name", sign_in("{name}"))
    t = wait(lambda: any(a["address"] == ATTACKER for a in record()))
    check("dry-run: it is written down that he would be blocked", t is not None and not record()[0]["live"], f"{t} s")
    time.sleep(5)
    same = lambda s: re.sub(r"packets \d+ bytes \d+", "", s)
    check("dry-run: the firewall's rules are the same before and after", same(rules()) == same(before))
    check("dry-run: CrowdSec was asked for nothing", decisions() == asked == [])
    check("dry-run: the attacker still gets through", person("attacker", "reach"))


def forged():
    n = person("forger", "forge", BYSTANDER)
    person("forger", "forge", "203.0.113.1")
    time.sleep(6)
    check("forged senders: nothing is asked for and nobody is blocked",
          not about(BYSTANDER) and not record_of(BYSTANDER) and enforced() == [], f"{2 * n} packets")
    check("forged senders: the bystander gets through", person("bystander", "reach"))


def sign_in(form="{name}@{n}.test"):
    """The attacker uses what he has found. Another domain each time, because the
    engine does not ask twice in a minute about the same name."""
    sign_in.n += 1
    return person("attacker", "login", form.format(name=NAME, NAME=NAME.upper(), n=f"d{sign_in.n}"))


sign_in.n = 0


def record_of(address):
    return [a for a in record() if a["address"] == address and a["live"]]


def blocked(who, address, secs=60):
    return wait(lambda: address in enforced() and not person(who, "reach"), secs)


def attack():
    check("a login with another name is refused by the canary", person("curious", "login", "admin"))
    t = wait(lambda: any("not with" in x["why"] for x in about(CURIOUS, "refused")))
    why = about(CURIOUS, "refused")[-1]["why"] if t is not None else ""
    check("whoever only uses the canary is not blocked, and it is written down why",
          "not with a planted account name" in why and not record_of(CURIOUS) and person("curious", "reach"), why)

    check("the attacker signs in with the planted name", sign_in("D0\\{name}"))
    t = blocked("attacker", ATTACKER)
    began = time.time()
    check("the attacker is blocked", t is not None, f"after {t} s")
    check("the bystander is not", person("bystander", "reach"))
    check("nor is who was only curious", person("curious", "reach"))
    check("exactly one address is blocked", enforced() == [ATTACKER], enforced())
    shown = respond("list")
    check("list says who, why, for how long and how to undo it",
          all(x in shown for x in [ATTACKER, "is BLOCKED for another", "lab-canary", "tw-respond undo "]))
    t = wait(lambda: person("attacker", "reach"), 120)
    lasted = round(time.time() - began, 1)
    check("the block ends by itself", t is not None and lasted < FIRST + 30, f"after about {lasted} s, set are {FIRST} s")
    check("and is over in CrowdSec and on record", wait(lambda: decisions() == [] and
          all(a["phase"] == "ended" for a in record_of(ATTACKER)), 90) is not None)


def never_touch():
    sign_in("{NAME}@{n}.test")
    check("again, with the name in capitals: blocked, now for longer", blocked("attacker", ATTACKER) is not None
          and record_of(ATTACKER)[-1]["secs"] == 600)
    never(f"203.0.113.1\n{ATTACKER}  # after all\n")
    t = wait(lambda: enforced() == [] and person("attacker", "reach"))
    check("on the never-touch list: the block is lifted", t is not None, f"after {t} s")
    sign_in()
    t = wait(lambda: any("never-touch" in x.get("why", "") for x in about(ATTACKER, "refused")))
    check("and he is not blocked any more", t is not None and enforced() == [])
    never("")
    said = ask(["203.0.113.120"])["203.0.113.120"]
    check("an empty list: nothing is done", said["verdict"] == "refused", said["why"])
    never("203.0.113.1  # nobody\n")


def ask(addresses, name=NAME):
    return person("taken-over", "ask", name, *addresses)


def crowdsec_away():
    compose("kill", "crowdsec")
    a = "203.0.113.121"
    begin = time.time()
    said = ask([a])[a]
    check("CrowdSec is away: whoever asks gets an answer at once", said["verdict"] == "planned" and time.time() - begin < 5)
    t = wait(lambda: respond("health", ok=False).returncode != 0)
    check("CrowdSec is away: it says so", t is not None and "TROUBLE" in respond("list"))
    compose("start", "crowdsec")
    check("CrowdSec is back: the block is made", wait(lambda: enforced() == [a], 300) is not None)
    return a


def undo(a):
    respond("undo", a)
    check("undo one, by its address", wait(lambda: enforced() == []) is not None)
    check("what was undone is not blocked again", ask([a])[a]["verdict"] == "refused")
    two = ["203.0.113.122", "203.0.113.123"]
    ask(two)
    good = wait(lambda: enforced() == two) is not None
    respond("undo-all")
    check("undo all", good and wait(lambda: enforced() == []) is not None)


def hangs():
    a = "203.0.113.124"
    ask([a])
    good = wait(lambda: enforced() == [a]) is not None
    compose("kill", "-s", "STOP", "respond")
    out = respond("stop")
    check("stop works while the program hangs", good and "Stopped" in out and
          wait(lambda: enforced() == []) is not None)
    compose("kill", "-s", "CONT", "respond")
    check("nothing new after the stop", ask(["203.0.113.125"])["203.0.113.125"]["verdict"] == "refused")
    respond("resume")


def limit():
    many = [f"203.0.113.{n}" for n in range(130, 145)]
    said = [ask([a])[a]["verdict"] for a in many]
    # `known` is `planned` whose answer came too late.
    check("an engine that was taken over gets 10 blocks and no more",
          ["planned" if v == "known" else v for v in said] == ["planned"] * 10 + ["refused"] * 5, said)
    check("it says loudly that it has halted", "HALTED itself" in respond("list") and
          "HALTED" in compose("logs", "respond").stdout)
    kill_and_start()
    check("a restart does not reset the count", ask(["203.0.113.146"])["203.0.113.146"]["verdict"] == "refused")
    respond("undo-all")
    respond("resume")
    check("it goes on by hand", ask(["203.0.113.147"])["203.0.113.147"]["verdict"] == "planned")
    respond("undo-all")


def kill_and_start():
    """Docker starts nothing that it still believes to be running."""
    def runs():
        return compose("ps", "-q", "--status", "running", "respond").stdout.strip() != ""

    compose("kill", "respond")
    if wait(lambda: not runs(), 60) is None:
        raise RuntimeError("tw-respond cannot be killed")
    compose("start", "respond")
    if wait(runs, 60) is None:
        raise RuntimeError("tw-respond does not start again")


def killed(rounds=30):
    """kill -9 at any moment between the request and the end of the undo."""
    bad = []
    for n in range(rounds):
        if n % 8 == 0:
            respond("resume")
        a = f"203.0.113.{150 + n}"
        p = subprocess.Popen(["docker", "compose", "-f", HERE + "/compose.yml", "exec", "-T", "taken-over",
                              "python3", "/person.py", "ask", NAME, a], env=ENV, stdout=subprocess.PIPE)
        time.sleep(random.uniform(0.1, 1.0))
        kill_and_start()
        said = json.loads(p.communicate(timeout=120)[0])
        if said.get(a, {}).get("verdict") not in ("planned", "known"):
            bad.append(f"{a}: {said}")
        if wait(lambda: sum(d["value"] == a for d in decisions()) == 1, 180) is None:
            bad.append(f"{a}: blocked {sum(d['value'] == a for d in decisions())} times")
        if n % 2:
            u = subprocess.Popen(["docker", "compose", "-f", HERE + "/compose.yml", "exec", "-T", "respond",
                                  "tw-respond", "undo", a], env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(random.uniform(0.1, 0.8))
            kill_and_start()
            u.wait(timeout=60)
            respond("undo", a, ok=False)
            if wait(lambda: not any(d["value"] == a for d in decisions()), 180) is None:
                bad.append(f"{a}: undone, but still there")
    check(f"kill -9 in {rounds} rounds: no block is lost, doubled or left after an undo", not bad, "; ".join(bad))
    left = {d["value"] for d in decisions()}
    ids = [a["request"] for a in record()]
    check("one action for each request", len(ids) == len(set(ids)))
    t = wait(lambda: decisions() == [] and enforced() == [] and all(a["phase"] == "ended" for a in record()), 600)
    check("all of them end by themselves", t is not None, f"{len(left)} were left, gone after {t} s")


def told():
    lines = log("actions") + log("requests")
    text = json.dumps(lines).lower() + compose("logs", "respond").stdout.lower()
    check("the planted name is in no log of tw-respond", NAME not in text, f"{len(lines)} lines")
    check("no control characters in the logs", not re.search(r"\\u00[01]", text))
    r = inside("engine", "sh", "-c", "cat /proc/net/dev | grep -c : ; ls /etc/hushwatch").stdout.split()
    check("the engine has no network and no key", r == ["1", "ca", "engine.toml", "password"], r)
    r = inside("attacker", "cat", "/proc/net/route").stdout.splitlines()
    check("no way out of the lab", all(x.split()[1] != "00000000" for x in r[1:]))


def main():
    os.chmod(WORK, 0o700)
    before = host()
    settings("dry-run")
    os.makedirs(WORK + "/engine")
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=lab",
       "-keyout", WORK + "/ca.key", "-out", WORK + "/engine/ca")
    open(WORK + "/engine/password", "w").write("lab")
    open(WORK + "/engine/engine.toml", "w").write(
        'state = "/data"\n[respond]\nsocket = "/respond/socket"\n[index]\nurl = "http://127.0.0.1:9200"\n'
        'user = "engine"\npassword_file = "/etc/hushwatch/password"\nca_file = "/etc/hushwatch/ca"\n'
        # The network of the lab counts as outside.
        '[[input]]\npath = "/log/opencanary.log"\nformat = "opencanary"\n')
    open(WORK + "/bouncer.yaml", "w").write(f"""mode: nftables
update_frequency: 1s
log_mode: stdout
log_level: info
api_url: http://crowdsec:8080/
api_key: {ENV["BOUNCER_KEY"]}
disable_ipv6: false
deny_action: DROP
deny_log: false
supported_decisions_types: [ban]
blacklists_ipv4: crowdsec-blacklists
blacklists_ipv6: crowdsec6-blacklists
nftables:
  ipv4: {{ enabled: true, set-only: false, table: crowdsec, chain: crowdsec-chain, priority: -10 }}
  ipv6: {{ enabled: true, set-only: false, table: crowdsec6, chain: crowdsec6-chain, priority: -10 }}
nftables_hooks: [input, forward]
prometheus: {{ enabled: false }}
""")
    for d, _, files in os.walk(WORK):
        if d != WORK:
            os.chmod(d, 0o755)
        for f in files:
            os.chmod(f"{d}/{f}", 0o644)

    compose("build", "firewall", secs=600)
    compose("up", "-d", secs=300)
    during = host()
    up = lambda: all([inside("crowdsec", "cscli", "decisions", "list", ok=False).returncode == 0,
                      "crowdsec-chain" in inside("firewall", "nft", "list", "ruleset", ok=False).stdout,
                      person("bystander", "reach"), respond("health", ok=False).returncode == 0])
    if wait(up, 180) is None:
        print(compose("logs", "--tail", "30").stdout)
        raise RuntimeError("the lab does not come up")
    check("the host has no route and no address in the lab's networks",
          not any(x in json.dumps([during["routes"], during["addresses"]]) for x in ("203.0.113", "198.51.100")))
    # Until the canary listens and the engine has found its log.
    check("everybody gets through at first", all(person(p, "reach") for p in ("attacker", "curious", "bystander")))
    wait(lambda: person("curious", "login", "first") and about(CURIOUS), 120)

    dry_run()
    restart("live", names=False)
    sign_in()
    t = wait(lambda: any("no planted account names" in x.get("why", "") for x in about(ATTACKER, "refused")))
    check("live without planted names: nothing is proven, and it says so",
          t is not None and "NO PLANTED" in compose("logs", "respond").stdout and person("attacker", "reach"))
    restart("live")
    forged()
    attack()
    never_touch()
    # From here on the time is not what is tested, and starting CrowdSec takes long.
    restart("live", first=900)
    undo(crowdsec_away())
    hangs()
    limit()
    restart("live", first=300)
    killed()
    told()
    return before


before = None
try:
    before = main()
except (Exception, KeyboardInterrupt) as e:
    check("the gate ran to its end", False, f"{type(e).__name__}: {e}")
    print(compose("logs", "--tail", "40", ok=False).stdout)
finally:
    if "--keep" in sys.argv:
        print("kept; remove it with: docker compose -p hushwatch-respond-lab down -v")
    else:
        compose("down", "-v", "--remove-orphans", ok=False)
        shutil.rmtree(WORK, ignore_errors=True)
if before and "--keep" not in sys.argv:
    after = host()
    diff = host_differs(before, after)
    check("this machine's addresses, routes and network settings are as before", not diff, diff or "")
    seen = [k for k, v in after.items() if v is None]
    print("      not readable without root, so not compared: " + ", ".join(seen))
if "--out" in sys.argv:
    text = json.dumps({"what": "lab/respond/run.py", "date": time.strftime("%Y-%m-%d", time.gmtime()),
                       "kernel": os.uname().release, "checks": results}, indent=1)
    open(sys.argv[sys.argv.index("--out") + 1], "w").write(text + "\n")
bad = [r["check"] for r in results if not r["pass"]]
print(f"{len(results) - len(bad)} of {len(results)} checks passed")
sys.exit(1 if bad or not before else 0)
