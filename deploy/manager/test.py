"""Tests the manager's own decoders and rules (deploy/manager) and those of the
submodules together, in a throwaway Wazuh manager with the settings that start.sh
would write. It has no network and is removed at the end.

usage: python3 deploy/manager/test.py [--name NAME] [--keep] [--quick] [--alerts FILE]
--quick   leaves out the tests that the decoder's repo brings along
--alerts  writes what the manager stored of some of the lines, sent to it over UDP
"""
import argparse, json, re, shlex, subprocess, sys, tempfile, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
UNIFI = ROOT / "third_party" / "wazuh-unifi-decoder"
# Seconds until a manager has to answer.
READY = 300
failed = []


def check(what, good, more=""):
    print(("pass  " if good else "FAIL  ") + what + (f"  ({more})" if more else ""), flush=True)
    if not good:
        failed.append(what)


def compose():
    """The image and the decoders and rules, as the prototype mounts them."""
    text = (ROOT / "deploy" / "compose.yml").read_text()
    image = re.search(r"image: (wazuh/wazuh-manager:\S+)", text)[1]
    mounts = re.findall(r"- (\S+):(/wazuh-config-mount/etc/(?:decoders|rules)/\S+):ro", text)
    return image, [((ROOT / "deploy" / a).resolve(), b) for a, b in mounts]


def settings():
    text = (HERE / "ossec.conf.in").read_text()
    text = text.replace("@SENDERS@", "    <allowed-ips>127.0.0.1</allowed-ips>")
    # The default of env.example.
    return text.replace("@KEEP_DAYS@", "14").replace("@ALERT_LEVEL@", "3")


def docker(*a, data=None, ok=True):
    r = subprocess.run(["docker", *a], input=data, capture_output=True, text=True)
    if ok and r.returncode:
        raise RuntimeError(f"docker {' '.join(a)}\n{r.stdout}\n{r.stderr}")
    return r.stdout


def start(name, work):
    image, mounts = compose()
    conf = work / "ossec.conf"
    conf.write_text(settings())
    conf.chmod(0o644)
    work.chmod(0o755)
    args = ["-v", f"{conf}:/wazuh-config-mount/etc/ossec.conf:ro"]
    for a, b in mounts:
        args += ["-v", f"{a}:{b}:ro"]
    docker("run", "-d", "--name", name, "--hostname", "wazuh.manager", "--network", "none",
           "--memory", "2500m", *args, image)
    until = time.monotonic() + READY
    waiting = "analysisd and remoted do not run"
    while time.monotonic() < until:
        status = docker("exec", name, "/var/ossec/bin/wazuh-control", "status", ok=False)
        if all(f"wazuh-{p} is running" in status for p in ("analysisd", "remoted")):
            # It runs a while before it answers.
            waiting = "wazuh-logtest gives no answer"
            if logtest(name, ["Dec 26 09:12:00 server test: ready"]):
                return
        time.sleep(3)
    raise RuntimeError(f"the manager was not ready after {READY} s: {waiting}\n"
                       + docker("logs", "--tail", "30", name, ok=False))


def samples():
    out, expect = [], None
    for line in (HERE / "test-firewall.log").read_text().splitlines():
        if line.startswith("# expect:"):
            expect = dict(kv.split("=", 1) for kv in shlex.split(line[len("# expect:"):]))
        elif line and not line.startswith("#"):
            out.append((line, expect))
            expect = None
    return out


def logtest(name, lines):
    r = subprocess.run(["docker", "exec", "-i", name, "/var/ossec/bin/wazuh-logtest"], text=True,
                       input="\n".join(lines) + "\n", stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = []
    for block in r.stdout.split("**Phase 1:")[1:]:
        _, _, rest = block.partition("**Phase 2:")
        fields, _, rule = rest.partition("**Phase 3:")
        got = dict(re.findall(r"^\t([^:\n]+): '(.*)'$", fields, re.M))
        got["decoder"] = got.pop("name", "none")
        rule = dict(re.findall(r"^\t([^:\n]+): '(.*)'$", rule, re.M))
        out.append({**got, "rule": rule.get("id", "none"), "level": rule.get("level", ""),
                    "description": rule.get("description", "")})
    return out


def judge(expect, got):
    wrong = []
    for k, want in expect.items():
        if k == "stored":
            continue
        have = got.get(k, "")
        if (have == want[1:]) if want.startswith("!") else (have != want):
            wrong.append(f"{k} is {have!r}, not {want!r}")
    return wrong


# Loaded after ours, as a decoder that is added later would be.
LATER = """<decoder name="later-kernel">
  <parent>kernel</parent>
  <prematch type="pcre2">^(?:\\[\\S+\\] ?)?later: </prematch>
  <regex type="pcre2">later: (\\w+)</regex>
  <order>later_field</order>
</decoder>
"""


def later_decoder(name):
    """What a kernel decoder that is loaded after ours still gets to see."""
    path = "/var/ossec/etc/decoders/zz_later_decoders.xml"
    docker("exec", "-i", name, "sh", "-c", f"cat > {path} && chmod 644 {path}", data=LATER)
    starts = ["", "[x] ", "[LAN_LAN-A-1] ", "[LAN_LAN-A-1]", "[WAN_LOCAL-default-D]", "[LAN-1] "]
    got = logtest(name, [f"Dec 26 09:14:00 GW-Name kernel: {s}later: word" for s in starts])
    docker("exec", name, "rm", path)
    return [s for s, g in zip(starts, got) if g.get("later_field") != "word" or "unifi_firewall_rule" in g]


def over_udp(name, lines):
    """What the manager stores of lines that come as they do from the gateway."""
    code = ("import socket,sys,time\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
            "for l in sys.stdin.read().splitlines():\n"
            " s.sendto(b'<13>'+l.encode(),('127.0.0.1',514)); time.sleep(0.01)\n")
    docker("exec", "-i", name, "/var/ossec/framework/python/bin/python3", "-c", code, data="\n".join(lines))
    time.sleep(5)
    text = docker("exec", name, "cat", "/var/ossec/logs/alerts/alerts.json")
    return [a for a in map(json.loads, text.splitlines()) if a.get("location") == "127.0.0.1"]


def cost_of_long_lines(name, count=3):
    """Seconds of processor time that the manager needs for a few very long lines, and how
    many of them it took in. Its threads work side by side, so a clock would show less."""
    # Nearly as much as one UDP packet holds. The end matters: a line without these two
    # characters is passed over at once.
    line = "Dec 26 09:15:00 GW-Name " + "x" * 65000 + "%-"
    code = ("import socket,sys,time\nline=sys.stdin.read().encode()\n"
            "def cpu():\n"
            " f=open('/proc/'+sys.argv[2]+'/stat').read().rsplit(')',1)[1].split()\n"
            " return (int(f[11])+int(f[12]))/100\n"
            "def events():\n"
            " for l in open('/var/ossec/var/run/wazuh-analysisd.state'):\n"
            "  if l.startswith('events_processed='):\n"
            "   return int(l.split('=')[1].strip().strip(chr(39)))\n"
            "time.sleep(6)\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\nbefore=cpu(); e=events()\n"
            "for _ in range(int(sys.argv[1])):\n s.sendto(b'<13>'+line,('127.0.0.1',514)); time.sleep(0.1)\n"
            "last=-1\nend=time.monotonic()+90\n"
            "while time.monotonic()<end:\n"
            " time.sleep(6)\n"
            " if cpu()-last<0.3: break\n"
            " last=cpu()\n"
            "print(cpu()-before, events()-e)\n")
    pid = docker("exec", name, "sh", "-c", "ls /var/ossec/var/run/wazuh-analysisd-*.pid")
    pid = re.search(r"-(\d+)\.pid", pid)[1]
    said = docker("exec", "-i", name, "/var/ossec/framework/python/bin/python3", "-c", code, str(count), pid, data=line)
    seconds, events = said.split()
    return float(seconds), int(events)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--name", default="hw-fw-test-manager")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--alerts", type=Path)
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="hw-fw-test-") as work:
        try:
            start(args.name, Path(work))
            log = docker("exec", args.name, "cat", "/var/ossec/logs/ossec.log")
            bad = re.findall(r".*analysisd.*(?:ERROR|CRITICAL|WARNING).*", log)
            check("the manager takes all decoders and rules", not bad, "; ".join(bad[:3]))
            all = samples()
            got = logtest(args.name, [l for l, _ in all])
            check("an answer for each line", len(got) == len(all), f"{len(got)} for {len(all)}")
            for (line, expect), g in zip(all, got):
                wrong = judge(expect, g)
                check(line[16:80], not wrong, "; ".join(wrong))
            hidden = later_decoder(args.name)
            check("a kernel decoder loaded later is not hidden by ours", not hidden, f"hidden behind {hidden}" if hidden else "")
            stored = over_udp(args.name, [l for l, _ in all])
            rules = sorted(a["rule"]["id"] for a in stored if a["rule"]["id"].startswith("1006"))
            want = sorted(e["rule"] for _, e in all if e["rule"].startswith("1006") and e.get("stored") != "no")
            check("over UDP each entry is stored once, at the default HW_ALERT_LEVEL", rules == want,
                  f"{len(rules)} of {len(want)}")
            # Stock rules raise the alarm when one source is dropped 18 times in 45 seconds.
            for rule in ("100623", "100626"):
                drops = [l for l, e in all if e["rule"] == rule][0]
                before = len(over_udp(args.name, []))
                more = [a["rule"]["id"] for a in over_udp(args.name, [drops] * 200)[before:]]
                check(f"a burst of {rule} makes no alert of a higher level", more == [rule] * 200,
                      f"{len(more)} alerts, rules {sorted(set(more))}")
            # Wazuh's decoder for Cisco FTD firewalls needs seconds for each such line.
            count = 3
            seconds, taken = cost_of_long_lines(args.name, count)
            check("very long lines do not hold the manager up", taken >= count and seconds < 1.5,
                  f"{seconds:.1f} s of processor time for {taken} of {count} lines")
            if args.alerts:
                keep = [a for a in stored if a["rule"]["id"].startswith("1006")]
                args.alerts.write_text("".join(json.dumps(a, separators=(",", ":")) + "\n" for a in keep))
            if not args.quick:
                for script in (["test.py", "--no-reload"], ["test_names.py"]):
                    r = subprocess.run([sys.executable, "-B", str(UNIFI / script[0]), *script[1:],
                                        "--container", args.name], capture_output=True, text=True)
                    said = (r.stdout + r.stderr).strip().splitlines()
                    check(f"the decoder's own {script[0]}", r.returncode == 0, " / ".join(said[-3:]))
        finally:
            if not args.keep:
                docker("rm", "-f", "-v", args.name, ok=False)
    print("FAILED: " + str(len(failed)) if failed else "all passed")
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main())
