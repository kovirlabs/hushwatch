"""Tests when start.sh makes a new manager. Works on a copy in a temporary
folder; `docker` is a stand-in that starts nothing. The real compose is only asked
for the hash of the manager's settings, by which it decides whether to make a new
container.

usage: python3 deploy/test_start.py      (needs Docker compose and openssl)
"""
import json, os, shutil, subprocess, sys, tempfile
from pathlib import Path

DEPLOY = Path(__file__).resolve().parent
# start.sh is read into a shell in which `docker` is this function.
STAND_IN = 'docker() { "$HW_PYTHON" "$HW_STAND_IN" "$@"; }; . ./start.sh'
failed = []
IMAGE = """<decoder name="cisco-ftd"><prematch type="pcre2">[^%]*%FTD-[0-7]</prematch></decoder>
<decoder name="one">
  <regex type="pcre2">([^%]+)?%(FTD)-([0-7]) from (\\S+)/(\\S+) x</regex>
</decoder>"""


def check(what, good, more=""):
    print(("pass  " if good else "FAIL  ") + what + (f"  ({more})" if more else ""), flush=True)
    if not good:
        failed.append(what)


def stand_in(args):
    """Does what compose does with the manager, on paper."""
    state = Path(os.environ["HW_STATE"])
    s = json.loads(state.read_text())
    if args[0] == "run":
        # The decoder in the image. Not Wazuh's own text, which is not in this repo.
        print(s["image"])
        return 0
    s["args"] = args
    assert args[0] == "compose" and "up" in args, args
    if s["fail"] == "before":
        return 1
    run = subprocess.run(["docker", "compose", "config", "--hash", "manager"], capture_output=True, text=True)
    if run.returncode:
        sys.exit(run.stderr)
    now = run.stdout.split()[1]
    if s["manager"] != now or "--force-recreate" in args:
        s["manager"], s["made"] = now, s["made"] + 1
        # What it has read, as the real one does when it starts.
        s["read"] = everything(Path.cwd())
    state.write_text(json.dumps(s))
    return 1 if s["fail"] == "after" else 0


def everything(deploy):
    files = [deploy / "local/ossec.conf", deploy / "local/cisco_ftd.xml", *sorted((deploy / "manager").glob("*/*.xml")),
             *sorted((deploy.parent / "third_party").glob("*/*.xml"))]
    return "\0".join(f.read_text() for f in files)


def main():
    with tempfile.TemporaryDirectory(prefix="hw-start-test-") as tmp:
        root, state = Path(tmp), Path(tmp) / "state.json"
        deploy = root / "deploy"
        shutil.copytree(DEPLOY / "manager", deploy / "manager")
        for f in ("start.sh", "compose.yml"):
            shutil.copy(DEPLOY / f, deploy / f)
        for f in ("wazuh-unifi-decoder/ubiquiti_decoders.xml", "wazuh-unifi-rules/ubiquiti_rules.xml"):
            (root / "third_party" / f).parent.mkdir(parents=True)
            shutil.copy(DEPLOY.parent / "third_party" / f, root / "third_party" / f)
        env = (DEPLOY / "env.example").read_text()
        extra = "\nHW_LISTEN_IP=192.0.2.1\nHW_SYSLOG_SENDERS=192.0.2.2\n"
        (deploy / ".env").write_text(env + extra)
        state.write_text(json.dumps({"fail": "", "manager": "", "made": 0, "read": "",
                                     "image": IMAGE}))

        def start(fail=""):
            """The number of managers made, and whether start.sh was content."""
            s = json.loads(state.read_text())
            state.write_text(json.dumps({**s, "fail": fail}))
            r = subprocess.run(["sh", "-c", STAND_IN, "./start.sh"], cwd=deploy, capture_output=True, text=True,
                               env={**os.environ, "HW_STATE": str(state), "HW_PYTHON": sys.executable,
                                    "HW_STAND_IN": str(Path(__file__).resolve())})
            now = json.loads(state.read_text())
            if r.returncode and not fail:
                print(r.stdout + r.stderr)
            return now["made"] - s["made"], r.returncode == 0, now["read"] == everything(deploy)

        def change(name, text="\n<!-- changed -->\n"):
            with open(root / name, "a") as f:
                f.write(text)

        def expect(what, got, want):
            check(what, got == want, "" if got == want else f"made, content, current: {got}, not {want}")

        expect("the first start makes one", start(), (1, True, True))
        expect("without a change it stays", start(), (0, True, True))
        # Before this, the checksum was not there, and neither were our own files.
        lists = lambda: "lists" in json.loads(state.read_text())["args"]
        check("nobody fetches lists", not lists())
        for word, runs in [("no", False), ("yes", True), ("", False)]:
            change("deploy/.env", f"\nHW_LISTS={word}\n")
            expect(f"HW_LISTS={word}", (*start(), lists()), (0, True, True, runs))
        change("deploy/.env", "\nHW_LISTS=maybe\n")
        check("HW_LISTS=maybe is refused", start("refused")[:2] == (0, False))
        change("deploy/.env", "\nHW_LISTS=\n")
        s = json.loads(state.read_text())
        state.write_text(json.dumps({**s, "manager": "made by an older version", "read": "old"}))
        expect("the first update makes one, not two", start(), (1, True, True))
        for what, name, text in [
            ("a setting", "deploy/.env", "\nHW_KEEP_DAYS=15\n"),
            ("a decoder", "deploy/manager/decoders/hushwatch_decoders.xml", None),
            ("a rule", "deploy/manager/rules/hushwatch_rules.xml", None),
            ("a decoder of the submodule", "third_party/wazuh-unifi-decoder/ubiquiti_decoders.xml", None),
            ("a rule of the submodule", "third_party/wazuh-unifi-rules/ubiquiti_rules.xml", None),
        ]:
            add = {"text": text} if text else {}
            change(name, **add)
            expect(f"{what} has changed", start(), (1, True, True))
            expect(f"{what}: and then it stays", start(), (0, True, True))
            change(name, **({"text": "\nHW_KEEP_DAYS=16\n"} if text else {}))
            expect(f"{what} has changed, and it fails before the manager", start("before"), (0, False, False))
            expect(f"{what}: it fails again", start("before"), (0, False, False))
            expect(f"{what}: the next one makes up for it", start(), (1, True, True))
        def image(text):
            state.write_text(json.dumps({**json.loads(state.read_text()), "image": text}))

        image(IMAGE + "\n<!-- newer -->")
        expect("the decoder in the image has changed", start(), (1, True, True))
        before = (deploy / "local/cisco_ftd.xml").read_text()
        check("it is the corrected one", "newer" in before and "(?>" in before and ">[^%]*%" not in before)
        for what, text in [("one that cannot be corrected", IMAGE.replace("%FTD", "%XYZ")), ("no decoder", "")]:
            image(text)
            expect(f"{what} in the image: start.sh stops", start("stops"), (0, False, True))
            check(f"{what}: the last one stays", (deploy / "local/cisco_ftd.xml").read_text() == before)
        image(IMAGE + "\n<!-- newer -->")
        expect("and then all is as before", start(), (0, True, True))
        change("deploy/manager/rules/hushwatch_rules.xml")
        expect("it fails after the manager was made", start("after"), (1, False, True))
        expect("which is not made twice", start(), (0, True, True))
    print(f"FAILED: {len(failed)}" if failed else "all passed")
    return bool(failed)


if __name__ == "__main__":
    sys.exit(stand_in(sys.argv[1:]) if len(sys.argv) > 1 else main())
