"""Kills a throwaway hushwatch-index in the middle of writes, over and over, and
fails if an alert it acknowledged is missing, stored twice or without its
template number afterwards.

usage: python3 lab/index/kill.py [ROUNDS]     (needs Docker and hushwatch/index:local)
INDEX_IMAGE names another image.
HW_CPUSET limits the processors, as in deploy/env.example.
"""
import base64, collections, http.client, json, os, random, secrets, subprocess, sys, tempfile, threading, time

NAME, PORT = "hushwatch-kill-check", 19331
WORDS = ["accepted", "failed", "closed", "opened", "reset"]
PASSWORD = secrets.token_hex(16)
HEAD = {"authorization": "Basic " + base64.b64encode(f"admin:{PASSWORD}".encode()).decode(), "content-type": "application/json"}


def docker(*a):
    return subprocess.run(["docker", *a], capture_output=True, text=True)


def ask(method, path, body=None):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=30)
    c.request(method, path, body, HEAD)
    r = c.getresponse()
    return r.status, json.loads(r.read())


def wait():
    for _ in range(600):
        try:
            if ask("GET", "/_cluster/health")[0] == 200:
                return
        except OSError:
            pass
        time.sleep(0.1)
    sys.exit("it did not start: " + docker("logs", NAME).stderr)


def writer(w, acked, lock, stop, count):
    while not stop.is_set():
        with lock:
            count[0] += 1
            ids = [f"{w}-{count[0]}-{i}" for i in range(20)]
        lines = [json.dumps({"index": {"_index": f"wazuh-alerts-k-{i % 3}", "_id": x}}) + "\n" + json.dumps({"v": x, "full_log": f"{WORDS[i % 5]} " * 20}) + "\n" for i, x in enumerate(ids)]
        try:
            s, v = ask("POST", "/_bulk", "".join(lines))
        except (OSError, http.client.HTTPException, ValueError):
            return  # killed in the middle: nothing was acknowledged
        if s == 200:
            with lock:
                acked.update(i["index"]["_id"] for i in v["items"] if i["index"]["status"] in (200, 201))


def main(rounds, folder):
    users = os.path.join(folder, "users")
    with open(users, "w") as f:
        f.write(f"admin:admin:{PASSWORD}\n")
    os.chmod(folder, 0o755)
    os.chmod(users, 0o644)
    cpus = os.environ.get("HW_CPUSET")
    r = docker("run", "-d", "--name", NAME, *(["--cpuset-cpus", cpus] if cpus else []), "--network", "host", "-v", f"{NAME}:/data",
               "-v", f"{users}:/run/users:ro", "-e", "HUSHWATCH_INDEX_DATA=/data", "-e", "HUSHWATCH_INDEX_USERS=/run/users",
               "-e", "HUSHWATCH_INDEX_PLAIN=1", "-e", f"HUSHWATCH_INDEX_LISTEN=127.0.0.1:{PORT}", os.environ.get("INDEX_IMAGE", "hushwatch/index:local"))
    if r.returncode:
        sys.exit(r.stderr)
    wait()
    acked, lock, count, bad = set(), threading.Lock(), [0], 0
    for n in range(rounds):
        stop = threading.Event()
        t = [threading.Thread(target=writer, args=(f"{n}{w}", acked, lock, stop, count)) for w in range(6)]
        [x.start() for x in t]
        time.sleep(random.uniform(1, 4))
        docker("kill", "-s", "KILL", NAME)
        stop.set()
        [x.join() for x in t]
        docker("start", NAME)
        wait()
        ask("POST", "/wazuh-alerts-k-*/_refresh")
        found = []
        _, v = ask("POST", "/wazuh-alerts-k-*/_search?scroll=1m", '{"size": 5000, "_source": false}')
        while v["hits"]["hits"]:
            found += [h["_id"] for h in v["hits"]["hits"]]
            _, v = ask("POST", "/_search/scroll", json.dumps({"scroll_id": v["_scroll_id"]}))
        missing, twice = len(acked - set(found)), len(found) - len(set(found))
        # Every alert must have its template number. The id says which word it
        # has; a kill before the first answers can leave fewer than all words.
        _, v = ask("POST", "/wazuh-alerts-k-*/_search", json.dumps({"size": 0, "aggs": {
            "t": {"terms": {"field": "@hushwatch:template"}}, "none": {"missing": {"field": "@hushwatch:template"}}}}))
        counts = sorted(b["doc_count"] for b in v["aggregations"]["t"]["buckets"])
        want = sorted(collections.Counter(int(x.rsplit("-", 1)[1]) % len(WORDS) for x in found).values())
        wrong = v["aggregations"]["none"]["doc_count"] + (counts != want)
        bad += missing + twice + wrong
        print(f"round {n + 1}: acknowledged {len(acked)}, found {len(found)}, missing {missing}, twice {twice}, wrong templates {wrong}", flush=True)
    return bad


if docker("inspect", NAME).returncode == 0:
    sys.exit(f"a container named {NAME} exists already")
try:
    with tempfile.TemporaryDirectory() as d:
        bad = main(int(sys.argv[1]) if len(sys.argv) > 1 else 6, d)
finally:
    docker("rm", "-f", NAME)
    docker("volume", "rm", NAME)
sys.exit(1 if bad else 0)
