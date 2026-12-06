"""Turns lab/out/requests.jsonl (from log_requests.py) into a sanitised
endpoint table: client service, method, path with variable parts replaced
by placeholders, statuses, counts, query parameter names, body shapes.

Run inside any Python 3 container:
  python3 summarise.py requests.jsonl clients.txt > endpoints.md
clients.txt maps source addresses to lab service names ("<ip> <name>").
"""

import collections
import json
import re
import sys

reqs, clients_file = sys.argv[1], sys.argv[2]
names = {}
for line in open(clients_file, encoding="utf-8"):
    ip, _, name = line.strip().partition(" ")
    if ip:
        names[ip] = name

DATE = re.compile(r"\d{4}\.\d{2}\.\d{2}")
HEXID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def norm_index(name):
    if name is None:
        return None
    return DATE.sub("<date>", name)


def norm_path(path):
    parts = path.split("/")
    out = []
    prev = None
    for p in parts:
        if prev in ("_doc", "_update", "_create", "_source") and p:
            p = "{id}"
        elif prev == "_scroll" and p:
            p = "{scroll_id}"
        elif prev == "_tasks" and p:
            p = "{task_id}"
        elif HEXID.match(p) or (prev and prev.startswith("_") and re.fullmatch(r"[A-Za-z0-9_\-:.%]{20,}", p)):
            p = "{id}"
        else:
            p = DATE.sub("<date>", p)
            p = re.sub(r"%3A|:", ":", p)
        out.append(p)
        prev = p
    return "/".join(out)


def client_name(rec):
    n = names.get(rec.get("client"), rec.get("client"))
    ua = rec.get("ua", "")
    if n == "manager":
        # Filebeat (Go) sends "Go-http-client"; the indexer connector sends none.
        n = "manager/filebeat" if ua.startswith("Go-http-client") else "manager/indexer-connector"
    return n


rows = collections.OrderedDict()
for line in open(reqs, encoding="utf-8"):
    r = json.loads(line)
    key = (client_name(r), r["method"], norm_path(r["path"]))
    row = rows.setdefault(key, {"n": 0, "status": collections.Counter(), "q": set(),
                                "shape": set(), "targets": set()})
    row["n"] += 1
    row["status"][str(r["status"])] += 1
    row["q"].update(r.get("query_keys", []))
    for k in ("agg_types", "query_types"):
        for v in r.get(k, []):
            row["shape"].add(f"{k[:-6]}:{v}")
    if "body_keys" in r:
        row["shape"].add("keys:" + ",".join(r["body_keys"]))
    for t in r.get("bulk", []):
        row["targets"].add(f"{t.get('action')}->{norm_index(t.get('index'))}")
    for t in r.get("msearch", []):
        idx = t.get("index")
        if isinstance(idx, list):
            idx = ",".join(idx)
        row["targets"].add(f"search->{norm_index(idx)}")

print("| client | method | path | count | statuses | query params | body shape | bulk/msearch targets |")
print("| --- | --- | --- | --- | --- | --- | --- | --- |")
for (c, m, p), row in sorted(rows.items()):
    st = " ".join(f"{k}x{v}" for k, v in sorted(row["status"].items()))
    print(f"| {c} | {m} | `{p}` | {row['n']} | {st} | {' '.join(sorted(row['q']))} | "
          f"{'; '.join(sorted(row['shape']))} | {'; '.join(sorted(row['targets']))} |")
