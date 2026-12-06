"""mitmproxy addon: one JSON line per request that passes the lab proxy.

Records only what tidx needs to know: the client's source address (mapped
to a service name by summarise.py), the user agent (truncated), method,
path, query parameter names (never values), response status, and the
shape of the body: index names on the action lines of _bulk and the
header lines of _msearch, top-level keys, query clause types and
aggregation types of JSON bodies. Documents, headers and credentials are
never written.

Used by lab/capture only, against a throwaway lab Wazuh stack.
"""

import json
import os
import time

from mitmproxy import http

OUT = os.environ.get("CAPTURE_OUT", "/out/requests.jsonl")
_out = open(OUT, "a", buffering=1, encoding="utf-8")

_BULK_ACTIONS = ("index", "create", "update", "delete")


def _bulk_targets(text: str) -> list:
    """Action and index of every action line. _bulk alternates action and
    document lines, except that delete has no document line."""
    out = []
    lines = [ln for ln in text.split("\n") if ln.strip()]
    i = 0
    while i < len(lines):
        try:
            head = json.loads(lines[i])
        except ValueError:
            out.append({"unparsed": True})
            i += 1
            continue
        action = next((a for a in _BULK_ACTIONS if a in head), None)
        meta = (head.get(action) or {}) if action else {}
        out.append({"action": action, "index": meta.get("_index")})
        i += 1 if action == "delete" else 2
    return out


def _msearch_targets(text: str) -> list:
    """Index names on the header lines of an _msearch body (every other line)."""
    out = []
    lines = [ln for ln in text.split("\n") if ln.strip()]
    for i in range(0, len(lines), 2):
        try:
            head = json.loads(lines[i])
        except ValueError:
            out.append({"unparsed": True})
            continue
        out.append({"index": head.get("index")})
    return out


def _agg_types(aggs: dict) -> set:
    found = set()
    for _name, spec in aggs.items():
        if not isinstance(spec, dict):
            continue
        for k, v in spec.items():
            if k in ("aggs", "aggregations") and isinstance(v, dict):
                found |= _agg_types(v)
            elif k != "meta":
                found.add(k)
    return found


def _query_types(q, depth=0) -> set:
    found = set()
    if depth > 12:
        return found
    if isinstance(q, dict):
        for k, v in q.items():
            if k in ("must", "filter", "should", "must_not"):
                items = v if isinstance(v, list) else [v]
                for item in items:
                    found |= _query_types(item, depth + 1)
            elif k == "bool":
                found.add("bool")
                found |= _query_types(v, depth + 1)
            elif k in ("minimum_should_match", "boost"):
                continue
            else:
                found.add(k)
    elif isinstance(q, list):
        for item in q:
            found |= _query_types(item, depth + 1)
    return found


def _body_shape(flow: http.HTTPFlow) -> dict:
    req = flow.request
    path = req.path.split("?", 1)[0]
    shape = {}
    try:
        text = req.get_text(strict=False) or ""
    except ValueError:
        text = ""
    if not text:
        return shape
    if path.endswith("/_bulk"):
        shape["bulk"] = _bulk_targets(text)
    elif path.endswith("/_msearch"):
        shape["msearch"] = _msearch_targets(text)
    else:
        try:
            body = json.loads(text)
        except ValueError:
            shape["body"] = "non-json"
            return shape
        if isinstance(body, dict):
            shape["body_keys"] = sorted(body.keys())
            aggs = body.get("aggs") or body.get("aggregations")
            if isinstance(aggs, dict):
                shape["agg_types"] = sorted(_agg_types(aggs))
            q = body.get("query")
            if isinstance(q, dict):
                shape["query_types"] = sorted(_query_types(q))
    return shape


def _write(flow: http.HTTPFlow, status) -> None:
    req = flow.request
    path = req.path.split("?", 1)[0]
    peer = flow.client_conn.peername
    rec = {
        "t": round(time.time(), 3),
        "client": peer[0] if peer else None,
        "ua": (req.headers.get("user-agent") or "")[:80],
        "method": req.method,
        "path": path,
        "query_keys": sorted(req.query.keys()),
        "status": status,
    }
    rec.update(_body_shape(flow))
    _out.write(json.dumps(rec, sort_keys=True) + "\n")


def response(flow: http.HTTPFlow) -> None:
    _write(flow, flow.response.status_code if flow.response else None)


def error(flow: http.HTTPFlow) -> None:
    _write(flow, "error")
