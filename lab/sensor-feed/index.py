"""A stand-in for the index: says yes, and keeps the detections."""

import http.server, json


class Index(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        bulk = "_bulk" in self.path
        lines = [json.loads(x) for x in body.splitlines() if x.strip()] if bulk else []
        items = []
        i = 0
        while i < len(lines):
            op, about = next(iter(lines[i].items()))
            items.append({op: {"status": 201, "_id": about.get("_id")}})
            if op != "delete":
                doc = lines[i + 1]
                if "rule" in doc:
                    print("FOUND", json.dumps([about.get("_id"), doc["rule"], doc["entity"]]), flush=True)
                i += 1
            i += 1
        out = json.dumps({"errors": False, "items": items}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_PUT = do_POST

    def log_message(self, *a):
        pass


http.server.ThreadingHTTPServer(("0.0.0.0", 9200), Index).serve_forever()
