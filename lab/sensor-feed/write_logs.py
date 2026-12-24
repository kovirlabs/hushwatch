"""Writes generated logs the way Zeek and Suricata do, with files that change
every few seconds instead of every hour. Goes on where an earlier run was
killed, with a new file, as the tools do. usage: write_logs.py SECONDS"""

import json, os, sys, time

LOGS = "/home/sensor/hushwatch/logs"
HOUR = 4.0
NAMES = {"conn": 1, "dns": 5, "dhcp": 40, "stats": 60}  # one line in so many


def line(name, n, now):
    end = {"id.orig_h": f"192.0.2.{n % 200 + 1}", "id.orig_p": 40000, "id.resp_h": "203.0.113.5",
           "id.resp_p": 443, "uid": f"C{n}"}
    return {
        "conn": {"ts": now, **end, "proto": "tcp", "history": "ShADadFf", "duration": 0.1,
                 "vlan": 20, "orig_l2_addr": "02:00:00:00:00:0a", "resp_l2_addr": "02:00:00:00:00:01"},
        "dns": {"ts": now, **end, "proto": "udp", "query": f"host{n}.example"},
        "dhcp": {"ts": now, "uids": [f"C{n}"], "mac": "02:00:00:00:00:0a", "assigned_addr": "192.0.2.10",
                 "host_name": "lamp", "msg_types": ["REQUEST", "ACK"]},
        "stats": {"ts": now, "peer": "zeek", "pkts_proc": n, "pkts_dropped": 0, "n": n},
    }[name]


def main():
    stop = time.time() + float(sys.argv[1])
    zeek, eve = LOGS + "/zeek/", LOGS + "/suricata/"
    stamp = lambda t: time.strftime("%Y-%m-%d-%H-%M-%S", time.gmtime(t))
    for name in NAMES:
        # What a killed Zeek left behind is renamed at the next start.
        old = f"{zeek}{name}.log"
        if os.path.exists(old):
            os.rename(old, f"{zeek}{name}.{stamp(os.path.getmtime(old))}.log")
    n = int(time.time() * 1000)
    opened, files = 0, {}
    while time.time() < stop:
        now = time.time()
        if now - opened > HOUR:
            for name, f in files.items():
                f.close()
                if name != "eve":
                    os.rename(f"{zeek}{name}.log", f"{zeek}{name}.{stamp(opened)}.log")
            opened, files = now, {}
        for _ in range(20):
            n += 1
            for name, every in NAMES.items():
                if n % every == 0:
                    # Zeek makes a file when there is something to write.
                    if name not in files:
                        files[name] = open(f"{zeek}{name}.log", "a")
                    files[name].write(json.dumps(line(name, n, now)) + "\n")
            t = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now)) + ".000000+0000"
            v = {"timestamp": t, "event_type": "stats", "stats": {"capture": {"kernel_packets": n, "kernel_drops": 0}}}
            if n % 50:
                v = {"timestamp": t, "event_type": "tls", "flow_id": n, "src_ip": "192.0.2.9", "src_port": 40001,
                     "dest_ip": "203.0.113.5", "dest_port": 443, "proto": "TCP", "vlan": [20],
                     "tls": {"sni": f"host{n}.example"}}
            if "eve" not in files:
                files["eve"] = open(f"{eve}eve-{stamp(opened)}.json", "a")
            files["eve"].write(json.dumps(v) + "\n")
        # Python writes in blocks that end anywhere in a line, as the tools do.
        if n % 100 < 20:
            for f in files.values():
                f.flush()
        time.sleep(0.02)
    for f in files.values():
        f.close()


main()
