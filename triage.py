import re
import csv
import sys
import ipaddress
from datetime import datetime
from collections import Counter, defaultdict

from sec_utils import parse_syslog_ts


# ---------------- AUTH LOG ----------------

AUTH_HEADER_RE = re.compile(
    r"^(\w{3}\s+\d{1,2} \d\d:\d\d:\d\d) (\S+) ([\w-]+)(?:\[(\d+)\])?: (.*)$"
)


def parse_auth_line(line, year=2026):
    line = line.rstrip("\r\n")
    m = AUTH_HEADER_RE.match(line)
    if not m:
        return None
    ts_str, host, process, pid, message = m.groups()
    ts = parse_syslog_ts(ts_str, year)

    event = user = ip = port = method = command = None
    invalid_user = False

    m1 = re.search(
        r"Failed password for (invalid user )?(\S+) from (\S+) port (\d+) ssh2",
        message,
    )
    if m1:
        event = "failed"
        invalid_user = bool(m1.group(1))
        user = m1.group(2)
        ip = m1.group(3)
        port = int(m1.group(4))
        method = "password"

    if event is None:
        m2 = re.search(
            r"Accepted (publickey|password) for (\S+) from (\S+) port (\d+) ssh2",
            message,
        )
        if m2:
            event = "accepted"
            method = m2.group(1)
            user = m2.group(2)
            ip = m2.group(3)
            port = int(m2.group(4))

    if event is None:
        m3 = re.search(r"^\s*(\S+)\s*:.*COMMAND=(.+)$", message)
        if m3:
            event = "sudo"
            user = m3.group(1)
            command = m3.group(2).strip()

    if event is None:
        m4 = re.search(r"new user: name=([^,]+)", message)
        if m4:
            event = "new_user"
            user = m4.group(1).strip()

    if event is None:
        return None

    return {
        "ts": ts,
        "host": host,
        "process": process,
        "event": event,
        "user": user,
        "ip": ip,
        "port": port,
        "method": method,
        "invalid_user": invalid_user,
        "command": command,
    }

def load_auth(path="data/auth.log", year=2026):
    events = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            ev = parse_auth_line(line, year)
            if ev is not None:
                events.append(ev)
    return events


# ---------------- ACCESS LOG ----------------

ACCESS_RE = re.compile(
    r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3}) (\d+|-) "([^"]*)" "([^"]*)"'
)


def parse_access_line(line):
    line = line.rstrip("\r\n")
    m = ACCESS_RE.match(line)
    if not m:
        return None
    ip, ts_str, method, path, status, size, referrer, agent = m.groups()
    ts = datetime.strptime(ts_str[:20], "%d/%b/%Y:%H:%M:%S")
    return {
        "ts": ts,
        "ip": ip,
        "method": method,
        "path": path,
        "status": int(status),
        "size": 0 if size == "-" else int(size),
        "referrer": referrer,
        "agent": agent,
    }


def load_access(path="data/access.log"):
    reqs = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            r = parse_access_line(line)
            if r is not None:
                reqs.append(r)
    return reqs


# ---------------- SUMMARIES ----------------

def auth_summary(events):
    failed = sum(1 for e in events if e["event"] == "failed")
    accepted = sum(1 for e in events if e["event"] == "accepted")
    invalid_user = sum(
        1 for e in events if e["event"] == "failed" and e["invalid_user"]
    )
    fail_ips = Counter(e["ip"] for e in events if e["event"] == "failed" and e["ip"])
    top = sorted(fail_ips.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
    return {
        "failed": failed,
        "accepted": accepted,
        "invalid_user": invalid_user,
        "failed_ips": len(fail_ips),
        "top_failed_ips": top,
    }


def compromised_logins(events, min_failures=5):
    office = ipaddress.ip_network("10.20.0.0/16")
    fails = Counter()
    results = []
    for e in sorted(events, key=lambda x: x["ts"]):
        ip = e["ip"]
        if not ip:
            continue
        if ipaddress.ip_address(ip) in office:
            continue
        if e["event"] == "failed":
            fails[ip] += 1
        elif e["event"] == "accepted" and e["method"] == "password":
            if fails[ip] >= min_failures:
                results.append(
                    {
                        "ts": e["ts"],
                        "ip": ip,
                        "user": e["user"],
                        "failures_before": fails[ip],
                    }
                )
    return results


def web_summary(requests):
    status_counts = Counter(r["status"] for r in requests)
    ip404 = Counter(r["ip"] for r in requests if r["status"] == 404)
    top404 = sorted(ip404.items(), key=lambda kv: (-kv[1], kv[0]))[:3]
    return {
        "requests": len(requests),
        "unique_ips": len({r["ip"] for r in requests}),
        "status_counts": dict(sorted(status_counts.items())),
        "client_errors": sum(1 for r in requests if 400 <= r["status"] <= 499),
        "server_errors": sum(1 for r in requests if r["status"] >= 500),
        "top_404_ips": top404,
    }


# ---------------- TIMELINE ----------------

def incident_timeline(auth_events, web_requests, ips):
    ips = set(ips)
    raw = []

    for e in auth_events:
        if e["ip"] in ips or e["event"] in ("sudo", "new_user"):
            raw.append(
                {
                    "time": e["ts"],
                    "source": "auth",
                    "ip": e["ip"] or "-",
                    "activity": e["event"],
                    "detail": e["command"] if e["event"] == "sudo" else e["user"],
                }
            )

    for r in web_requests:
        if r["ip"] in ips:
            raw.append(
                {
                    "time": r["ts"],
                    "source": "web",
                    "ip": r["ip"],
                    "activity": f"{r['method']} {r['status']}",
                    "detail": r["path"],
                }
            )

    raw.sort(key=lambda x: (x["time"], 0 if x["source"] == "auth" else 1))

    rows = []
    for item in raw:
        if (
            rows
            and rows[-1]["source"] == item["source"]
            and rows[-1]["ip"] == item["ip"]
            and rows[-1]["activity"] == item["activity"]
        ):
            rows[-1]["last"] = item["time"]
            rows[-1]["count"] += 1
        else:
            rows.append(
                {
                    "first": item["time"],
                    "last": item["time"],
                    "source": item["source"],
                    "ip": item["ip"],
                    "activity": item["activity"],
                    "count": 1,
                    "detail": item["detail"],
                }
            )
    return rows


def write_timeline(rows, path="out/timeline.csv"):
    import os

    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["first", "last", "source", "ip", "activity", "count", "detail"])
        for r in rows:
            w.writerow(
                [
                    r["first"].strftime("%Y-%m-%d %H:%M:%S"),
                    r["last"].strftime("%Y-%m-%d %H:%M:%S"),
                    r["source"],
                    r["ip"],
                    r["activity"],
                    r["count"],
                    r["detail"],
                ]
            )
    return path


def main(argv=None):
    auth = load_auth()
    web = load_access()
    s = auth_summary(auth)
    comp = compromised_logins(auth)
    ws = web_summary(web)

    print(
        f"Auth events: {len(auth)} (failed {s['failed']}, accepted {s['accepted']}, invalid-user tries {s['invalid_user']})"
    )
    print(
        "Top failed IPs: "
        + ", ".join(f"{ip} ({c})" for ip, c in s["top_failed_ips"])
    )
    for c in comp:
        print(
            f"Compromised: {c['user']} from {c['ip']} at {c['ts'].strftime('%Y-%m-%d %H:%M:%S')} (after {c['failures_before']} failures)"
        )
    print(
        f"Web requests: {ws['requests']} from {ws['unique_ips']} IPs; 4xx {ws['client_errors']}, 5xx {ws['server_errors']}"
    )
    if ws["top_404_ips"]:
        ip, c = ws["top_404_ips"][0]
        print(f"Top 404 IP: {ip} ({c})")
    rows = incident_timeline(auth, web, ["203.0.113.45", "203.0.113.77"])
    write_timeline(rows)
    print(f"Timeline: {len(rows)} rows saved to out/timeline.csv")
    return 0


if __name__ == "__main__":
    sys.exit(main())