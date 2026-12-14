import re
from urllib.parse import unquote
from collections import defaultdict

from triage import load_auth, load_access, compromised_logins

RULES = {
    "SSH_BRUTE_FORCE": ("T1110.001", "high"),
    "SSH_PASSWORD_SPRAY": ("T1110.003", "medium"),
    "LOGIN_AFTER_BRUTE_FORCE": ("T1078", "critical"),
    "NEW_LOCAL_ACCOUNT": ("T1136.001", "high"),
    "WEB_CREDENTIAL_STUFFING": ("T1110.004", "high"),
    "WEB_ATTACK_PATTERN": ("T1190", "high"),
}

WEB_PATTERNS = [
    "../", "/etc/passwd", " or '1' = '1", "union select", "<script",
    "../", "/.git/", "/wp-admin", "/wp-login", "/backup/",
]


def max_in_window(times, minutes):
    if not times:
        return 0
    ts = sorted(times)
    best = 1
    start = 0
    for end in range(len(ts)):
        while (ts[end] - ts[start]).total_seconds() > minutes * 60:
            start += 1
        best = max(best, end - start + 1)
    return best


def _alert(rule, ip, user, first, last, count):
    technique, severity = RULES[rule]
    return {
        "rule": rule,
        "technique": technique,
        "severity": severity,
        "ip": ip,
        "user": user,
        "first": first,
        "last": last,
        "count": count,
    }


def detect_bruteforce(events, threshold=10, minutes=5):
    by_ip = defaultdict(list)
    for e in events:
        if e["event"] == "failed" and e["ip"]:
            by_ip[e["ip"]].append(e["ts"])
    alerts = []
    for ip in sorted(by_ip):
        ts = by_ip[ip]
        if max_in_window(ts, minutes) >= threshold:
            alerts.append(_alert("SSH_BRUTE_FORCE", ip, None, min(ts), max(ts), len(ts)))
    return alerts


def detect_password_spray(events, min_users=10, minutes=60):
    by_ip = defaultdict(list)
    for e in events:
        if e["event"] == "failed" and e["ip"] and e["user"]:
            by_ip[e["ip"]].append((e["ts"], e["user"]))
    alerts = []
    for ip in sorted(by_ip):
        pairs = sorted(by_ip[ip], key=lambda x: x[0])
        total_users = len({u for _, u in pairs})
        hit = False
        for i in range(len(pairs)):
            window_users = set()
            for j in range(i, len(pairs)):
                if (pairs[j][0] - pairs[i][0]).total_seconds() > minutes * 60:
                    break
                window_users.add(pairs[j][1])
            if len(window_users) >= min_users:
                hit = True
                break
        if hit:
            ts = [t for t, _ in pairs]
            alerts.append(_alert("SSH_PASSWORD_SPRAY", ip, None, min(ts), max(ts), total_users))
    return alerts


def detect_login_after_bruteforce(events, min_failures=5):
    alerts = []
    for c in compromised_logins(events, min_failures=min_failures):
        alerts.append(
            _alert("LOGIN_AFTER_BRUTE_FORCE", c["ip"], c["user"], c["ts"], c["ts"], c["failures_before"])
        )
    return alerts


def detect_new_local_account(events):
    alerts = []
    for e in events:
        if e["event"] == "new_user":
            alerts.append(_alert("NEW_LOCAL_ACCOUNT", e["ip"], e["user"], e["ts"], e["ts"], 1))
    return alerts


def detect_web_credential_stuffing(requests, threshold=10, minutes=10):
    by_ip = defaultdict(list)
    for r in requests:
        if r["method"] == "POST" and r["path"] == "/api/login" and r["status"] == 401:
            by_ip[r["ip"]].append(r["ts"])
    alerts = []
    for ip in sorted(by_ip):
        ts = by_ip[ip]
        if max_in_window(ts, minutes) >= threshold:
            alerts.append(_alert("WEB_CREDENTIAL_STUFFING", ip, None, min(ts), max(ts), len(ts)))
    return alerts


def detect_web_attack_pattern(requests):
    alerts = []
    by_key = defaultdict(list)
    for r in requests:
        decoded = unquote(r["path"]).lower()
        if any(p in decoded for p in WEB_PATTERNS):
            by_key[(r["ip"], r["path"])].append(r["ts"])
    for (ip, path), ts in sorted(by_key.items()):
        alerts.append(_alert("WEB_ATTACK_PATTERN", ip, None, min(ts), max(ts), len(ts)))
    return alerts