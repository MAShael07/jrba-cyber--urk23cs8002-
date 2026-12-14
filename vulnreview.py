import csv
import os
import sys

from sec_utils import roundup, cvss_severity


AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
UI = {"N": 0.85, "R": 0.62}
PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def parse_vector(vector):
    if not vector.startswith("CVSS:3.1/"):
        raise ValueError("Not a CVSS 3.1 vector")
    parts = vector.split("/")[1:]
    d = {}
    for p in parts:
        if ":" not in p:
            raise ValueError("Bad metric: " + p)
        k, v = p.split(":", 1)
        d[k] = v
    for k in ("AV", "AC", "PR", "UI", "S", "C", "I", "A"):
        if k not in d:
            raise ValueError("Missing metric: " + k)
    return d


def cvss31_base_score(vector):
    d = parse_vector(vector)
    scope_changed = d["S"] == "C"
    av = AV[d["AV"]]
    ac = AC[d["AC"]]
    ui = UI[d["UI"]]
    pr = (PR_C if scope_changed else PR_U)[d["PR"]]
    c = CIA[d["C"]]
    i = CIA[d["I"]]
    a = CIA[d["A"]]

    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss

    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        return 0.0

    if scope_changed:
        raw = min(1.08 * (impact + exploitability), 10)
    else:
        raw = min(impact + exploitability, 10)
    return roundup(raw)


def parse_sshd_config(text):
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        k = parts[0].lower()
        v = parts[1].strip()
        if k not in out:
            out[k] = v
    return out


def nginx_directives(text):
    out = []
    for line in text.splitlines():
        if "#" in line:
            line = line.split("#", 1)[0]
        line = line.strip()
        if not line.endswith(";"):
            continue
        line = line[:-1].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            out.append((parts[0].lower(), parts[1].strip()))
    return out


def _finding(id_, asset, setting, found, recommended, vector):
    score = cvss31_base_score("CVSS:3.1/" + vector)
    return {
        "id": id_,
        "asset": asset,
        "setting": setting,
        "found": found,
        "recommended": recommended,
        "vector": vector,
        "score": score,
        "severity": cvss_severity(score),
    }


def audit_sshd(text):
    cfg = parse_sshd_config(text)
    findings = []

    v = cfg.get("permitrootlogin", "prohibit-password")
    if v not in ("no", "prohibit-password"):
        findings.append(_finding("SSH-1", "sshd", "permitrootlogin", v, "no", "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"))

    v = cfg.get("passwordauthentication", "yes")
    if v.lower() != "no":
        findings.append(_finding("SSH-2", "sshd", "passwordauthentication", v, "no (keys only)", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"))

    v = cfg.get("maxauthtries", "6")
    if int(v) > 4:
        findings.append(_finding("SSH-3", "sshd", "maxauthtries", v, "4 or less", "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"))

    v = cfg.get("permitemptypasswords", "no")
    if v.lower() != "no":
        findings.append(_finding("SSH-4", "sshd", "permitemptypasswords", v, "no", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))

    v = cfg.get("x11forwarding", "no")
    if v.lower() != "no":
        findings.append(_finding("SSH-5", "sshd", "x11forwarding", v, "no", "AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N"))

    if "allowusers" not in cfg:
        findings.append(_finding("SSH-6", "sshd", "allowusers", "(not set)", "AllowUsers with the named admin accounts", "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L"))

    return findings


def audit_nginx(text):
    directives = nginx_directives(text)
    findings = []

    if any(n == "autoindex" and v == "on" for n, v in directives):
        findings.append(_finding("WEB-1", "nginx", "autoindex", "on", "off (never list folders)", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"))

    st = [v for n, v in directives if n == "server_tokens"]
    if not st:
        findings.append(_finding("WEB-2", "nginx", "server_tokens", "(not set = on)", "off", "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"))
    elif st[0] != "off":
        findings.append(_finding("WEB-2", "nginx", "server_tokens", st[0], "off", "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"))

    if not any(n == "limit_req" for n, _ in directives):
        findings.append(_finding("WEB-3", "nginx", "limit_req", "(not set)", "limit_req on /api/login", "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"))

    sp = [v for n, v in directives if n == "ssl_protocols"]
    if any("TLSv1" == tok or "TLSv1.1" == tok for v in sp for tok in v.split()):
        found = sp[0]
        findings.append(_finding("WEB-4", "nginx", "ssl_protocols", found, "TLSv1.2 TLSv1.3", "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"))

    if not any(n == "add_header" and v.startswith("Strict-Transport-Security") for n, v in directives):
        findings.append(_finding("WEB-5", "nginx", "add_header Strict-Transport-Security", "(not set)", "max-age=31536000", "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"))

    return findings


def risk_register(sshd_text, nginx_text):
    findings = audit_sshd(sshd_text) + audit_nginx(nginx_text)
    findings.append(_finding("APP-1", "shop web app", "/search?q=", "always – seen in the logs: <script> is sent back in the page (200)", "encode output; add a Content-Security-Policy", "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"))
    findings.append(_finding("APP-2", "shop web app", "/product?id=", "always – seen in the logs: SQL text in id gives HTTP 500", "parameterised SQL queries; validate id as a number", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))
    findings.sort(key=lambda f: (-f["score"], f["id"]))
    return findings


def write_register(rows, path="out/risk_register.csv"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    cols = ["id", "asset", "setting", "found", "recommended", "vector", "score", "severity"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    return path


def main(argv=None):
    with open("config/sshd_config", encoding="utf-8") as f:
        sshd_text = f.read()
    with open("config/nginx.conf", encoding="utf-8") as f:
        nginx_text = f.read()

    rows = risk_register(sshd_text, nginx_text)
    write_register(rows)

    crit = sum(1 for r in rows if r["severity"] == "Critical")
    high = sum(1 for r in rows if r["severity"] == "High")
    med = sum(1 for r in rows if r["severity"] == "Medium")
    low = sum(1 for r in rows if r["severity"] == "Low")
    print(f"Findings: {len(rows)} (Critical {crit}, High {high}, Medium {med}, Low {low})")
    for r in rows[:3]:
        print(f" {r['id']} {r['setting']} = {r['found']}: {r['score']} {r['severity']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())