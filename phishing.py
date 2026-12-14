import re
import csv
import os
import sys
import email
import email.policy
from email.utils import parseaddr
from html.parser import HTMLParser

from sec_utils import url_domain, levenshtein, sha256_hex, defang

TRUSTED = "sembaruthi.example"
BRAND = "sembaruthi"


def load_email(path):
    with open(path, "rb") as f:
        return email.message_from_bytes(f.read(), policy=email.policy.default)


def auth_results(msg):
    res = {"spf": "none", "dkim": "none", "dmarc": "none"}
    for h in msg.get_all("Authentication-Results", []):
        h = str(h).lower()
        for k in ("spf", "dkim", "dmarc"):
            m = re.search(k + r"=([a-z]+)", h)
            if m:
                res[k] = m.group(1)
    return res


def _domain_of(addr):
    if not addr:
        return None
    _, email_addr = parseaddr(addr)
    if "@" not in email_addr:
        return None
    return email_addr.rsplit("@", 1)[1].lower()


def sender_domains(msg):
    return {
        "from": _domain_of(msg.get("From")),
        "return_path": _domain_of(msg.get("Return-Path")),
        "reply_to": _domain_of(msg.get("Reply-To")),
    }


def body_texts(msg):
    out = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        if ctype not in ("text/plain", "text/html"):
            continue
        if part.get_filename():
            continue
        if part.get_content_disposition() == "attachment":
            continue
        try:
            text = part.get_content()
        except Exception:
            payload = part.get_payload(decode=True) or b""
            text = payload.decode("utf-8", errors="replace")
        out.append((ctype, text))
    return out


URL_RE = re.compile(r"https?://[^\s\"'<>]+")


def _clean_url(u):
    return u.rstrip(".,)")


def extract_urls(msg):
    urls = set()
    for ctype, text in body_texts(msg):
        for u in URL_RE.findall(text):
            urls.add(_clean_url(u))
    return sorted(urls)


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self._cur = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            href = dict(attrs).get("href", "")
            self._cur = href
            self._text = []

    def handle_data(self, data):
        if self._cur is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._cur is not None:
            self.links.append(("".join(self._text).strip(), self._cur))
            self._cur = None
            self._text = []


def link_mismatches(msg):
    out = []
    for ctype, text in body_texts(msg):
        if ctype != "text/html":
            continue
        p = _LinkParser()
        p.feed(text)
        for visible, href in p.links:
            if not visible.lower().startswith("http"):
                continue
            vd = url_domain(visible)
            hd = url_domain(href)
            if vd and hd and vd != hd:
                out.append((visible, href))
    return out


def attachments(msg):
    out = []
    for part in msg.walk():
        fname = part.get_filename()
        if not fname:
            continue
        data = part.get_payload(decode=True) or b""
        out.append({
            "filename": fname,
            "size": len(data),
            "sha256": sha256_hex(data),
        })
    return out


def originating_ip(msg):
    received = msg.get_all("Received", [])
    if not received:
        return None
    last = str(received[-1])
    m = re.search(r"\[([0-9.]+)\]", last)
    return m.group(1) if m else None


def is_lookalike(domain):
    if not domain:
        return False
    labels = domain.lower().split(".")
    if len(labels) < 2:
        return False
    registered = ".".join(labels[-2:])
    if registered == TRUSTED:
        return False
    first = labels[-2]
    for part in first.split("-"):
        if levenshtein(part, BRAND) <= 2:
            return True
    return False


def score_email(msg):
    score = 0
    reasons = []

    auth = auth_results(msg)
    if auth["spf"] != "pass":
        score += 2; reasons.append("SPF is not pass")
    if auth["dkim"] != "pass":
        score += 1; reasons.append("DKIM is not pass")
    if auth["dmarc"] == "fail":
        score += 2; reasons.append("DMARC is fail")

    sd = sender_domains(msg)
    if sd["reply_to"] and sd["from"] and sd["reply_to"] != sd["from"]:
        score += 2; reasons.append("Reply-To differs from From domain")
    if sd["return_path"] and sd["from"] and sd["return_path"] != sd["from"]:
        score += 1; reasons.append("Return-Path differs from From domain")
    if is_lookalike(sd["from"]):
        score += 3; reasons.append("From domain is a look-alike")

    if link_mismatches(msg):
        score += 3; reasons.append("Link visible URL and href differ")

    urls = extract_urls(msg)
    if any(is_lookalike(url_domain(u)) for u in urls):
        score += 2; reasons.append("A URL domain is a look-alike")
    if any(u.lower().startswith("http://") for u in urls):
        score += 1; reasons.append("A URL uses http://")

    atts = attachments(msg)
    if any(a["filename"].lower().endswith((".html", ".htm", ".exe", ".js", ".zip", ".iso", ".scr", ".vbs")) for a in atts):
        score += 2; reasons.append("Dangerous attachment type")

    subject = str(msg.get("Subject", "")).lower()
    if any(w in subject for w in ("urgent", "suspend", "overdue", "immediately", "verify", "won", "winner", "prize", "gift", "today", "confidential")):
        score += 1; reasons.append("Subject contains a pressure word")

    body = " ".join(t for _, t in body_texts(msg)).lower()
    if any(w in body for w in ("bank transfer", "wire transfer", "gift card", "upi")):
        score += 2; reasons.append("Body asks for payment")

    return score, reasons


def verdict(score):
    if score >= 6:
        return "phishing"
    if score >= 3:
        return "suspicious"
    return "clean"


def analyse(path):
    msg = load_email(path)
    score, reasons = score_email(msg)
    return {
        "file": os.path.basename(path),
        "from": str(msg.get("From", "")),
        "subject": str(msg.get("Subject", "")),
        "auth": auth_results(msg),
        "score": score,
        "verdict": verdict(score),
        "reasons": reasons,
    }


def iocs(path):
    msg = load_email(path)
    fname = os.path.basename(path)
    rows = []

    oip = originating_ip(msg)
    if oip:
        rows.append(("ip", defang(oip), fname))

    domains = set()
    sd = sender_domains(msg)
    for d in sd.values():
        if d:
            labels = d.split(".")
            reg = ".".join(labels[-2:])
            if reg != TRUSTED:
                domains.add(reg)
    for u in extract_urls(msg):
        d = url_domain(u)
        if d:
            reg = ".".join(d.split(".")[-2:])
            if reg != TRUSTED:
                domains.add(reg)
    for d in sorted(domains):
        rows.append(("domain", defang(d), fname))

    for u in extract_urls(msg):
        d = url_domain(u)
        if d:
            reg = ".".join(d.split(".")[-2:])
            if reg != TRUSTED:
                rows.append(("url", defang(u), fname))

    for a in attachments(msg):
        rows.append(("sha256", a["sha256"], fname))

    return rows


def write_iocs(rows, path="out/iocs.csv"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["type", "value", "source"])
        w.writerows(rows)
    return path


def main(argv=None):
    files = sorted(f for f in os.listdir("data/emails") if f.endswith(".eml"))
    all_rows = []
    for f in files:
        p = os.path.join("data/emails", f)
        res = analyse(p)
        print(f"{res['file']}: score {res['score']} -> {res['verdict']} (spf={res['auth']['spf']} dkim={res['auth']['dkim']} dmarc={res['auth']['dmarc']})")
        if res["verdict"] == "phishing":
            all_rows.extend(iocs(p))
    write_iocs(all_rows)
    print(f"IOCs: {len(all_rows)} saved to out/iocs.csv")
    return 0


if __name__ == "__main__":
    sys.exit(main())