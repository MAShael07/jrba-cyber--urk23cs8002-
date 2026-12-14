"""Small security helpers for Sembaruthi Pharmacy's analysis scripts. Every docstring is correct."""
import hashlib
import math
from datetime import datetime
from urllib.parse import urlsplit

MONTHS = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
          "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}


def parse_syslog_ts(text, year):
    """'Nov 18 02:10:03' -> datetime(year, 11, 18, 2, 10, 3). Syslog pads a one-digit day with a
    space, so 'Nov  8 02:10:03' (two spaces) is 8 November."""
    # Fix 1: use .split() without argument so padded single-digit days work
    mon, day, hms = text.split()
    h, m, s = (int(x) for x in hms.split(":"))
    return datetime(year, MONTHS[mon], int(day), h, m, s)


def is_private_ip(ip):
    """True only for the RFC 1918 private ranges 10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16.
    '10.20.0.31' -> True, '172.31.5.1' -> True, '100.64.0.1' -> False, '203.0.113.45' -> False."""
    a, b, _, _ = (int(x) for x in ip.split("."))
    # Fix 2: check first octet == 10, not startswith("10")
    return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)


def defang(text):
    """Make a URL, domain or IP safe to paste in a report: 'http' -> 'hxxp' and every '.' -> '[.]'.
    'http://a.b.example/x' -> 'hxxp://a[.]b[.]example/x'."""
    # Fix 3: replace every dot (removed ", 1")
    return text.replace("http", "hxxp").replace(".", "[.]")


def url_domain(url):
    """Host of a URL in lower case, without the port:
    'http://Sembaruth1-Portal.example:8080/login.php?u=1' -> 'sembaruth1-portal.example'."""
    return (urlsplit(url).hostname or "").lower()


def shannon_entropy(s):
    """Shannon entropy of the characters of s in bits per character, rounded to 2 decimals.
    'aaaa' -> 0.0, 'ab' -> 1.0, 'abcd' -> 2.0. An empty string gives 0.0."""
    if not s:
        return 0.0
    n = len(s)
    counts = {ch: s.count(ch) for ch in set(s)}
    # Fix 4: base-2 log (bits), not log10
    return round(-sum(c / n * math.log2(c / n) for c in counts.values()), 2) + 0.0


def levenshtein(a, b):
    """Edit distance: the fewest single-character inserts, deletes or substitutions
    that turn a into b.
    'sembaruthi' vs 'sembaruthl' -> 1, 'kitten' vs 'sitting' -> 3."""
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def sha256_hex(data):
    """SHA-256 of bytes as 64 lower-case hex characters."""
    return hashlib.sha256(data).hexdigest()


def roundup(x):
    """CVSS v3.1 Roundup: the smallest number with 1 decimal that is >= x.
    4.02 -> 4.1, 4.0 -> 4.0, 7.51 -> 7.6. Uses whole-number maths, so a floating-point
    result such as 4.000000001 gives 4.0."""
    # Fix 5: CVSS v3.1 roundup using whole-number math
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def cvss_severity(score):
    """CVSS v3.1 qualitative rating:
    0.0 None, 0.1-3.9 Low, 4.0-6.9 Medium, 7.0-8.9 High, 9.0-10.0 Critical."""
    if score == 0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    # Fix 6: 9.0 must be Critical, so use < 9.0 (not <= 9.0)
    if score < 9.0:
        return "High"
    return "Critical"