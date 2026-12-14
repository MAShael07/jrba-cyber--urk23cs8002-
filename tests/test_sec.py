import pytest

import detections
import phishing
import sec_utils
import triage
import vulnreview


@pytest.fixture(scope="module")
def auth():
    return triage.load_auth()


def test_auth_log_has_failed_logins(auth):
    assert sum(e["event"] == "failed" for e in auth) == 162


def test_defang_every_dot():
    assert sec_utils.defang("http://a.b.example/x") == "hxxp://a[.]b[.]example/x"


def test_cvss_known_vector():
    assert vulnreview.cvss31_base_score(
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    ) == 9.8


def test_lookalike_domain():
    assert phishing.is_lookalike("sembaruthl.example") is True

# ---- my own tests below ---
def test_parse_syslog_ts_single_digit_day():
    from datetime import datetime
    assert sec_utils.parse_syslog_ts("Nov  8 02:10:03", 2026) == datetime(2026, 11, 8, 2, 10, 3)