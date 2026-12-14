# Bugs fixed in sec_utils.py

| # | Function | What goes wrong | Cause in the code | Fix | How I found it |
|---|---|---|---|---|---|
| 1 | parse_syslog_ts | crashes with ValueError on `"Nov  8 02:10:03"` (two spaces) | `text.split(" ")` returns 4 parts | use `text.split()` | test with single-digit day raised traceback |
| 2 | is_private_ip | `100.64.0.1` wrongly returns True | `ip.startswith("10")` matches `100.x` | check first octet `a == 10` | test with `100.64.0.1` failed |
| 3 | defang | only first dot replaced | `.replace(".", "[.]", 1)` limited to 1 | removed `, 1` | `test_defang_every_dot` failed |
| 4 | shannon_entropy | returns ~0.3 for "ab" instead of 1.0 | used `math.log10` | use `math.log2` | test with "ab" and "abcd" |
| 5 | roundup | 4.02 → 4.0 instead of 4.1 | used `round(x, 1)` | whole-number CVSS roundup | WEB-3 gave 6.4 not 6.5 |
| 6 | cvss_severity | 9.0 returns "High" instead of "Critical" | `if score <= 9.0` | changed to `< 9.0` | boundary test at 9.0 |