# Incident Report — Sembaruthi Pharmacy (pharm-web01)

**Prepared for:** Arul Selvam, Managing Director  
**Incident window:** 17–18 November 2026 (IST)  
**Server:** pharm-web01 (`shop.sembaruthi.example`)

## Summary
On 18 November 2026 at 02:19 IST, an external attacker at `203.0.113.45` logged in to `pharm-web01` as the `backup` account after 41 failed SSH password attempts. The attacker used the `backup` account's sudo rights to create a new local user `support`, set its password, archive the shop configuration (`/var/www/shop/config`), and then log in as `support`. Separately, earlier that evening (17 November, 22:14–22:19), `203.0.113.77` probed the web application for `/.env`, SQL injection, path traversal and XSS. The server was compromised and configuration data was taken.

## Timeline
*(from `out/timeline.csv`)*

| First (IST) | Last (IST) | Source | IP | Activity | Count | Detail |
|---|---|---|---|---|---|---|
| 2026-11-17 22:14:02 | 2026-11-17 22:14:54 | web | 203.0.113.77 | GET 404 | 14 | `/.env` |
| 2026-11-17 22:14:58 | 2026-11-17 22:15:06 | web | 203.0.113.77 | GET 500 | 3 | `/product?id=1' OR '1'='1` |
| 2026-11-17 22:15:10 | 2026-11-17 22:15:14 | web | 203.0.113.77 | GET 400 | 2 | `/static/../../../../etc/passwd` |
| 2026-11-17 22:15:18 | 2026-11-17 22:19:31 | web | 203.0.113.77 | GET 200 | 3 | `/search?q=<script>alert(1)</script>` |
| 2026-11-18 02:10:03 | 2026-11-18 02:17:23 | auth | 203.0.113.45 | failed | 41 | `root` |
| 2026-11-18 02:19:07 | 2026-11-18 02:19:07 | auth | 203.0.113.45 | accepted | 1 | `backup` |
| 2026-11-18 02:21:40 | 2026-11-18 02:21:40 | auth | - | sudo | 1 | `/usr/sbin/useradd -m -s /bin/bash support` |
| 2026-11-18 02:21:40 | 2026-11-18 02:21:40 | auth | - | new_user | 1 | `support` |
| 2026-11-18 02:22:05 | 2026-11-18 02:24:10 | auth | - | sudo | 2 | `/usr/bin/passwd support` |
| 2026-11-18 02:47:30 | 2026-11-18 02:47:30 | auth | 203.0.113.45 | accepted | 1 | `support` |
| 2026-11-18 10:05:12 | 2026-11-18 10:05:12 | auth | - | sudo | 1 | `/usr/bin/systemctl restart nginx` |

**Row not part of the attack:** the final row (`2026-11-18 10:05:12`, sudo `/usr/bin/systemctl restart nginx`) was performed by the legitimate admin `arul` from the office network to recover/restart the web service. It is included because the timeline includes all `sudo` events, but it is remediation activity, not attacker activity.

## Impact
- **Access:** attacker gained a shell as `backup` (sudo-capable) and created a persistent local account `support` (UID 1007).
- **Data:** the attacker archived `/var/www/shop/config` to `/tmp/.c.tgz` — likely shop configuration and possibly credentials/secrets. Customer data exposure cannot be ruled out and must be assessed.
- **Web exposure:** `203.0.113.77` attempted to read `.env`, exploit SQL injection, traverse to `/etc/passwd`, and inject XSS. Some returned 200 (XSS search page), so web logs need review for successful exploitation.

## Containment (first hour)
1. Isolate `pharm-web01` from the internet (block SSH and HTTP at the firewall) while keeping internal access for forensics.
2. Block `203.0.113.45` and `203.0.113.77` at the perimeter.
3. Disable/lock the `support` and `backup` accounts; reset all local passwords and SSH keys.
4. Preserve `/tmp/.c.tgz`, auth.log, access.log and a disk snapshot before cleanup.
5. Force logout of active sessions and rotate any secrets stored in `/var/www/shop/config`.

## Eradication and recovery
- Remove the `support` account and any attacker-added SSH keys or cron jobs.
- Patch/disable password SSH login for privileged accounts; enforce key-only auth and `AllowUsers`.
- Rebuild or restore `pharm-web01` from a known-good image if integrity is doubtful.
- Fix the web application input handling (SQLi, path traversal, XSS) and remove `.env` from the web root.
- Re-enable services only after verification and monitor closely.

## Lessons learned
- A 41-failure SSH burst followed by a successful password login should have alerted in real time — deploy `SSH_BRUTE_FORCE` and `LOGIN_AFTER_BRUTE_FORCE` detections.
- `backup` had sudo rights it did not need; apply least privilege.
- Web probing (`/.env`, SQLi, traversal) was visible in access logs — add `WEB_ATTACK_PATTERN` alerting.
- New local account creation (`useradd`) must alert immediately (`NEW_LOCAL_ACCOUNT`).
