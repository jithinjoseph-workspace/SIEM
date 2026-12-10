# Passive vulnerability check

Tender gap row 3.2 (`tender-oetc-138-gap.md`). Built 2026-12-09.

- File: `siem-api/src/passive_vuln.rs`.
- API: `GET /api/v1/vulnerabilities/passive`.
- Page: Asset Coverage, section "Vulnerable software seen on the network".

## How it works

- **When:** every 6 hours per client.
- **Input:** the last 7 days of Zeek `software` events give (host, product, version). Only server banners are used: SSH, HTTP, FTP, SMTP and database servers.
- **Version:** built from `version.major` to `version.minor3`. An OpenSSH-style `pN` suffix is kept; other suffixes, such as distribution build names, are dropped.
- **Products:** about 20 product names map to NVD vendor and product names (OpenSSH, Apache httpd, nginx, IIS, Tomcat, Exim, Postfix, vsftpd, ProFTPD, MySQL, MariaDB, PostgreSQL, OpenSSL and others).
- **CVE lookup:** each product's CVEs come from the NVD CVE API (`virtualMatchString` = product, no version). They are cached for 7 days in `siem_nvd_products`, which is shared across clients. A stale copy is used if NVD cannot be reached.
- **Version matching is ours** (`cmp_version`, `affected`):
  - versions are compared number by number;
  - letter parts sort after their base (`8.2p1` is after `8.2`);
  - start and end bounds are honoured, inclusive or exclusive;
  - an exact CPE version must match exactly;
  - a CPE with no version bounds at all is not claimed.
- **Output:** findings are flagged when CISA KEV lists them, and are written to `siem_passive_vulns` as one batch per run, kept 30 days.
- `NVD_API_KEY` raises NVD's rate limit (without a key there are 7 seconds between requests).

Choice: we match versions ourselves rather than trusting NVD's version filter, so the rule is ours and tested.

## Limits

- A banner can hide back-ported fixes (distribution packages), so findings are leads to check, as the page says.
- Client software (browsers, SSH clients) and TLS banners are not used.
- Sites without internet access get no results; this is logged.

## Tests

`passive_vuln` tests in siem-api cover version comparison, range bounds, an NVD page, and banner versions.
