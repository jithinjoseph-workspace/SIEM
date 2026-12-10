# Vulnerability scanner import

Tender gap row 3.5, line F9 (`tender-oetc-138-gap.md`). Built 2026-12-09.

- File: `siem-api/src/scanner_import.rs`.
- API: `POST /api/v1/vulnerabilities/import` `{filename, content_base64, scanner?}` (tenant admin, up to about 150 MB), and `GET /api/v1/vulnerabilities/imported`.
- Page: Asset Coverage, "Vulnerability scanner results".

## Accepted files

- **Tenable / Nessus `.nessus` (v2):** host IP and FQDN, port, plugin name, CVEs, CVSS 3 (else 2), risk factor.
- **CSV exports from Tenable, Qualys or Rapid7:** columns are found by their usual names. The header is the first line with an address column and a CVE column, so Qualys' report lines before it are skipped.
- **Scanner:** taken from the file, or given explicitly.

## How findings are stored

- Only findings with a CVE are kept, one row per host, CVE and port. CISA KEV is flagged.
- Each import replaces that scanner's previous one. Rows are kept 180 days.

Choice: file import rather than each vendor's API, because exports exist in every product and edition and need no stored credentials. An API pull can come later.

## Tests

`scanner_import` tests in siem-api cover a `.nessus` file (escaped names, two CVEs, a finding without a CVE), a Qualys CSV with lines before the header, a Rapid7 CSV, and a CSV without a header.
