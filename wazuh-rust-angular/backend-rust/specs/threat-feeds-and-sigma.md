# Sigma rules and threat feeds (2026-12-15)

One program fetches, both products read.

- **siem-api fetches**, for SIEM and NDR: it runs in every installation. The NDR engine only reads the two
  tables every 10 minutes (feeds) and at its rule reload. Two fetchers had drifted apart: the NDR's feeds had
  stopped for two weeks without anybody seeing it.
- Tables: `ndr.sigma_rules` (rules) and `ndr.threat_intel` (indicators). The SIEM's older table
  `ndr.siem_threat_intel` is copied once and no longer used; it is not dropped.
- Every source records its last try, last success, count and error in `ndr.settings`, key `sync:<source>`.
  The console shows it on the Sigma, Rules, Threat Intel and NDR Intel pages.
- After a failure a source is tried again in an hour. An answer without indicators counts as a failure.

## Sigma

- Once a day, one ZIP of the SigmaHQ repository. The old way listed folders through GitHub's API: it read one
  folder level and at most 1,000 files per folder, so about half of the rules were missing.
- Folders: `rules/network`, `rules/linux`, `rules/windows`, `rules/cloud/azure`, at every depth.
- A rule changed at SigmaHQ is updated here and keeps its on/off switch. A client's own rule is never touched.

## Feeds

| Source | Every | Kept after the feed last gave it |
|---|---|---|
| CISA KEV, Emerging Threats, Feodo Tracker, SSLBL, Spamhaus DROP, AbuseIPDB (key) | 6 h | 7 days |
| URLhaus, ThreatFox (abuse.ch key), OTX (key) | 6 h | 30 days, file hashes 90 |
| MalwareBazaar (abuse.ch key) | 1 h, the newest 100 samples | 90 days |

- Left out on purpose: Feodo Tracker's "aggressive" list, which only the NDR used. It holds every address ever
  seen, about 7,600, last changed in March 2026 and mostly given back to homes: false HIGH matches.
- abuse.ch answers only with a key since October 2026; the old public URLhaus address is closed.

## Check before the full rule set went live (2026-12-15)

- 184,790 stored events (1 in 15 Windows, 1 in 30 others, one week) through both rule sets: 1,443 rules gave
  7,227 matches, 2,812 rules 7,692. Rule checking takes about 38% longer (some 1,800 events a second per core).
- It found a fault: every network vendor's rule was tried on every syslog line, and Cisco's short keywords
  ("rcp") matched each FortiGate line ("srcport"), about 1.6 million false alerts a week. A vendor's rules now
  read only lines that look like that vendor's (Cisco, Huawei, Juniper, FortiGate).
