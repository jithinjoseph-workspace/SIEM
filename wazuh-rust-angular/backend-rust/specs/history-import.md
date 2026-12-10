# History import from another SIEM

Tender gap row 3.5, line D1 (`tender-oetc-138-gap.md`). Built 2026-12-09.

- File: `siem-api/src/history_import.rs`.
- API: `GET|POST /api/v1/siem/history-import` (POST: tenant admin).
- Page: Log Sources, "Import history from another SIEM".

## How it works

A tenant admin starts one background job at a time, reading at most 90 days:
- **Splunk:** the export endpoint, with a search (default `index=wineventlog`) and basic auth or a token.
- **Elasticsearch / OpenSearch:** a point in time, then `search_after` over an index (default `winlogbeat-*`). Basic auth or an API key.
- **QRadar:** an Ariel search with an AQL condition (default: Windows log sources), polled, then results read in ranges of 2,000. Uses a SEC token.

Windows events among the results (event XML, or Winlogbeat / NXLog JSON) go through the same analysis as live events, **with their own times**. Credentials are used for the job only and never stored. Job progress (read, analysed, skipped) is kept in memory.

Choice: only Windows events are taken. Other records would get the import time, not their own, and would skew the baselines instead of training them. They are counted as skipped.

## Limits

- QRadar's WinCollect key=value payloads are not read; XML and JSON payloads are.
- Network history is not imported.

## Tests

`history_import` tests in siem-api cover a Splunk export stream and QRadar payloads.

## Other records (2026-12-09)

Non-Windows records are no longer skipped. They are stored in `siem_events` with their own time:

- Splunk: `_time`
- Elasticsearch: `@timestamp`
- QRadar: `starttime`

They go to source `history-<kind>`, location `history-import:<kind>`, with the metadata `imported`. They are not run through the live rules, which would raise today's alerts for months-old lines. Search, retro hunts and reports read them. Records without a time are still counted as skipped. The job shows the number stored.
