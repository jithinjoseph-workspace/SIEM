# Integrations catalogue and plugin kit

Gap row 4.3. It covers tender lines F13 ("app store") and F14 (customer plugins).

The console page **Integrations** (`/analyst/integrations`, Overview group) is built in `ndr-ui/src/pages/siem-ai/integrations/integrations.ts`.

## Catalogue

The page lists every connector ProVigil ships, under five headings: data sources, threat intelligence, response, and tickets and notifications. Each card links to the page where that connector is set up: Log Sources, Syslog devices, Identity, Asset Coverage, Threat Intel, or the Integrations tab of Cases & Playbooks. The SOAR page now opens that tab from `?tab=integrations`.

The catalogue is a fixed list in the console. Each connector keeps its own settings and status on its own page, so the catalogue holds none of its own.

## Plugin kit

| Way | How |
|---|---|
| **Push** | An ingest key (Log Sources) and `POST /api/siem/ingest` `{source_type, raw_log}`. A sample script, `ndr-ui/public/plugin-kit/provigil_push.py` (Python, standard library only), is downloadable from the page. It sends a JSON file or the records from the customer's own code in batches of 5,000. Each record goes through the client's parsers. |
| **Pull** | Custom connectors (`siem-api/src/connectors.rs`). A client admin describes a JSON API and siem-api reads it on a schedule. |

### Custom connector settings

| Field | Meaning |
|---|---|
| `url` | The address; `{cursor}` is replaced with the URL-encoded cursor |
| `method`, `body` | GET or POST; the POST body can also hold `{cursor}` |
| `headers` | Name and value; a header marked secret is sealed (`provigil_common::secrets`) and never sent back to the console |
| `records_path` | Dot path to the records array; empty means the whole response; one JSON object per line also works |
| `cursor_field` | Dot path in a record; the largest value (numbers compared as numbers) is the next cursor |
| `cursor_start` | The first cursor value |
| `next_page_path` | Dot path to the next page's link (relative or full); at most 20 pages and 50,000 records per run |
| `every_minutes` | 1 to 1,440 |

Records go through `log_intake::analyse_records`. Windows events take the Windows event path; every other record goes to the syslog path as one JSON line, under the source `connector-<id>`.

The connector's state (cursor, last run, record count, last problem) is saved after each run. If an admin changes the address or the cursor settings, the read position starts again.

### API (client admin; the list can be read by any user of the client)

- `GET|PUT /api/siem/connectors/custom` reads or saves the whole list (at most 50).
- `POST /api/siem/connectors/custom/test` reads once and returns the count, 5 sample records and the next cursor. Nothing is stored or analysed.
- `POST /api/siem/connectors/custom/:id/run` runs one connector now.

## Choices

- **A description, not uploaded code.** Customer code would run inside a shared, multi-client platform. A described HTTP API covers most needs (REST APIs with tokens, cursors and pages) and runs nothing foreign. Anything else can push its records with the sample script.
- **Address guard and no redirects.** Every page address is checked with `provigil_common::soar::check_url`. A multi-client deployment refuses private and internal addresses, as it does for webhooks. Redirects are not followed, since one could lead past the check.
- **Secrets are sealed.** A secret header value is never returned to the console. Sending it empty keeps the stored value.

Known limit: connectors run one after another in one loop. A slow API (60-second timeout per page) delays the connectors after it.
