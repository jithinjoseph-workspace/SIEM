# Threat intel exchange: TAXII 2.1, STIX, report import

Tender gap row 3.3 (`tender-oetc-138-gap.md`). Built 2026-12-09.

- File: `siem-api/src/taxii.rs`.
- Page: Threat Intel (`/analyst/siem-threat-intel`), section "Intel exchange".

Imported indicators join the client's **watchlist**. That watchlist is already used by:
- the lookups;
- SOAR (`intel.malicious`);
- investigations.

## TAXII 2.1 client

- API: `GET|PUT /api/v1/siem/intel/taxii` (PUT: tenant admin) and `POST /api/v1/siem/intel/taxii/poll`.
- A tenant admin adds collections: name, collection address, and either a user and password or an API key (sealed).
- Every hour the new objects (`added_after`, paged with `next`) are read.
- Indicators are taken from STIX patterns (IPv4 / IPv6, domain, URL host, file hashes) and from observables. Each feed's indicators are grouped under its name.

## TAXII 2.1 server

- Address: `/api/taxii2/`, for partners. Routes: discovery, API root `/api/taxii2/root/`, collections, objects.
- It offers one read-only collection: the client's watchlist as STIX 2.1 indicators.
- Paging: `added_after`, `limit` (at most 10,000) and `next`, with `X-TAXII-Date-Added-First` / `X-TAXII-Date-Added-Last` headers.
- Sign-in is HTTP Basic: user = the client id, password = the share token.
- The token is made with `POST /api/v1/siem/intel/taxii/share-token` and shown once. Only its SHA-256 is kept.
- Sharing is off until a tenant admin turns it on.

## Report import

- API: `POST /api/v1/siem/intel/import/preview` `{filename, content_base64}` (up to 50 MB), then `POST /api/v1/siem/intel/import` `{values, group}`.
- Accepted files: PDF (text read with the pdf-extract crate), text, HTML or a STIX bundle.
- Indicators are refanged (`hxxp`, `[.]`).
- Left out: private and documentation addresses, file names (`.exe`, `.dll` …) and well-known benign domains.
- The analyst unticks what is not an indicator, then adds the rest.

## Tests

`taxii` tests in siem-api cover:
- STIX patterns and observables;
- report text;
- a PDF made by `pdf.rs`;
- watchlist entry to indicator and back;
- a STIX bundle.
