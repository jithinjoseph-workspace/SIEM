# ProVigil data retention: hot, warm, archive and restore

Status (8 Dec 2026): **R0 to R4 all built** in siem-api, the console and the installers. Tested end to end against a local ClickHouse and an S3 store with Object Lock; the warm tier against ClickHouse 24.8, the production version.

What is built and where:
- **R0, day partitions:**
  - `siem_events` and `siem_alerts` are created partitioned by day (`db.rs`);
  - existing tables move over in the background (`day_partitions.rs`);
  - the ClickHouse `users.xml` allows 1,000 partitions per insert, because an agent back after months sends many days in one batch.
- **R1, archive:**
  - the S3 client: SigV4, multipart upload with Object Lock and Content-MD5 (`s3.rs`);
  - the nightly archive, manifest, chain, hot drop and sweep (`archive.rs`);
  - the hot TTL backstop while archiving is on (`db.rs`, `apply_retention`, +14 days).
- **API (super admin):**
  - `GET` / `PUT /api/admin/archive`: settings, plus status per database and table;
  - `POST /api/admin/archive/test`: checks the bucket answers and has Object Lock;
  - `GET /api/admin/archive/manifest`: the archived files and whether each client's chain is unbroken.
- **Tested end to end** (`archive::tests::end_to_end`, run on demand):
  - an unpartitioned table moved to day partitions with no rows lost;
  - a day exported as Parquet (2,000 rows, 29.6 KB) into an Object Lock bucket;
  - ClickHouse read the 2,000 rows back;
  - a locked file could not be deleted.

  The local ClickHouse is 26.9; production runs 24.8.
- **Archive box candidate:** Versity S3 Gateway (Apache-2.0) passed this test, Object Lock included. MinIO images are no longer published on Docker Hub.

- **R3, restore** (`restore.rs`):
  - a restore names a client, tables and a range of days (at most 366 days and `ARCHIVE_RESTORE_MAX_GB` of files, default 100 GB; one running restore per client);
  - each day's newest file is read by ClickHouse from the store into `{table}_restored_{id}` in the client's database: the live table's columns and day partitions, never its TTL; a column added since the export gets its default;
  - each file's row count must match the manifest, or the restore fails and its tables are dropped;
  - a restore is kept `ARCHIVE_RESTORE_DAYS` (default 14), then dropped by the archive loop (even while archiving is off); a restore cut short by a restart is marked failed;
  - `archive_restores` records who restored what and when (the audit record);
  - API: `POST /api/siem/archive/restore`, `GET /api/siem/archive/restores`, `DELETE /api/siem/archive/restores/{id}`; a super admin restores any client, a tenant admin only their own;
  - search: `GET /api/events?restore={id}` searches a restore's events instead of live events; the console's Telemetry page opens it from the restore list.
- **R4, per-client policies** (`retention.rs`):
  - `retention_policies`: events hot days, alerts hot days and archive days per client database; an empty value keeps the global one;
  - used by the hot TTL (`db.rs`, `apply_retention`), the archive pass (first day, lock date, hot drop) and the day-partition move;
  - API: `GET /api/admin/retention`, `PUT /api/admin/retention/{db}` (super admin); `GET /api/siem/retention` (own client, read only);
  - console: **Retention & Archive** page, at `/admin/retention` (archive settings with Test and Save, archived tables, chain state, every client's policy, restores) and `/tenant-admin/retention` (own policy read only, own restores);
  - sizing: the warm-disk and archive-box lines are in the sizing calculator (ProVigil Sizing Calculator 2027 - measured.xlsx).
- **R2, warm tier:**
  - the ClickHouse config `provigil-storage.xml` defines the `provigil_tiered` policy: volume `default` on the hot disk (the name must stay `default`: ClickHouse lets a table on the default policy switch only to a policy that keeps that volume) and volume `warm` on the `warm` disk at `/var/lib/clickhouse-warm`;
    - master in containers: `docker-compose.yml` mounts the file and the warm folder (`CH_WARM_DIR` in `.env`: a second disk's folder, else a Docker volume); `install-cloud.sh` downloads it;
    - data lake nodes: `install-datalake.sh --warm-dir /mnt/warm` writes the same policy on every node (default folder `/var/lib/clickhouse-warm`); nodes installed before must run the installer again;
  - warm days: `SIEM_WARM_DAYS` (default 0: no warm tier) or a client's policy (`warm_days` in `retention_policies`);
  - with warm days, `apply_retention` (`db.rs`) switches `siem_events` and `siem_alerts` to the policy, then sets `TTL … + hot days TO VOLUME 'warm', … + hot + warm days`; rows stay searchable for hot + warm days. Without the policy on the server, the warm days stay on the hot disk (a warning in the log): still searchable, never lost;
  - the archive pass drops a day after hot + warm days; the day-partition move keeps hot + warm days;
  - the Retention & Archive page shows warm days per client and disk use per tier (ProVigil data, free, size);
  - tested (`db::tests::warm_tier_end_to_end`, on demand): the switch, the move of the older days to the warm disk, hot + warm days kept, a second run changing nothing.
- **Fixed on the way:** with events kept for ever (0 hot days), the archive pass would have dropped every archived day from hot. It now never drops when the hot period is "for ever".

Differences from the plan below:
- **siem-api drops a hot day itself,** once it is archived and verified. The hot TTL stays only as a backstop, 14 days later, so a broken archive never silently loses data.
- **A key left by an interrupted run is locked and cannot be replaced,** so the next version number is used. The orphan file stays locked until its date.
- **A full pass runs once a day after 02:00 UTC,** and again while days are pending or failed, or after a settings change. Counting rows per day reads whole unpartitioned tables, so it is not repeated every 30 minutes.
- **`ndr_events` and `ndr_hits` are archived,** but not partitioned by day yet. They keep their TTL of 30 and 90 days; archiving runs the first night, well inside that.
- **R0 does not move split tables** (`_local` + Distributed) **or tables with a fixed copy path.** They keep deleting by TTL.

Known limits:
- Once a table uses `provigil_tiered`, `provigil-storage.xml` must stay on every node: without it ClickHouse does not start. Switching warm off removes the move but keeps the policy.
- `ndr_events` and `ndr_hits` have no warm tier (they are not partitioned by day yet).
- A restore checks row counts against the manifest, not the file's SHA-256 (ClickHouse reads the file; siem-api never downloads it). The chain state is shown on the page.
- On a split cluster the restored tables live on the node siem-api's ClickHouse client reaches; search on them works there only.
- Restored alerts, NDR events and hits are loaded but only events have a search view; the others are reachable by SQL.
- R0 can repeat a few seconds of rows if siem-api stops between the final copy after the swap and its progress row.
- The store must be reachable at the same address from siem-api and from ClickHouse (for the read-back). Otherwise files are archived but marked "not verified", and are not dropped from hot.

## 1. Why

Customer sizing documents ask for "N months hot, M months cold / immutable". ProVigil today has a single tier:
- Events live on the master's NVMe disk.
- When `SIEM_EVENTS_RETENTION_DAYS` runs out (default 7), the rows are **deleted** (siem-api `db.rs`, `apply_retention`). Alerts are kept 365 days. NDR events are kept 30 days (`config/clickhouse/init.sql`).
- ClickHouse's records about itself (`system.*_log`, no client data) are kept 7 days, its own messages from warning up (`ndr-cluster.xml`, `ch1-config.xml`, 2026-12-16). On a server that ran before this, ClickHouse keeps the old records as `system.<name>_log_0` (or a higher number) after its restart: drop those once by hand.
- There is no cheaper disk, no immutable copy, no backup of event data and no way to bring old data back.

## 2. The tiers

| Tier | Where | Searchable | Typical period | Purpose |
|---|---|---|---|---|
| **Hot** | master NVMe | yes, fast | 7–90 days | daily investigation, correlation, UEBA |
| **Warm** (optional) | second, cheaper disk: HDD RAID, NAS or S3 disk | yes, slower | months | longer investigations without restoring |
| **Archive** (cold) | S3-compatible object storage with **Object Lock** | no, restore first | 1–7 years | compliance and evidence; write-once |
| **Restored** | master NVMe, temporary table | yes | 14 days after a restore | investigating an archived period |

### Example: the customer wants 1 month hot and 12 months archive

| When | What happens |
|---|---|
| Day 0 | Events arrive and are searchable on the hot NVMe disk. |
| Night after day 0 | That day is exported to the archive: compressed (Parquet + zstd), verified, locked. From now on nobody can change or delete it, not even an admin, until day 365. |
| Days 1–30 | Data stays hot. It is also safe in the archive, so a lost disk loses nothing older than one day. |
| Day 31 | ClickHouse drops the day from the hot disk. If a warm tier is configured, the day moves there instead. |
| Days 31–365 | The day exists only in the archive. An analyst restores a date range when needed. |
| Day 366 | The lock expires and the archive deletes the day. |

The archive copy starts **from day one** (not at day 31), for four reasons:
1. It doubles as the backup of the hot data.
2. An attacker who takes over the server cannot erase yesterday's evidence.
3. Each night exports a small, steady amount of data instead of a big batch at day 31.
4. The retention period counts from the event's own date, as auditors expect.

The cost is that the archive also holds the hot period. Customer BOMs assume the same.

**"Zipped":** yes. Archive files are Parquet with zstd compression, about the size of ClickHouse's own compressed data. For planning, use the measured 27 MB per EPS per day; re-measure in phase R1.

## 3. What is archived

Per client database (`ndr` and `ndr_<tenant>`):

| Table | Archived | Why |
|---|---|---|
| `siem_events` | yes | raw logs: the compliance requirement |
| `siem_alerts` | yes | detections and evidence |
| `ndr_events`, `ndr_hits` | yes, if the client has NDR | network evidence |
| case and audit tables | yes, small | proof of who did what |
| agent state, caches, predictions | no | rebuilt, not evidence |

Files are laid out one per client, table and day:

`<bucket>/<client>/<table>/<yyyy>/<mm>/<dd>/<table>-<yyyymmdd>.parquet`

with a daily manifest beside them: `<bucket>/<client>/manifest/<yyyymmdd>.json`.

## 4. Design choices and why

- **Day partitions first (R0).** Today `siem_events` and `siem_alerts` have no `PARTITION BY`. Merges mix old and new rows in one part, so a part is rarely entirely old enough to move or drop. Every expiry then rewrites parts, which costs disk I/O, and disk I/O is already our load-test bottleneck. With `PARTITION BY toDate(...)` and `ttl_only_drop_parts = 1`:
  - expiry drops whole days for free;
  - warm moves are whole days;
  - the nightly export reads exactly one partition.
- **The export is done by ClickHouse itself.** It runs `INSERT INTO FUNCTION s3(...) SELECT ... WHERE day = X`, with Parquet and zstd. The data never passes through siem-api, and ClickHouse already speaks S3.
- **Verification without downloading.** After the upload, siem-api asks ClickHouse for `count()` and `groupBitXor(cityHash64(*))`, once over the source partition and once over the uploaded file (`FROM s3(...)`). Both must match. The object's version id and ETag go into the manifest.
- **A tamper-evident chain.** Each manifest stores the day's content hash and `chain = SHA-256(previous chain ‖ this day's hashes)`. Manifests are locked too. The console can check the whole chain at any time, and a missing or changed day breaks it.
- **Object Lock in COMPLIANCE mode.**
  - siem-api sets each object's retain-until date (event day + archive days) with `PutObjectRetention` after the upload. It uses a small S3 signing crate with the existing reqwest, not a full SDK.
  - The bucket must be created with Object Lock enabled; the console checks this before it enables archiving.
  - Deleting at the end of the period is a bucket lifecycle rule. A nightly siem-api sweep is the fallback.
- **Idempotent and safe after a power cut.** An S3 upload is atomic: an incomplete one is never visible. If the day's object already exists, it is locked, so it is not overwritten. It is verified instead; when it matches, the day is marked done.
- **Hot data is never dropped before it is archived.** TTL deletes by time, not by archive state. So every night siem-api checks the oldest day not yet archived and verified. If that day is within 2 days of its hot expiry, siem-api raises the table's hot TTL by the gap and raises a health alert. Archiving that falls behind can therefore never silently lose data.
- **The warm tier is a ClickHouse storage policy.**
  - The `provigil_tiered` policy has volume `hot` on the default disk and volume `warm` on a second disk (local path, NAS mount or an S3 disk).
  - Existing tables switch with `MODIFY SETTING storage_policy`. This is allowed because the new policy contains their current disk.
  - The TTL becomes `TO VOLUME 'warm'` after the hot days and `DELETE` after hot + warm days.
  - Warm data stays searchable; no console change is needed.
- **Restore into a temporary table.**
  - The analyst picks a client, tables and a date range.
  - siem-api first checks the manifest chain and the days' hashes. It then runs `CREATE TABLE restored_<id>` with the live table's columns and `TTL restored_at + 14 days`, then `INSERT ... SELECT FROM s3(...)`.
  - The search pages get an "include restored data" option.
  - Every restore is written to the audit log.
  - Each restore is limited in size (a setting), so a restore cannot fill the hot disk.
- **Retention is per client.**
  - Contracts differ per client, so `retention_policies` (tenant, hot_days, warm_days, archive_days, updated_by, updated_at; ReplacingMergeTree) replaces the single environment variable.
  - The variable stays as the default for new clients.
  - `apply_retention` already walks every client database; it now reads that client's policy.
- **Who can change what.** Only the super admin sets retention and the archive target, because they are part of the client's contract. Tenant admins see their client's retention and archive status.
- **Archive target.** One per installation, with endpoint, bucket, region and access keys. The keys are sealed with `AGENT_KEYS_SECRET` (the `secrets.rs` format). A per-client target is possible later.
- **The archive sits outside the master.** It must live on separate storage: the customer's S3 or NAS, or a separate box. A copy on the same disk protects against nothing.

## 5. Phases

| Phase | What | Estimate |
|---|---|---|
| **R0** | Day partitions on `siem_events`, `siem_alerts` and `ndr_events`: create the new table, `EXCHANGE TABLES`, then copy the old rows in the background, day by day (resumable, low priority). Set `ttl_only_drop_parts = 1`. | 1 week |
| **R1** | Archive export: the target settings and a check of the bucket's Object Lock; the nightly job per client, table and closed day; verification; the manifest and its chain; retain-until dates; the behind-schedule guard and health alert. Re-measure MB per EPS per day for hot and archive. | 2 weeks |
| **R2** | Warm tier: the storage policy in the ClickHouse configs (installer and data lake nodes); TTL moves; disk use per tier on the health page. | 1 week |
| **R3** | Restore: the console form, the chain check, the temporary tables, the search option, the audit log entry and the size limit. | 1 week |
| **R4** | Settings and sizing: per-client retention policies; a Retention and Archive console page (status per day, days behind, chain verified, space used); warm and archive lines in the sizing calculator. | 1 week |

Tests in every phase:
- unit tests for the object layout, the hash chain and the guard;
- integration tests against a local S3-compatible store with Object Lock;
- a power cut during an export, which must resume with no duplicate and no gap;
- a restore of a day, compared row by row with the original.

## 6. Open questions for the owner

1. **Which object store runs on the archive box?** On-prem, we deliver the hardware, so the archive is
   a box we supply: the **archive box**, a node role next to master, AI and data lake. It is sized by
   the sizing calculator: GB per day × archive days ÷ 80% fill, raw ×1.5 for RAID 6.
   - The box needs an S3-compatible store with Object Lock that we can ship. MinIO is AGPL-3.0, so it
     needs a licence check first. Other stores need their Object Lock support confirmed.
   - A customer's own S3 or NAS stays possible as an alternative target.
2. **Warm tier in v1, or archive + restore only?** Recommendation: R0, R1, R3 and R4 first. Warm (R2) is needed only when customers want long searchable periods without restoring.
3. **Archive period limits per licence tier** (e.g. 1, 3 or 7 years)?
