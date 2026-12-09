# ProVigil encryption in transit and at rest

Status: plan (2026-12-09). Target: before v1.0 (27 Jan 2027). Owner decisions are in §9.

## 1. Goal

Every byte of client data is encrypted whenever it leaves a machine and wherever it is stored on disk,
in all three deployment shapes, with one code path and a performance cost under 5% on supported
hardware. Nobody writes their own crypto: standard TLS 1.3 and standard disk encryption.

## 2. The one rule

> **Stays on the same machine → loopback only. Crosses the network → mutual TLS with the install's CA.**
> **Every data disk → XTS-AES-256.**

The installer applies the rule from each machine's role; siem-api reads the result from its settings.
The same release runs in every shape.

| | All-in-one | Split (master / data lake / AI node) | Managed service (many clients) |
|---|---|---|---|
| siem-api ↔ ClickHouse | `127.0.0.1`, no TLS | Mutual TLS | Mutual TLS, private network |
| Master ↔ data lake nodes | – | Mutual TLS (`<secure>1</secure>`) | Mutual TLS |
| NDR engine ↔ ClickHouse | `127.0.0.1` | Mutual TLS | Mutual TLS |
| Master → AI node | – | HTTPS + mutual TLS | HTTPS + mutual TLS |
| siem-api ↔ Valkey | `127.0.0.1` + password | `rediss://` + password | `rediss://` + password |
| Database logins | One for siem-api | One per service | One per service **and one per client database** |
| Data disks | XTS-AES-256 (TPM) | Every node | Cloud disk encryption with a KMS key |
| S3 archive | AES-256 server-side | Same | KMS key; per-client key optional |
| Already done | Agent ↔ server TLS with pinned CA; browser HTTPS; MFA; sealed secrets (AES-256-GCM) | | |

## 3. Algorithms

| Where | Algorithm | Why |
|---|---|---|
| Network | TLS 1.3 only between our components; ciphers `TLS_AES_256_GCM_SHA384`, then `TLS_CHACHA20_POLY1305_SHA256` | AES-256-GCM is hardware-accelerated almost everywhere; ChaCha20 is the safe fast fallback on CPUs without AES acceleration. Forward secrecy by default. |
| Certificates | ECDSA P-256, 1-year validity, renewed at 30 days left | Small and fast handshakes; short life limits a leaked key |
| Disks | XTS-AES-256 (BitLocker; LUKS `aes-xts-plain64`, 512-bit key) | The standard mode for block devices |
| App secrets | AES-256-GCM (exists, `provigil-common` `secrets.rs`) | Unchanged |
| Event data in the app | **No app-level encryption** | It would stop ClickHouse search, aggregation and correlation; disk + TLS cover it |

## 4. Hardware and performance

Supported hardware (sizing guide): 64-bit x86 with AES-NI, or ARMv8 with crypto extensions, for the
master and data lake nodes. That is every server sold in about the last 12 years.

| CPU | AES-256-GCM per core (typical) | TLS cost at 500 PCs (~5 MB/s) | At ~100 MB/s |
|---|---|---|---|
| x86 with AES-NI | 1.5–6 GB/s | < 0.5% of one core | 2–7% of one core |
| ARMv8 with crypto | 1–4 GB/s | < 0.5% | 3–10% |
| Without AES acceleration (unsupported) | AES 0.1–0.3 GB/s; ChaCha20 0.5–1 GB/s | 1–5% (ChaCha20) | 10–20% |

- Handshakes: about 1 ms once per connection; connections are pooled (ClickHouse HTTP keep-alive,
  Valkey connection manager), so steady state has no handshake cost.
- Disk: XTS-AES-256 runs faster than one NVMe disk per core on AES-NI CPUs; expected 1–5%.
  ClickHouse compresses before writing, which lowers it further.
- Targets (checked in E7): ingest events per second and p95 search time within **5%** of the
  unencrypted baseline on the reference hardware; CPU added on the master **< 3%** at 500 PCs.

## 5. Phases

### E1 Network zone (all shapes) — 2 days

Status 2026-12-09: **built** for the split shape (`install-datalake.sh`, `install-ainode.sh`):
listen on 127.0.0.1 + the address facing the master, deny-by-default firewall, `--peer-ip` for other
data lake nodes, ClickHouse MySQL/PostgreSQL ports off, a check that no database port listens on
every address. Already true before: the all-in-one master publishes ClickHouse and Valkey on
127.0.0.1 only (`docker-compose.yml`); the Linux cloud master does not publish them and denies by
default (`install-cloud.sh`). Not yet run on a real Ubuntu machine.
- ClickHouse listens on `127.0.0.1` in all-in-one and on the private address in split; the open
  `0.0.0.0` listen in the server kit's ClickHouse settings goes away.
- Valkey binds `127.0.0.1` or the private address; a password always.
- Firewall rules written by the installers from the node list: data lake ports only from the
  master (and other data lake nodes for replication); AI node port only from the master.
- Files: `install-datalake.sh`, `install-ainode.sh`, `install-provigil.ps1`, `install-cloud.sh`, the
  ClickHouse settings in the server kit.
- Security check: a port scan from a non-master machine finds no database port open.

### E2 Install CA and node certificates — 3 days

Status 2026-12-09: **built** (`node_tls.rs`, `nodes.rs` `POST /api/cluster/cert`, `provigil-node.sh`).
Decided while building: a CA of its own for nodes ("ProVigil Node CA", `data/tls/nodes/`), not an
intermediate under the agent CA: an agent certificate can never open a database and a node
certificate never the agent gateway, with no path-length rules to get right. The node makes an
EC P-256 key and sends only a request, signed like its heartbeat (the node key from joining, no
second token); the master signs it for the node's registered address only, whatever the request
names (one year, server and client use), and returns it with a MAC. The node checks the MAC, the
chain and that the certificate holds its own key before installing it. Renewal: the node checks
every hour and renews with 30 days left; the master's own client certificate (`client.crt.pem`)
is renewed the same way, daily and at start. Heartbeats carry `tls_until`; the Nodes page shows
days left (red under 14). Not built: a health alert under 14 days, and importing a client's own CA.
- The install-wide CA already made by siem-api in `data/tls/` (`agent_tls.rs`) signs node
  certificates too, with a separate intermediate for nodes so agent and node certificates cannot be
  mixed up.
- Joining: a new data lake or AI node runs its installer with `--join <token>`; the token is
  one-time, 1-hour, made on the Nodes page; the node sends a CSR, the master returns its certificate
  and the CA. Private keys never leave the machine that made them.
- Renewal: siem-api renews node certificates at 30 days left over the existing mutual-TLS link; a
  health alert if a certificate is under 14 days and not renewed.
- A client CA can replace ours (import on the Nodes page) for clients whose policy requires it.
- Files: `agent_tls.rs` (CA), a new `node_tls.rs` in siem-api, installers, Nodes page in the console.

### E3a One ClickHouse client builder — 2 days

Found 2026-12-09: ClickHouse clients are built in 11 places, several with a fixed
`http://localhost:8123` and no password (`archive.rs`, `redswarm_sources.rs`, `nodes.rs`,
`agent_commands.rs`, `db.rs` twice, `provigil-gateway` `lib.rs`, `provigil-common` `clickhouse.rs` and
`ai.rs`, NDR engine `storage/clickhouse.rs` and `ai/rag.rs`). Those fixed ones already break in the
split shape. Two crate versions are in use: 0.13 (siem-api) and 0.11 (`provigil-common`, NDR engine,
on the older HTTP stack with native TLS).

- Move `provigil-common` and the NDR engine to `clickhouse` 0.13, so there is one HTTP stack and one
  TLS library (rustls) everywhere.
- One builder, `provigil_common::clickhouse::client()`: reads `CLICKHOUSE_URL/USER/PASSWORD` and, for
  `https://`, `CLICKHOUSE_CA/CERT/KEY`; builds a rustls connector (TLS 1.3, cipher order of §3, only
  the install CA trusted, client certificate presented) and passes it with `Client::with_http_client`.
- Every call site above uses it; no other place may build a ClickHouse client (a test fails on
  `Client::default()` outside the builder).

### E3 ClickHouse TLS — 2 days

Status 2026-12-09: **built**. `provigil_common::clickhouse::connect` gives every `https://` URL
mutual TLS (rustls with ring, TLS 1.3 only, AES-256-GCM then ChaCha20-Poly1305, only the Node CA
trusted, the client certificate re-read when its file changes, so a renewal needs no restart);
`http://` stays plain for loopback; a broken TLS set-up fails closed (no plain fallback). Files from
`CLICKHOUSE_CA/CERT/KEY`, else siem-api's `data/tls/nodes/`. A data lake node with a certificate
listens on 8443, 9440 and 9010 (copies between nodes; 9009 is switched off, ClickHouse allows only
one), client certificate required. The master reaches a node on 8443 as soon as it reports
`tls_until`; the cluster settings switch to `9440` + `<secure>1</secure>` once every data lake node
that is up has one. `provigil-node.sh close-plain` closes 8123 to the master afterwards. Tested: a
TLS server that demands a client certificate sees TLS 1.3, AES-256-GCM and the master's name; a
server signed by another CA is refused before a request is sent (`node_tls.rs` tests). Not yet run
against a real multi-node install. Keeper (9181, 9234) carries only coordination data and stays
plain inside the firewall zone.
- Server: HTTPS 8443 and secure native 9440 with the node certificate, `verificationMode strict`
  (mutual TLS), TLS 1.3 only, cipher order of §3; cluster settings `<secure>1</secure>` between
  nodes.
- siem-api: `clickhouse` crate feature `rustls-tls`; with `CLICKHOUSE_URL=https://…` it trusts only
  the install CA (`CLICKHOUSE_CA`) and presents its client certificate (`CLICKHOUSE_CERT`/`_KEY`);
  `http://127.0.0.1…` stays plain. The client is built in one place (`db.rs`), so every query and
  every client database uses it.
- NDR engine and `provigil-common` (`clickhouse` 0.11): the same feature and settings.
- Migration of a running install: plain and TLS ports listen together; the master switches to TLS;
  the plain port is closed by the next installer run (`--close-plain`).

### E4 Valkey and AI node TLS — 1 day
- Valkey `tls-port 6380`, `tls-auth-clients yes`; siem-api `redis` crate feature `tokio-rustls-comp`,
  `VALKEY_URL=rediss://…`.
- AI node behind HTTPS with mutual TLS; siem-api's AI client trusts the install CA.

### E5 Least privilege — 2 days

Status 2026-12-09: **partly built**; not yet tested against a running ClickHouse.
- Per client: each client database `ndr_<id>` has its own user `pv_ndr_<id>` (`db.rs`
  `ensure_tenant_user`, made when the client's tables are set up at each start), granted
  everything inside that database and `SELECT` on `ndr.siem_threat_intel`, nothing else (no other
  database, no users, files, URLs, other servers). Its password is random, made at every start and
  kept only in siem-api's memory (nothing stored, nothing to leak or rotate). All of the client's
  queries (`tenant_client`) run as it. The default tenant (`ndr`, also the shared database) keeps
  the service user. If the user cannot be set up, the client's queries run as the service user and
  an error is logged (availability over a hard stop; decided). On a cluster the user is made
  `ON CLUSTER`; a data lake node that joins later gets the users it lacks from the schema sync
  (`nodes.rs` `missing_user_statements`) with a password nobody needs (servers pass queries on
  under the cluster secret).
- Services: the data lake's daily backup runs as `provigil_backup` (`SELECT, SHOW, BACKUP`, this
  machine only, password in a root-only client file); the built-in `default` user is this machine
  only and used by the installer and restores (the "admin" user of the plan). Not built:
  separate `provigil_api` / `provigil_ndr` users in the cloud stack: the NDR engine creates and
  drops client databases, runs `BACKUP` and reads `file()`, so its grant list needs a run of the
  NDR stack to get right; until then the services share the `ndr` user.
- Passwords: every service reads the ClickHouse password through
  `provigil_common::clickhouse::password()`: `CLICKHOUSE_PASSWORD`, else the file
  `CLICKHOUSE_PASSWORD_FILE` names (Docker secret), else the systemd credential
  `clickhouse_password` (`LoadCredentialEncrypted=`, TPM-sealed). Not done: the installers still
  write the password into `.env`; moving them to Docker secrets / systemd credentials is next.
- ClickHouse users: `provigil_api` (siem-api), `provigil_ndr` (NDR engine), `provigil_backup`
  (read only), `provigil_admin` (installer only, not used at run time).
- Managed service: one ClickHouse user per client database (`ndr_<id>`), granted only that database;
  siem-api uses the client's user for that client's queries (`tenant_client`), the service user only
  for shared tables. A query bug can then not read another client's data.
- Passwords stored sealed (`secrets.rs`), never in plain settings files after install.

### E6 Encryption at rest — 1 day
- Installers check and offer disk encryption: BitLocker (XTS-AES-256, TPM unlock) on Windows; LUKS
  with TPM unlock (Clevis) on Linux; for clouds, the provider's disk encryption with a KMS key.
- The recovery key is shown once and the admin must confirm it is stored; it is never kept by us.
- Self-encrypting drives (Opal) accepted as an alternative on machines without AES acceleration.
- Archive: bucket default encryption with a KMS key (`provigil-retention.md` R1 settings check it and
  warn when missing).
- Health page: disk encryption state per node.

### E7 Hardware check, tests and benchmarks — 2 days
- Installer: CPU check (AES-NI / ARM AES) and a 2-second encryption speed test per node, shown on the
  Nodes page; a warning when a data lake node has no AES acceleration.
- Benchmarks on reference hardware, before and after: ingest rate, p95 search, CPU on master and
  data lake (targets in §4).
- Security tests: `testssl.sh` (or `openssl s_client`) against every TLS port: TLS 1.3 only, the two
  ciphers, client certificate required; a node with a certificate from another CA is refused; an
  expired certificate is refused and alerted; a port scan per §E1; packet capture between master and
  data lake shows no readable text.

## 6. Order and effort

| Order | Phase | Effort | Why this order |
|---|---|---|---|
| 1 | E1 Network zone | 2 d | Biggest hole, no performance cost |
| 2 | E2 CA and certificates | 3 d | Needed by E3 and E4 |
| 3 | E3a One client builder, E3 ClickHouse TLS | 4 d | The plain master ↔ data lake link is the real gap today; fixed localhost clients break the split shape |
| 4 | E5 Least privilege | 2 d | Hard walls between clients for the managed service |
| 5 | E6 At rest | 1 d | Stolen disks and backups |
| 6 | E4 Valkey and AI node | 1 d | Smaller data volume |
| 7 | E7 Checks and benchmarks | 2 d | Proves the targets |
| | **Total** | **~15 working days** | Fits before v1.0 |

## 7. What this does not cover

A compromised siem-api holds the keys and can read what it serves; that is handled by least
privilege (E5), MFA, audit logs and keeping the master patched, not by encryption.

## 8. Acceptance

- No database, cache or AI port reachable except from its allowed peers.
- Every cross-machine link: TLS 1.3, AES-256-GCM or ChaCha20-Poly1305, client certificate required.
- Every data disk and the archive encrypted; recovery keys held by the client.
- Ingest and p95 search within 5% of the unencrypted baseline; master CPU + < 3% at 500 PCs.
- An install upgraded from plain to TLS without losing events.

## 9. Decisions (owner delegated)

- TLS 1.3 only between our own components (we control both ends); TLS 1.2 nowhere internally.
- Mutual TLS over a VPN or WireGuard: built into ClickHouse and Valkey, identifies each service, one
  less service to run on Windows and Linux nodes.
- One CA per install (not one shared CA for all clients); a client CA can replace it.
- No app-level encryption of event data.
