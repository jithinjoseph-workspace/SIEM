# NDR machine learning

Built 2026-12-09 for OETC tender 138/2026, row 1.2 of `tender-oetc-138-gap.md`.

Code:
- `ndr/rust/ndr-engine/src/ml/algo.rs`: the algorithms.
- `ndr/rust/ndr-engine/src/ml/mod.rs`: features, the runs, storage and the API.
- `ndr-ui/src/pages/analyst/ml/`: the console page.

## What it does

The engine that holds the leader role runs this every hour for each client. The first run is 5 minutes after start.

1. **Host features.** For each internal host with 10 or more connections in the last 24 hours, it builds 12 numbers from the Zeek logs in `ndr_events`:
   - connections
   - bytes sent
   - bytes received
   - distinct destinations
   - destination ports
   - external destinations
   - failed-connection share (S0, REJ and similar states)
   - night share (23:00–05:00 UTC)
   - DNS lookups
   - share of lookups for names that do not exist
   - application protocols
   - remote-admin and Windows sessions (rdp, ssh, smb, dce_rpc, kerberos, ntlm)

   Counts use a log scale, so a host with ten times the traffic counts as one step further, not ten. Each feature is then scaled robustly (median and MAD) across the client's hosts. Each spread has a floor, so that a network where every host is alike does not turn tiny differences into huge scores.
2. **Unsupervised anomaly score.** An isolation forest (100 trees, 256 samples each) scores each host from 0 to 1; 0.5 is ordinary. A host is anomalous from **0.62**.
3. **Peer groups.** K-means++ groups the hosts. The number of groups, up to 8, is chosen by silhouette, measured on at most 2,000 hosts. A host is a **peer outlier** if its group has 5 or more hosts and the host is further from the group's centre than both 1.5 × the group's 95th-percentile distance and 3.
4. **Reasons.** Each reason is a feature 3 or more robust standard deviations above the client's typical host, written in plain words next to the typical value. A host shows its top 3 reasons, for example "sent 8.4 GB (a typical host here: 3.5 MB)".
5. **Detection.** A host that is anomalous or a peer outlier, **and** has at least one reason, becomes an NDR detection:
   - correlation status `ml`;
   - tags `ml_anomaly` and `ml_peer_outlier`;
   - one per host per day, with community id `ml-<ip>-<yyyymmdd>`;
   - score 50–85.
6. **Anomaly grouping.** DBSCAN (eps 3, at least 2 hosts) runs over the flagged hosts. Hosts flagged in the same way get the same `anomaly_group` and a reason saying they are possibly one incident.
7. **Supervised model ("is this detection real?").**
   - **Training data:** logistic regression (L2 penalty, 300 epochs) on the client's detections whose case was closed as a true or false positive. The verdicts come from `incident_outcomes`.
   - **Inputs:** score, threat intel, number of Sigma rules, number of tags, Suricata rule, corroborated, external destination, night, and behavioural (ML or multi-flow).
   - **When it trains:** only with 20 or more verdicts, including at least 5 of each kind.
   - **Accuracy:** 5-fold cross-validated accuracy is stored with the model.
   - **Output:** it predicts how likely each detection of the last 24 hours that has no verdict is to be real.

## Storage

All tables are per client, created from `ndr/config/clickhouse/init.sql`.

| Table | Holds | Kept |
|---|---|---|
| `ml_host_scores` | each host's score, group, distance, outlier flag, anomaly group, features (JSON), reasons per run | 30 days |
| `ml_models` | model name, trained at, examples, positives, cross-validated accuracy, weights (JSON) | 90 days |
| `ml_hit_predictions` | detection community id, probability, model time | 30 days |

## API

- `GET /api/ml/hosts`: the latest run, with the hosts (at most 500, most anomalous first) and the peer groups. Each group comes with its size and the median of each feature.
- `GET /api/ml/model`: the newest model, or what it still needs, and its predictions, most likely real first (at most 200).

## Console

The Network menu has a **Machine Learning** page (permission `alerts`) with three tabs:
- **Hosts:** flagged or all hosts, with the anomaly bar, peer group, outlier and incident tags, reasons, and all 12 features.
- **Peer groups:** each group's typical host.
- **Detection model:** the model's accuracy, its weights, and the predictions.

## Design choices

- **Our own code, no ML library.** The algorithms are short (about 300 lines). An ML crate would add a large dependency tree and native BLAS builds to the engine image. The `rand` crate is already a dependency. Seeds are fixed, so a run is repeatable.
- **Runs in the engine, on the leader, not on the AI node.** The work is small: 20,000 hosts × 12 features fit in memory and train in seconds. Running it here keeps the data in ClickHouse, with no new service. It moves to the AI node if clients grow past that.
- **Isolation forest, not fixed thresholds.** It needs no labels and no per-feature limits, and it works the same for a 30-host office and a 10,000-host site.
- **A reason is required for an alert.** A score alone is not actionable, and the tender asks for plain-language reasons.
- **Logistic regression for the supervised model.** Few labels are expected (tens to hundreds of verdicts), so a model with few parameters and readable weights fits better than trees or neural networks. Analysts can see what it weighs.
- **Predictions are shown, not acted on.** Triage ordering stays as it is until clients have enough verdicts for the model to be trusted (`shortcut:` comment in `run_supervised`).

## Not done yet

- **Per-user scoring and user clustering:** with UEBA (gap row 2.1).
- **Using predictions in triage order and playbooks.**

## Part 2: build your own model (gap row 4.4)

A client admin builds their own host models on the Machine Learning page. The code is in `ndr-engine/src/ml/custom.rs` and the console part in `ndr-ui/src/pages/analyst/ml/model-builder.ts`.

- **Features**: 1 to 16 of them. Pick any of the 12 built-in features, or define your own measure: a count of events, distinct destinations, distinct ports, or bytes sent or received. A measure can be narrowed to one Zeek log, one destination port, internet destinations only, or failed connections only. The server builds the SQL from these choices; the console never sends SQL, and the log name may only hold `a-z`, `0-9` and `_`.
- **Algorithm**:
  - *isolation forest*: flags hosts that are unusual among all the client's hosts. The default threshold is 0.62.
  - *peer groups*: k-means, with k chosen by silhouette. Flags hosts far from their group's centre, measured in times the group's 95th-percentile distance (default 1.5). A host in a group of fewer than 5, often alone, is measured against the nearest real group.
- **Window**: the last 24 hours or 7 days. Only internal hosts with at least *n* connections count, and at least 20 hosts are needed.
- **Preview** (`POST /api/ml/custom-models/preview`) runs the model now on the client's data and stores nothing. It returns the flagged hosts with their score and reasons: features 3 or more robust standard deviations above the typical host.
- **Hourly run**: enabled models run with the hourly ML pass. The last run (hosts scored, top 200 flagged) is kept with the model. With *flagged hosts become detections* on, at most 50 hosts per run become detections tagged `custom-model` and `model:<name>`, one per host per model per day (`cm-<model>-<ip>-<day>`).
- **Storage**: the client's own `settings` table, key `ml_custom_models`, at most 20 models. No new table was needed.
- **API**: `GET|PUT /api/ml/custom-models` (PUT by a client admin only) and `POST /api/ml/custom-models/preview`.

Tested: the scoring check (40 ordinary hosts and one outlier) was run on its own against `ml/algo.rs`. Both algorithms flag only the outlier; the peer-group run first showed the single-host group problem, which was then fixed. The feature SQL was run on ClickHouse.
