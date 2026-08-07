# NetGuard AI

NetGuard AI is an offline network-flow anomaly detection and evaluation toolkit. It
aggregates NetFlow/IPFIX-style records into behavioral time windows, scores them with
an Isolation Forest and an adaptive-rule baseline, and produces operator-facing reports.
Exporter, observation-domain, and interface context are preserved throughout the
pipeline. The system analyzes flow metadata only; it does not inspect packet payloads
or perform automated response actions.

## Capabilities

- flow ingestion and validation;
- five-minute behavioral feature engineering per source device;
- unsupervised Isolation Forest training when attack labels are scarce;
- conventional quantile/MAD threshold rules as a baseline;
- precision, recall, F1, false-positive, and false-negative comparison;
- a searchable self-contained report plus a five-minute operational dashboard;
- persistent, idempotent SQLite alert history and static JSON status/alert endpoints;
- correlation of recurring candidate windows into a smaller promoted investigation queue;
- destination/port evidence drill-down plus durable analyst ownership, notes, and dispositions;
- optional deterministic IP pseudonymization;
- independent attribution and summaries for multiple switch exporters;
- optional inventory enrichment with site, device role, interface, VLAN, neighbor,
  and criticality context;
- direct processing of closed `nfcapd` ranges through installed `nfdump`; and
- a reproducible labelled experiment with port-scan, bulk-transfer, and UDP-flood
  patterns.

The included experiment evaluates whether the learned detector provides additional
useful detections relative to the rule baseline. Results are reported separately for
both detectors and their union so that recall and false-positive costs remain visible.

## Installation and quick start

Python 3.10 or newer is required.

Linux and macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
netguard-ai run-demo --output-dir outputs/demo
```

Windows PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
netguard-ai run-demo --output-dir outputs\demo
```

Open `outputs/demo/report.html`. The command creates the raw synthetic flow file,
the trained model, scored windows, a per-switch summary, evaluation metrics, and the report.

Run the test suite with:

```console
python -m pytest -q
```

If `py` is unavailable on Windows, use the full path to a Python 3.10 or newer
executable for the first command.

## Input CSV contract

One row represents one unidirectional network flow. Required columns are:

| Column | Meaning | Example |
|---|---|---|
| `timestamp` | Start/end time parseable as an ISO timestamp | `2026-01-12T08:00:00Z` |
| `src_ip` | Source address | `10.20.0.17` |
| `dst_ip` | Destination address | `203.0.113.77` |
| `src_port` | Source transport port | `51822` |
| `dst_port` | Destination transport port | `443` |
| `protocol` | `TCP`, `UDP`, `ICMP`, or IP protocol number | `TCP` |
| `bytes` | Flow byte count | `4096` |
| `packets` | Flow packet count | `8` |
| `duration_ms` | Flow duration in milliseconds | `231` |

For switch attribution, the following optional columns are strongly recommended:

| Column | Meaning | Example |
|---|---|---|
| `exporter_id` | Exporting switch/router address or stable collector ID | `10.255.0.12` |
| `exporter_name` | Human-readable inventory name | `SW-ACCESS-B` |
| `observation_domain_id` | NetFlow v9 Source ID or IPFIX Observation Domain ID | `102` |
| `input_interface` | Ingress SNMP ifIndex exported with the flow | `122` |
| `output_interface` | Egress SNMP ifIndex exported with the flow | `48` |

For experiments, an optional `label` column uses `0` for normal and `1` for a
known incident. Common aliases such as `srcaddr`, `dstaddr`, `srcport`, `dstport`,
`proto`, `octets`, and `pkts` are normalized automatically. A real export may need
a small mapping addition in `src/netguard_ai/schema.py`.

### Multiple switches and one collector

Many switches can export to the same collector. NetFlow identifies traffic endpoints,
but a source IP alone does not identify which switch observed the flow. The collector
must retain the exporter's transport/source address and, when available, the NetFlow v9
Source ID or IPFIX Observation Domain ID plus ingress/egress ifIndex fields. NetGuard AI
uses `exporter_id + observation_domain_id + input_interface + src_ip + window_start` as
the observation identity, so different switches are never silently merged.

If exporter fields are absent, the software assigns `unknown-exporter` and can still
perform endpoint anomaly detection, but it cannot accurately attribute an alert to a
switch. Flows observed at two switches may legitimately appear twice; the report keeps
them as separate observation points rather than summing them into an inflated
network-wide total.

### Inventory and topology context

Start from `examples/switch_inventory.csv` to translate exporter/domain/ifIndex keys into
operator-friendly context. Exporter-wide rows provide switch defaults; rows containing
an observation domain and/or ingress ifIndex override interface details. Pass the mapping
with `--inventory`. Environment-specific inventory may be sensitive and should normally
remain outside version control.

Inventory values enrich the report but are not model features. NetGuard therefore does
not train on arbitrary switch names, VLAN labels, or site strings.

## Real-data workflow

Use a reviewed, representative baseline period without known incidents for
training. Do not mix future test traffic into this period.

```bash
netguard-ai train \
  --input data/baseline.csv \
  --model artifacts/network_model.joblib \
  --window 5min \
  --contamination 0.03

netguard-ai score \
  --input data/observation.csv \
  --model artifacts/network_model.joblib \
  --output outputs/network_scored.csv

netguard-ai report \
  --scored outputs/network_scored.csv \
  --output outputs/network_report.html
```

For pseudonymized output, pass the same private random salt to both `train` and
`score` using `--anonymize-salt`. Do not commit the salt or raw network addresses.
Restrict raw data access and follow the applicable authorization and retention policy.

### nfdump integration

Export nfdump records as newline-delimited JSON, then convert them to the NetGuard CSV
schema. Use the timezone configured on the collector when nfdump timestamps do not
contain an explicit UTC offset:

```bash
nfdump -r /var/cache/nfdump/nfcapd.202604090005 -o ndjson > flows.ndjson
netguard-ai convert-nfdump \
  --input flows.ndjson \
  --output data/flows.csv \
  --timezone Asia/Kolkata
```

The converter uses nfdump's flow start time when valid and falls back to the collector's
receive time when an exporter reports a zero/epoch timestamp. Numeric IP protocols are
mapped to `TCP`, `UDP`, and `ICMP`. Exporter identity is retained when present; missing
observation-domain or interface fields receive explicit fallback values.

For a chronological experiment, export an earlier baseline and a later observation
period as separate NDJSON files, then run:

```bash
netguard-ai run-nfdump-pipeline \
  --baseline baseline.ndjson \
  --observation observation.ndjson \
  --output-dir outputs/nfdump \
  --timezone Asia/Kolkata
```

This writes the converted inputs, trained model, scored observation windows,
per-exporter summary, pipeline summary, and HTML report. The baseline and observation
periods must not overlap. Without incident labels, alert counts describe model behavior
but cannot be interpreted as precision, recall, or confirmed attacks.

With direct access to closed NfSen capture files and an installed `nfdump`, export and run
the complete chronological pipeline in one command:

```bash
netguard-ai run-capture-pipeline \
  --baseline-range /data/nfsen/profiles-data/live/default/2026/03/25/nfcapd.202603250700:nfcapd.202603250715 \
  --observation-range /data/nfsen/profiles-data/live/default/2026/03/25/nfcapd.202603250720:nfcapd.202603250735 \
  --output-dir outputs/collector-run \
  --timezone Asia/Kolkata \
  --inventory examples/switch_inventory.csv
```

Never process `nfcapd.current.*`, because it is still being written.

### Five-minute live operation

On the collector, `bootstrap-live` trains an initial model from reviewed closed files.
The `live-cycle` command then discovers only unprocessed closed files, scores them,
retains alert history in SQLite, and publishes an Apache-ready dashboard plus JSON APIs.
It is designed to run from the included systemd timer rather than a resident web
application. See [Live operations](docs/LIVE_OPERATIONS.md) for deployment and recovery
details. For the guarded collector upgrade, backup, verification, browser check, and
acceptance record, follow [the NetPC integration gate](docs/NETPC_INTEGRATION.md).

When exporter clocks are not yet synchronized, live operation defaults to collector
receive time. This keeps fresh records in the correct five-minute window without
discarding exporter timestamps used to calculate flow duration.

## Methodology and interpretation

Each source device is summarized per time window using flow count, byte and packet
volume, address/port diversity, duration, per-flow ratios, and protocol ratios.
The Isolation Forest learns which combinations are rare. The rule baseline learns
high-end thresholds from the same clean baseline using the larger of a 99.5th
percentile and a robust median/MAD limit.

Three detector outputs are recorded:

- `model_alert`: learned multivariate anomaly;
- `rule_alert`: an interpretable threshold breach, with reasons; and
- `combined_alert`: operational union used for triage.

Train and evaluate in chronological order. During a real-network pilot, reviewed alert
windows should be labelled as useful or not useful. Evaluation should include precision,
daily alert volume, mean review time, and examples missed by each method. Accuracy alone
is insufficient because normal windows dominate the dataset.

## Important limitations

- NAT, DHCP churn, exporter sampling, maintenance, schedule changes, and backups
  can all create false positives.
- An unsupervised anomaly is unusual behavior, not a vulnerability or intrusion.
- The demo data establishes reproducibility, not performance on a production network.
- Vulnerability scanning is outside this model. Perform only explicitly authorized
  scans and keep those findings separate from anomaly-detection results.
- Retraining should be reviewed and versioned; automatically learning from an
  incident can normalize malicious behavior.

See [docs/PROJECT_PROPOSAL.md](docs/PROJECT_PROPOSAL.md) for project scope and objectives,
[docs/SYNTHETIC_TOPOLOGY.md](docs/SYNTHETIC_TOPOLOGY.md) for the complete demo design,
[docs/FINAL_REPORT.md](docs/FINAL_REPORT.md) for the experiment report, and
[docs/EXPERIMENT_PROTOCOL.md](docs/EXPERIMENT_PROTOCOL.md) for the real-network
evaluation procedure. Operational references cover the
[collector pipeline](docs/COLLECTOR_PIPELINE.md),
[multi-exporter deployment](docs/MULTI_EXPORTER_DEPLOYMENT.md), and
[NfSen recovery](docs/NFSEN_RECOVERY.md). The scheduled dashboard, JSON endpoints,
SQLite history, and systemd timer are documented in
[live operations](docs/LIVE_OPERATIONS.md). Runtime snapshot boundaries and recovery
steps are in [backup and restore](docs/BACKUP_AND_RESTORE.md).
