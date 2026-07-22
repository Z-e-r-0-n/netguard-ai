# NetGuard AI

NetGuard AI is a complete synthetic-data project and an academically honest way to add a trained model to a practical
campus-network project. It learns ordinary device behavior from NetFlow/IPFIX
metadata, flags unusual time windows, and compares those alerts with a conventional
adaptive-rule baseline. It does **not** inspect payloads and does not claim that an
ML alert proves an attack.

## What the project demonstrates

- flow ingestion and validation;
- five-minute behavioral feature engineering per source device;
- unsupervised Isolation Forest training when attack labels are scarce;
- conventional quantile/MAD threshold rules as a baseline;
- precision, recall, F1, false-positive, and false-negative comparison;
- a self-contained operator report with alert reasons;
- optional deterministic IP pseudonymization;
- independent attribution and summaries for multiple switch exporters; and
- a reproducible labelled experiment with port-scan, bulk-transfer, and UDP-flood
  patterns.

The research question is not "Can AI replace the sysadmin?" It is:

> Does unsupervised anomaly detection over flow metadata provide useful additional
> detections at an acceptable false-positive rate compared with conventional rules
> in a small campus network?

That question remains valid if the final answer is "only in a narrow set of cases."

## Quick start (Windows PowerShell)

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
netguard-ai run-demo --output-dir outputs\demo
```

Open `outputs/demo/report.html`. The command creates the raw synthetic flow file,
the trained model, scored windows, a per-switch summary, evaluation metrics, and the report.

Run tests with:

```powershell
python -m pytest -q
```

If `py` is unavailable, install Python 3.10 or newer and use its full executable
path for the first command.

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
perform endpoint anomaly detection, but it cannot truthfully attribute an alert to a
switch. Flows observed at two switches may legitimately appear twice; the report keeps
them as separate observation points rather than summing them into an inflated
network-wide total.

## Real-data workflow

Use a reviewed, representative baseline period without known incidents for
training. Do not mix future test traffic into this period.

```powershell
netguard-ai train `
  --input data\baseline.csv `
  --model artifacts\campus_model.joblib `
  --window 5min `
  --contamination 0.03

netguard-ai score `
  --input data\observation.csv `
  --model artifacts\campus_model.joblib `
  --output outputs\campus_scored.csv

netguard-ai report `
  --scored outputs\campus_scored.csv `
  --output outputs\campus_report.html
```

For pseudonymized research output, pass the same private random salt to both
`train` and `score` using `--anonymize-salt`. Do not commit the salt or raw campus
addresses. Restrict raw data access and follow college approval/retention policy.

## Methodology and interpretation

Each source device is summarized per time window using flow count, byte and packet
volume, address/port diversity, duration, per-flow ratios, and protocol ratios.
The Isolation Forest learns which combinations are rare. The rule baseline learns
high-end thresholds from the same clean baseline using the larger of a 99.5th
percentile and a robust median/MAD limit.

Three outputs are retained rather than hiding disagreement:

- `model_alert`: learned multivariate anomaly;
- `rule_alert`: an interpretable threshold breach, with reasons; and
- `combined_alert`: operational union used for triage.

Train and evaluate in chronological order. For a real pilot, have the sysadmin label
reviewed alert windows as useful/not useful, then report precision, alert volume per
day, mean review time, and examples missed by each method. Do not report accuracy
alone because normal windows dominate the dataset.

## Important limitations

- NAT, DHCP churn, exporter sampling, maintenance, academic schedules, and backups
  can all create false positives.
- An unsupervised anomaly is unusual behavior, not a vulnerability or intrusion.
- The demo data proves that the software is reproducible, not that it performs the
  same way on the college network.
- Vulnerability scanning is outside this model. Perform only explicitly authorized
  scans and keep those findings separate from anomaly-detection results.
- Retraining should be reviewed and versioned; automatically learning from an
  incident can normalize malicious behavior.

See [docs/PROJECT_PROPOSAL.md](docs/PROJECT_PROPOSAL.md) for a committee-ready scope,
[docs/SYNTHETIC_TOPOLOGY.md](docs/SYNTHETIC_TOPOLOGY.md) for the complete demo design,
[docs/FINAL_REPORT.md](docs/FINAL_REPORT.md) for the completed write-up, and
[docs/EXPERIMENT_PROTOCOL.md](docs/EXPERIMENT_PROTOCOL.md) for a possible real pilot.
