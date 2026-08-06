# NetGuard AI Technical Manual

This manual describes the system architecture, input schema, feature pipeline,
detection methods, command-line interface, outputs, operational workflow, and
interpretation limits.

## 1. System overview

NetGuard AI is a comparative network-flow anomaly-detection experiment. It accepts
NetFlow/IPFIX-style CSV records, summarizes them into five-minute behavior windows,
trains an unsupervised Isolation Forest on an earlier normal period, fits conventional
statistical thresholds to the same period, and scores later traffic with both methods.
It preserves which switch exporter and ingress interface observed each source. The
project then generates scored CSV files, comparative metrics, per-switch summaries,
and an HTML report. A complete synthetic three-switch network is included so the
experiment can be reproduced without access to a real campus network.

The evaluation measures whether the trained model provides useful additional signal
compared with traditional rules. All detections remain advisory and require contextual
review by an operator.

## 2. Important terminology

### Packet versus flow

A packet is one transmitted unit of network data. A flow record is a summary of a
sequence of packets sharing properties such as source address, destination address,
ports, and protocol. This project processes **flow records**, not raw packets and not
packet payloads.

A typical flow row says something like:

> At 08:02:15, source 10.20.10.17 sent 18 TCP packets totaling 9,400 bytes from port
> 53122 to destination 192.0.2.10 port 443. SW-ACCESS-A observed it on ifIndex 117.

The contents of those packets are not inspected.

### Exporter

An exporter is the switch, router, firewall, or probe that observed traffic and sent
flow records to the collector. Multiple exporters can send to one collector.

### Collector

The collector receives flow export messages and stores decoded records. NetGuard AI
does not implement the UDP/IPFIX collector itself; it starts from a CSV exported by a
collector or from its built-in synthetic generator.

### Observation domain

The observation-domain ID separates flow-observation contexts belonging to an
exporter. In NetFlow v9 an equivalent value is commonly called Source ID; in IPFIX it
is the Observation Domain ID.

### ifIndex

`input_interface` and `output_interface` normally contain SNMP interface indexes local
to the exporting device. An ifIndex identifies an interface in the switch's own
interface table; it is not globally meaningful without the exporter identity.

## 3. Implemented components

The repository contains these functional parts:

1. A deterministic synthetic multi-switch flow generator.
2. CSV schema validation and common field-name normalization.
3. Optional deterministic pseudonymization of addresses.
4. Exporter-aware five-minute feature aggregation.
5. Isolation Forest model training and persistence.
6. A conventional robust-threshold detector used as a control.
7. Model, rule, combined-alert, and severity scoring.
8. Evaluation using precision, recall, F1, accuracy, and a confusion matrix.
9. Per-switch summary generation.
10. A self-contained HTML report.
11. A command-line interface for the complete workflow.
12. Automated tests, including a test that separate exporters are not merged.
13. Proposal, experiment protocol, synthetic-topology description, and final report.

## 4. End-to-end data flow

```text
Raw collector CSV or synthetic generator
                 |
                 v
       Schema normalization
       - validate required fields
       - parse timestamps as UTC
       - normalize aliases and types
       - retain exporter context
                 |
                 v
       Five-minute aggregation
       - one row per exporter/interface/source/window
       - calculate 13 behavior features
                 |
        +--------+---------+
        |                  |
        v                  v
 Isolation Forest    Adaptive rule baseline
 trained on normal   fitted on same baseline
 behavior            distribution
        |                  |
        +--------+---------+
                 v
       Score later observation windows
       - model alert and score
       - rule alert, ratio, and reasons
       - combined alert and severity
                 |
                 v
       CSV + JSON + switch summary + HTML report
```

## 5. Input schema

The input must be a CSV with one unidirectional flow per row.

### 5.1 Required fields

| Field | Accepted value | Meaning | Example |
|---|---|---|---|
| `timestamp` | Date/time parseable by pandas | Time associated with the flow | `2026-01-12T08:02:15Z` |
| `src_ip` | String | Source IP address | `10.20.10.17` |
| `dst_ip` | String | Destination IP address | `192.0.2.10` |
| `src_port` | Non-negative number | Source TCP/UDP port | `53122` |
| `dst_port` | Non-negative number | Destination TCP/UDP port | `443` |
| `protocol` | Name or IP protocol number | Transport/network protocol | `TCP`, `UDP`, `ICMP`, `6`, `17`, or `1` |
| `bytes` | Non-negative number | Bytes represented by the flow | `9400` |
| `packets` | Non-negative number | Packets represented by the flow | `18` |
| `duration_ms` | Non-negative number | Flow duration in milliseconds | `231` |

Rows with invalid timestamps are discarded. Numeric parse failures become zero and
negative numeric values are clipped to zero. An input containing no valid timestamps
is rejected.

### 5.2 Strongly recommended exporter fields

These fields are optional in the program so a single-exporter CSV can still run, but
they are necessary for accurate multi-switch attribution.

| Field | Meaning | Default if missing | Example |
|---|---|---|---|
| `exporter_id` | Stable exporter address or ID | `unknown-exporter` | `10.255.0.11` |
| `exporter_name` | Readable inventory name | Same as exporter ID | `SW-ACCESS-A` |
| `observation_domain_id` | NetFlow Source ID/IPFIX domain | `0` | `101` |
| `input_interface` | Ingress SNMP ifIndex | `unknown` | `117` |
| `output_interface` | Egress SNMP ifIndex | `unknown` | `48` |

`output_interface` is retained in normalized raw flows but is not currently part of
the aggregation key or feature vector. The source behavior is attributed to the
exporter and ingress interface.

### 5.3 Optional experimental fields

| Field | Meaning |
|---|---|
| `label` | Ground truth: `0` for normal and `1` for an incident |
| `attack_type` | Human-readable synthetic/experimental event name |

Labels are not required for training or operational scoring. They are required only
to calculate evaluation metrics. For maximum clarity, use numeric `0` and `1`. String
values `normal`, `benign`, `false`, and `no` are interpreted as normal; other strings
are treated as incidents.

### 5.4 Recognized field aliases

The normalizer accepts several common collector names:

| Canonical field | Recognized aliases |
|---|---|
| `timestamp` | `ts`, `time`, `date_first_seen` |
| `src_ip` | `srcaddr`, `srcaddr4`, `source_ip` |
| `dst_ip` | `dstaddr`, `dstaddr4`, `destination_ip` |
| `src_port` | `srcport`, `source_port` |
| `dst_port` | `dstport`, `destination_port` |
| `protocol` | `proto` |
| `bytes` | `bytes_in`, `in_bytes`, `octets` |
| `packets` | `pkts`, `in_pkts` |
| `duration_ms` | `duration` |
| `exporter_id` | `exporter`, `exporter_ip`, `router_ip`, `exporter_address`, `host` |
| `exporter_name` | `switch_name`, `router_name`, `ident` |
| `observation_domain_id` | `source_id`, `observation_domain`, `observationdomainid` |
| `input_interface` | `input_snmp`, `in_if`, `ingress_interface` |
| `output_interface` | `output_snmp`, `out_if`, `egress_interface` |

Column names are converted to lowercase before alias matching.

## 6. How multiple switches are separated

The aggregation identity is:

```text
window_start
+ exporter_id
+ exporter_name
+ observation_domain_id
+ input_interface
+ src_ip
```

This means the same `src_ip` seen by two switches creates two different observation
rows. The project never assumes that a source IP identifies the observing switch.

The result should be read as:

> This switch/exporter observed this source's behavior on this ingress ifIndex during
> this time window.

It does **not** always mean that the source is physically connected to that exact port.
The interface could be a trunk, routed uplink, port-channel member, virtual interface,
or another observation point. The optional inventory CSV maps exporter/domain/ifIndex
keys to authorized switch and interface context. That context improves attribution but
does not prove that an endpoint is physically connected to the observed port.

If two switches observe the same routed traffic, two records can exist. The system
keeps the exporter-specific observations separate. It does not currently perform
cross-switch path correlation or flow deduplication.

## 7. Time-window aggregation

Raw flows are not scored directly. They are grouped into five-minute windows by
default. For example, flows at 10:01, 10:02, and 10:04 for the same observation key
contribute to the window starting at 10:00.

Five minutes is a compromise:

- Short windows react faster but have noisier, sparser behavior.
- Long windows are more stable but can hide short attacks and delay detection.

The window is configurable, and the same window should be used for training and
scoring. The saved model remembers its training window.

## 8. The 13 model features

Each aggregated observation row contains:

| Feature | Calculation | What a high value may suggest |
|---|---|---|
| `flow_count` | Number of flows | burst, scan, flood, busy service |
| `total_bytes` | Sum of bytes | bulk transfer, backup, exfiltration-like activity |
| `total_packets` | Sum of packets | high activity or flood |
| `unique_dst_ips` | Count of distinct destinations | host discovery or normal fanout |
| `unique_dst_ports` | Count of distinct destination ports | port scan or diverse applications |
| `unique_src_ports` | Count of distinct source ports | many connections or NAT-like behavior |
| `mean_duration_ms` | Mean flow duration | long sessions or changed application behavior |
| `bytes_per_packet` | total bytes / total packets | changed packet-size profile |
| `bytes_per_flow` | total bytes / flow count | unusually large flows |
| `packets_per_flow` | total packets / flow count | unusually long/heavy flows |
| `tcp_ratio` | Fraction of flows identified as TCP/6 | changed protocol mix |
| `udp_ratio` | Fraction identified as UDP/17 | DNS/NTP burst or UDP flood-like behavior |
| `icmp_ratio` | Fraction identified as ICMP/1 | diagnostics, discovery, or ICMP burst |

Zero denominators are protected by dividing by at least one. Infinite and missing
feature results are replaced with zero.

These are behavioral indicators, not proof of malicious activity. A legitimate backup
can resemble bulk exfiltration, and software deployment can resemble a traffic burst.

## 9. Isolation Forest model

### 9.1 Why this model was selected

Operational networks often lack a large, reliable set of labelled attacks. Isolation
Forest is unsupervised, so it can learn a baseline of ordinary feature combinations
without requiring attack labels.

Conceptually, the model builds randomized trees that repeatedly split feature values.
Rare observations tend to be isolated with fewer splits, so they receive a more
anomalous score.

### 9.2 Exact training pipeline

The saved scikit-learn pipeline performs:

1. Median imputation for missing features.
2. Robust scaling using medians and interquartile ranges.
3. Isolation Forest with:
   - 250 trees;
   - `max_samples="auto"`;
   - default contamination `0.03`;
   - random seed `42` by default;
   - all available CPU cores.

The contamination value is the assumed proportion of unusual training observations
and influences the alert threshold. It must be greater than zero and no more than 0.5.
The code requires at least 20 aggregated training windows.

If a `label` column exists and at least 20 normal windows are available, labelled
incident windows are excluded from training. In a true unsupervised dataset without
labels, the project assumes the selected baseline is mostly normal.

### 9.3 Model output

For each observation window:

- `model_score` is the negative Isolation Forest decision function. Larger values are
  more anomalous in this project. Scores are relative, not probabilities.
- `model_alert` is `1` when the Isolation Forest predicts an outlier and `0` otherwise.

A `model_score` of 0.2 does **not** mean a 20% chance of attack.

## 10. Traditional rule baseline

The project fits five adaptive rules to the same training period. This gives the model
a meaningful traditional control rather than comparing it with arbitrary fixed values.

| Rule reason | Source feature | Intended behavior |
|---|---|---|
| `high_flow_volume` | `flow_count` | unusually many flows |
| `high_byte_volume` | `total_bytes` | unusually high transferred volume |
| `destination_fanout` | `unique_dst_ips` | unusually many destinations |
| `possible_port_scan` | `unique_dst_ports` | unusually broad destination-port access |
| `large_flows` | `bytes_per_flow` | unusually large average flow |

### 10.1 Threshold calculation

For each rule feature, training calculates:

```text
quantile_limit = 99.5th percentile
robust_limit   = median + 6 x 1.4826 x median_absolute_deviation
threshold      = max(quantile_limit, robust_limit, 1.0)
```

The 99.5th percentile captures the high end of observed normal behavior. The median/MAD
term is resistant to a small number of extreme values. Taking the larger limit makes
the rule conservative. The minimum of 1.0 prevents zero thresholds.

### 10.2 Rule output

For every rule:

```text
ratio = current feature / learned threshold
```

- `rule_score` is the largest ratio across the five rules.
- `rule_alert` becomes `1` if any ratio is at least 1.0.
- `rule_reasons` lists every threshold crossed.

A rule score of 2.0 means the strongest rule feature is twice its learned threshold.
Unlike the model score, the rule score has an intuitive ratio interpretation.

## 11. Combined alert and severity logic

`combined_alert` is the union of the two detectors:

```text
combined_alert = model_alert OR rule_alert
```

Severity is assigned as follows:

| Condition | Severity |
|---|---|
| Both model and rules alert | `high` |
| Model alerts, or a rule exceeds 1.5 times its threshold | `medium` |
| A less extreme rule alone alerts | `low` |
| Neither detector alerts | `normal` |

This is triage priority, not a claim about actual incident impact. The combined union
increases sensitivity but inherits false positives from either detector.

## 12. Supported detections

The system can identify windows containing behaviors such as:

- unusually high flow counts;
- unusually high byte or packet volumes;
- contact with unusually many destinations;
- access to unusually many destination ports;
- unusually large average flows;
- unusual combinations of several features;
- changed TCP/UDP/ICMP behavior;
- the exporter, observation domain, ingress ifIndex, source, and time associated with
  the observation; and
- disagreement between a learned detector and traditional rules.

The synthetic experiment specifically evaluates:

1. A port-scan pattern.
2. A large exfiltration-like transfer pattern.
3. A UDP flood-like pattern.

The words "scan," "exfiltration-like," and "flood-like" describe behaviors. In real
traffic, administrator review would still be required.

## 13. Non-goals and interpretation limits

It does not automatically prove:

- that a device is compromised;
- that a vulnerability exists;
- the identity of a human user;
- packet contents or the transferred file;
- which CVE or exploit was used;
- that a large HTTPS transfer is exfiltration rather than a backup;
- that an ifIndex is a physical access port;
- the complete path taken through the network;
- that two exporters' similar records represent separate traffic; or
- that performance on synthetic data equals performance on a production network.

It also does not block hosts, change firewall rules, reconfigure switches, scan devices,
or retrain itself automatically.

## 14. Synthetic network and incidents

The generator creates three access switches feeding one collector:

| Switch | Exporter ID | Domain | Client subnet |
|---|---|---:|---|
| SW-ACCESS-A | `10.255.0.11` | 101 | `10.20.10.0/24` |
| SW-ACCESS-B | `10.255.0.12` | 102 | `10.20.20.0/24` |
| SW-ACCESS-C | `10.255.0.13` | 103 | `10.20.30.0/24` |

Normal traffic uses common service ports 53, 80, 123, 443, 445, and 993 with randomized
but repeatable flow sizes, packet counts, durations, sources, and destinations.

The default run lasts 180 minutes:

- Minutes 0-119: normal baseline used for training.
- Minutes 120-179: observation period used for testing.
- Minutes 125-129: scan by `10.20.20.250`, seen by SW-ACCESS-B.
- Minutes 145-149: bulk HTTPS transfer by `10.20.10.17`, seen by SW-ACCESS-A.
- Minutes 165-169: high-rate UDP/DNS-like traffic by `10.20.30.99`, seen by
  SW-ACCESS-C.

With five-minute aggregation, each incident produces one labelled positive window.
The default seed is 42, making the experiment reproducible.

## 15. Verified default results

The verified test set contains 361 observation windows, including three positive
incident windows.

| Detector | Precision | Recall | F1 | False positives | False negatives |
|---|---:|---:|---:|---:|---:|
| Isolation Forest | 0.2143 | 1.0000 | 0.3529 | 11 | 0 |
| Rule baseline | 0.6000 | 1.0000 | 0.7500 | 2 | 0 |
| Combined union | 0.2143 | 1.0000 | 0.3529 | 11 | 0 |

Interpretation:

- Both methods detected all three deliberately strong synthetic incidents.
- The rules created substantially fewer false positives.
- Adding the model's alerts to the rules did not improve recall in this experiment.
- Therefore, the default synthetic evidence favors the rule baseline.
- The model remains useful as a comparative research component and could be evaluated
  on subtler scenarios, but the results do not justify replacing traditional monitoring.

The default experiment therefore favors the rule baseline; the model does not provide
enough additional detection value to offset its higher false-positive count.

## 16. Output files

Running the full demo creates these files under `outputs/demo/`:

### `demo_netflow.csv`

The complete raw synthetic flow dataset. This is the input to the experiment.

### `netguard_model.joblib`

The serialized artifact containing:

- the imputer, scaler, and Isolation Forest;
- the five fitted rule thresholds;
- the ordered list of model features; and
- training metadata including date, number of windows, contamination, seed, time
  window, and demo cutoff.

Only load model artifacts you trust. `joblib`/pickle-style files can execute code while
loading and should not be accepted from untrusted sources.

### `scored_windows.csv`

One row per aggregated observation with identity fields, the 13 features, optional
label, rule outputs, model outputs, combined alert, and severity.

Important scored columns:

| Column | Interpretation |
|---|---|
| `window_start` | Start of the aggregated window |
| `exporter_id`, `exporter_name` | Switch/probe that observed the flow |
| `observation_domain_id` | Export stream/domain context |
| `input_interface` | Ingress ifIndex at the exporter |
| `src_ip` | Source whose behavior was summarized |
| `label` | Synthetic/experimental ground truth, if available |
| `rule_score` | Maximum threshold ratio |
| `rule_alert` | Conventional detector decision |
| `rule_reasons` | Thresholds that were crossed |
| `model_score` | Relative Isolation Forest anomaly score |
| `model_alert` | Isolation Forest outlier decision |
| `combined_alert` | Logical union of both decisions |
| `severity` | Triage classification |

### `switch_summary.csv`

Counts evaluated windows, model alerts, rule alerts, combined alerts, and labelled
incidents for each exporter and observation domain.

### `metrics.json`

Contains precision, recall, F1, accuracy, true positives, false positives, true
negatives, and false negatives for the model, rules, and combined detector.

### `report.html`

A self-contained searchable dashboard showing detector agreement, traffic timeline,
protocol mix, top sources, exporter alert rates, telemetry quality, per-switch results,
and prioritized alert windows. It does not require a web server or internet connection.

Generated data, model artifacts, and reports are intentionally ignored by Git because
they can be recreated and real flow data should not be committed accidentally.

## 17. Understanding evaluation metrics

| Term | Meaning |
|---|---|
| True positive (TP) | Incident window correctly alerted |
| False positive (FP) | Normal window incorrectly alerted |
| True negative (TN) | Normal window correctly left alone |
| False negative (FN) | Incident window missed |
| Precision | TP / (TP + FP): how trustworthy alerts are |
| Recall | TP / (TP + FN): how many incidents were found |
| F1 | Harmonic balance between precision and recall |
| Accuracy | (TP + TN) / all windows |

Accuracy can look excellent because most network windows are normal. For an operator,
precision, false alerts per day, recall, and investigation time are usually more useful.

## 18. Module-by-module code map

| File | Responsibility |
|---|---|
| `src/netguard_ai/schema.py` | Field aliases, validation, typing, defaults, pseudonymization |
| `src/netguard_ai/capture.py` | Safe atomic nfdump capture-range export |
| `src/netguard_ai/features.py` | Exporter-aware window aggregation and feature calculation |
| `src/netguard_ai/inventory.py` | Exporter/interface inventory validation and enrichment |
| `src/netguard_ai/rules.py` | Rule fitting, threshold ratios, reasons, rule decisions |
| `src/netguard_ai/model.py` | Isolation Forest training, scoring, severity, save/load |
| `src/netguard_ai/evaluation.py` | Comparative classification metrics |
| `src/netguard_ai/demo.py` | Reproducible multi-switch traffic and incident generator |
| `src/netguard_ai/report.py` | Standalone HTML report generation |
| `src/netguard_ai/live.py` | Closed-file discovery, SQLite history, JSON endpoints, live dashboard |
| `src/netguard_ai/cli.py` | Commands and orchestration of the complete workflow |
| `tests/` | Pipeline, conversion, capture, inventory, and reporting tests |

## 19. Installation

Python 3.10 or newer is required.

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

The principal dependencies are pandas, NumPy, scikit-learn, and joblib. Pytest is used
for automated tests.

## 20. Command reference

### Run the complete experiment

```powershell
netguard-ai run-demo --output-dir outputs\demo
```

Optional parameters:

```powershell
netguard-ai run-demo `
  --output-dir outputs\another-run `
  --window 5min `
  --contamination 0.03 `
  --seed 42
```

### Generate only synthetic flows

```powershell
netguard-ai generate-demo --output data\demo_netflow.csv --minutes 180 --seed 42
```

This generates data but does not train or evaluate the model.

### Train a model

```powershell
netguard-ai train `
  --input data\baseline.csv `
  --model artifacts\model.joblib `
  --window 5min `
  --contamination 0.03 `
  --seed 42
```

`train` treats the entire supplied file as the training baseline. The caller is
responsible for choosing a sensible, chronologically earlier baseline. If the file has
labels, known incident windows are removed when enough normal windows remain.

### Score later data

```powershell
netguard-ai score `
  --input data\observation.csv `
  --model artifacts\model.joblib `
  --output outputs\scored_windows.csv
```

If `--window` is omitted, the model's saved training window is used.

### Evaluate labelled scored data

```powershell
netguard-ai evaluate `
  --scored outputs\scored_windows.csv `
  --output outputs\metrics.json
```

This command fails if the scored file has no `label` column, because performance cannot
be calculated without ground truth.

### Generate an HTML report

```powershell
netguard-ai report `
  --scored outputs\scored_windows.csv `
  --metrics outputs\metrics.json `
  --output outputs\report.html
```

The metrics file is optional. Without labelled metrics, the cards show candidate counts
and rates rather than inventing precision or incident values.

### Run automated tests

```powershell
python -m pytest -q
```

### Convert nfdump records

Use nfdump's newline-delimited JSON mode to retain the receive timestamp and exporter
metadata that are not present in its default CSV output:

```powershell
nfdump -r nfcapd.202604090005 -o ndjson > flows.ndjson
netguard-ai convert-nfdump `
  --input flows.ndjson `
  --output data\flows.csv `
  --timezone Asia/Kolkata
```

When the flow start time is missing or set to the Unix epoch, the converter uses the
collector receive time. If the source template omits interface or observation-domain
fields, the output marks those values as unavailable instead of inferring them.

For an end-to-end chronological run, provide separate nfdump exports for the baseline
and observation periods:

```powershell
netguard-ai run-nfdump-pipeline `
  --baseline baseline.ndjson `
  --observation observation.ndjson `
  --output-dir outputs\nfdump `
  --timezone Asia/Kolkata
```

The command trains only on the baseline and scores only the later observation period.
It produces `pipeline_summary.json` and `report.html` alongside the converted flows,
model artifact, scored windows, and exporter summary. Unlabelled operational data does
not support supervised accuracy, precision, recall, or F1 calculations.

On a host with `nfdump` and direct access to closed NfSen captures, use:

```powershell
netguard-ai run-capture-pipeline `
  --baseline-range /data/nfsen/profiles-data/live/default/2026/03/25/nfcapd.202603250700:nfcapd.202603250715 `
  --observation-range /data/nfsen/profiles-data/live/default/2026/03/25/nfcapd.202603250720:nfcapd.202603250735 `
  --output-dir outputs\collector `
  --timezone Asia/Kolkata `
  --inventory examples\switch_inventory.csv
```

The command invokes `nfdump` without a shell, retains both NDJSON exports, and runs the
chronological pipeline. Never process `nfcapd.current.*`.

## 21. Inventory enrichment

`examples/switch_inventory.csv` demonstrates general exporter rows and more-specific
domain/interface overrides. Supported report context includes site, device role,
interface name and description, VLAN, neighbor, and criticality. Pass a protected
environment-specific copy using `--inventory` on capture, nfdump, train, score, or report
commands. Inventory context is not included in the 13 Isolation Forest features.

## 22. Pseudonymization

Real-data `train` and `score` commands accept `--anonymize-salt`:

```powershell
netguard-ai train --input baseline.csv --anonymize-salt "private-random-value"
```

The code hashes source IPs, destination IPs, and exporter IDs using SHA-256 over the
salt plus original value, then retains the first 12 hexadecimal characters with a
readable prefix. The same input and salt produce the same pseudonym, preserving joins
and behavior grouping.

Use the same salt for training and scoring. Do not commit or publish the salt. This is
pseudonymization rather than guaranteed anonymization; traffic patterns and auxiliary
information can still reveal sensitive relationships.

## 23. How to investigate an alert

An operator or evaluator should follow this sequence:

1. Read `window_start` to determine the time interval.
2. Read `exporter_name`, `exporter_id`, and `observation_domain_id` to identify the
   observation point.
3. Read `input_interface` and the enriched site/interface/role fields. Verify the mapping
   against current device or LibreNMS inventory when attribution matters.
4. Read `src_ip` to identify the behavior source in the flow data.
5. Compare `model_alert` and `rule_alert`.
6. If rules alerted, read `rule_reasons` and compare the relevant feature with its
   normal meaning.
7. Examine the feature values and nearby windows for persistence.
8. Check approved contextual sources such as maintenance schedules, backup jobs,
   authentication logs, DHCP records, firewall logs, and switch counters.
9. Classify the result as confirmed incident, useful operational anomaly, expected
   change, false alert, or insufficient evidence.

Do not jump directly from `model_alert=1` to "the host was attacked."

## 24. Common failure messages

### Missing required NetFlow columns

The CSV does not contain all nine required fields or recognized aliases. Rename the
columns or add a safe alias to `ALIASES` in `schema.py`.

### No rows contain a valid timestamp

The timestamp format could not be parsed. Convert timestamps to ISO-8601 where possible,
for example `2026-01-12T08:02:15Z`.

### At least 20 aggregated device windows are required

The training file is too small after window aggregation or labelled-incident removal.
Use a longer baseline, more devices, or a smaller time window.

### Evaluation requires a label column

Scoring works without labels, but metrics require known truth. Add experimental labels
or report operational alert statistics rather than supervised metrics.

### Every row says unknown-exporter

The collector export did not preserve exporter identity or its column is not mapped.
Endpoint analysis still works, but switch attribution does not. Configure the collector
to retain exporter address/source and observation-domain information.

## 25. Design choices and their consequences

### One global behavioral model

The current model is fitted across behavior windows from all exporters. Exporter
identity separates observations but is not a model feature. This allows the model to
learn a shared definition of behavior across the synthetic campus.

Consequence: if switches serve radically different device populations, separate models
per role or exporter could reduce false positives. That is a possible extension, not a
feature of the current implementation.

### Source-oriented aggregation

The project analyzes the behavior of source IPs. It is effective for scanning sources,
high-volume senders, and protocol changes.

Consequence: destination-oriented attacks such as distributed traffic from many low-rate
sources may be better detected with an additional destination-oriented aggregation.

### Combined detector uses OR

An OR union avoids missing alerts found by only one detector.

Consequence: it cannot have fewer false positives than both components. In the verified
demo, combined recall does not improve and the model false positives remain.

### Static fitted baseline

The model and rules remain fixed after training.

Consequence: behavior drift can reduce accuracy, but an incident is not silently learned
as normal. Retraining should be an explicit, reviewed operation.

## 26. Limitations

- The experiment is synthetic and contains only three deliberately clear incident types.
- There are only three positive aggregated windows in the default evaluation.
- DHCP churn, NAT, sampled flow export, asymmetric routing, template loss, clock drift,
  link aggregation, maintenance, exams, holidays, and backup schedules are simplified or
  absent.
- The model has not been calibrated as a probability estimator.
- Rule thresholds and contamination are fitted globally rather than per device role.
- Cross-exporter duplicate correlation is not implemented.
- Destination-oriented and bidirectional session features are not implemented.
- The interactive HTML dashboard is a generated offline artifact, not a live SOC service.
- Model artifacts must come from trusted sources.

These limitations constrain how the evaluation results can be generalized.

## 27. Potential extensions

If the project needs additional work, defensible extensions include:

1. Add destination-oriented windows for distributed attacks.
2. Compare per-switch, per-device-role, and global models.
3. Add time-of-day and working-day context without leaking identifiers.
4. Correlate exporter observations using flow keys and time tolerance.
5. Build a versioned topology graph from the implemented inventory mapping and LibreNMS.
6. Add rolling drift monitoring and reviewed model versioning.
7. Create subtler synthetic incidents that rules intentionally miss.
8. Measure alerts per day and operator review time.
9. Add configuration files for collector-specific schemas.
10. Package the report as a scheduled offline batch job.

Extensions should be evaluated against the same rule baseline. Complexity alone is not
evidence of improvement.

## 28. Technical rationale

Isolation Forest tests whether rare combinations of network behavior add signal beyond
individual thresholds. It is suitable for environments without a large labelled attack
dataset. The adaptive rules provide an interpretable control trained on the same
baseline.

The synthetic incidents are strong volume, fanout, and port-diversity patterns that the
rules represent directly. The model detects the same incidents but classifies more
normal windows as anomalous. For the current dataset, that additional false-positive
cost is not accompanied by improved recall.

The detector identifies unusual flow behavior rather than vulnerabilities or confirmed
intrusions. Vulnerability assessment is a separate, authorized process, and anomaly
alerts require contextual investigation.

## 29. Summary

NetGuard AI consists of four functional layers:

1. **Data engineering:** turn exporter-specific flow rows into consistent behavior
   windows.
2. **A trained experiment:** learn unusual multivariate behavior without attack labels.
3. **A control experiment:** compare the trained model with understandable traditional
   rules.
4. **An interpretation layer:** preserve switch context, explain alert causes where
   possible, measure false positives, and avoid claiming more than the evidence proves.

The trained detector is evaluated against a simpler baseline using both detection
performance and alert-review burden. This comparison prevents model complexity from
being treated as evidence of operational value.
