# NetGuard AI: Explainable Multi-Exporter Network Anomaly Detection

## Abstract

This project investigates whether an unsupervised machine-learning detector adds useful
security signal beyond traditional threshold monitoring in a small campus-like network.
A complete reproducible pipeline generates synthetic NetFlow/IPFIX-style metadata from
three access-switch exporters, aggregates behavior per exporter, observation domain,
ingress interface, source device, and five-minute window, then compares an Isolation
Forest with a robust adaptive-rule baseline. The synthetic evaluation contains a port
scan, an exfiltration-like bulk transfer, and a UDP flood-like event. Both detectors
identified all three labelled incident windows. The Isolation Forest produced 11 false
positives (precision 0.2143, F1 0.3529), while the rule baseline produced two false
positives (precision 0.6000, F1 0.7500). The result demonstrates a functional trained
model but does not support replacing conventional monitoring. For the tested scenario,
the model is best treated as a secondary research/triage signal. Because all traffic is
synthetic, the results establish reproducibility rather than campus production accuracy.

## 1. Introduction

Network administrators commonly rely on utilization monitoring, logs, known signatures,
and manually chosen thresholds. These controls are understandable and inexpensive, but
may miss unusual combinations of individually ordinary measurements. Machine-learning
anomaly detection can model combinations without requiring a rule for every event, yet
it can also create false positives and maintenance cost.

The project therefore asks:

> Does unsupervised anomaly detection over flow metadata provide useful additional
> detections at an acceptable false-positive rate compared with conventional rules in a
> small, multi-switch campus-like network?

It does not assume that AI is superior. The traditional detector is the experimental
control, and a negative result is considered valid.

## 2. Background

NetFlow v9 represents unidirectional observed flows using template-defined records and
supports fields such as endpoints, counters, timestamps, transport ports, and input and
output interfaces [1]. A collector can receive records from more than one exporter [1].
IPFIX standardizes flow export and states that collectors should use the transport
session together with the Observation Domain ID to separate streams from one exporter
[2]. Consequently, endpoint source IP alone is insufficient for switch attribution.

Isolation Forest was introduced as an anomaly-detection method that isolates unusual
observations using randomized trees [3]. It is suitable for this experiment because it
does not require a large attack-labelled training set. Its output still means "unusual,"
not "malicious."

## 3. Objectives

1. Produce a complete, privacy-safe experiment without requiring real campus traffic.
2. Model multiple switches sending records to a single collector.
3. Preserve exporter and ingress-interface attribution through feature aggregation.
4. Train an unsupervised model on chronologically earlier normal behavior.
5. compare it with an interpretable adaptive-rule baseline.
6. Generate reproducible metrics and an operator-facing report.
7. State limitations and operational conclusions honestly.

## 4. System design

### 4.1 Synthetic topology

Three access switches export to one logical collector:

| Switch | Exporter address | Observation domain | Client VLAN |
|---|---|---:|---:|
| SW-ACCESS-A | `10.255.0.11` | 101 | 10 |
| SW-ACCESS-B | `10.255.0.12` | 102 | 20 |
| SW-ACCESS-C | `10.255.0.13` | 103 | 30 |

All ranges are private or documentation-reserved. No real user or college data is
included. Every flow stores exporter ID, exporter name, observation-domain ID, input and
output ifIndex, timestamp, endpoint tuple, protocol, byte/packet counters, duration, and
an experimental label.

### 4.2 Observation identity

The aggregation key is:

```text
window_start + exporter_id + observation_domain_id
             + input_interface + src_ip
```

This prevents two exporters from being merged just because they observed the same source
address. It also avoids claiming that the source IP itself identifies a switch. If two
switches observe the same routed flow, the system retains two exporter-specific vantage
points rather than adding them into an inflated global total.

### 4.3 Processing pipeline

```text
Synthetic flow generator
        -> schema validation and normalization
        -> five-minute per-observation aggregation
        -> clean chronological training period
        -> Isolation Forest + adaptive-rule fitting
        -> later observation-period scoring
        -> comparative metrics, switch summary, and HTML report
```

The first 120 minutes form the training period. The later 60 minutes form the test
period. This chronological split prevents future incident data from leaking into model
training.

## 5. Feature engineering

Thirteen numeric behavior features are generated per observation window:

| Feature group | Features |
|---|---|
| Volume | flow count, total bytes, total packets |
| Diversity | unique destination IPs, destination ports, and source ports |
| Duration | mean flow duration |
| Ratios | bytes/packet, bytes/flow, packets/flow |
| Protocol mix | TCP, UDP, and ICMP ratios |

Missing numeric data is imputed using the training median, and features are scaled using
a robust scaler. Exporter identifiers are context keys, not numeric model inputs; the
model learns behavior rather than arbitrary switch-address values.

## 6. Detection methods

### 6.1 Isolation Forest

The model uses 250 trees, contamination 0.03, and random seed 42. It is fitted only on
normal-labelled windows when the optional synthetic labels are available. A negative
model prediction becomes `model_alert=1`.

### 6.2 Traditional baseline

The baseline monitors flow volume, byte volume, destination fanout, destination-port
diversity, and bytes per flow. For each rule, the training threshold is the larger of:

- the 99.5th percentile; and
- median + 6 x 1.4826 x median absolute deviation.

The baseline returns both a normalized exceedance score and readable reasons such as
`possible_port_scan` or `high_byte_volume`.

### 6.3 Combined triage

The combined output is the union of model and rule alerts. Agreement produces high
severity; disagreement remains visible. No automatic blocking or switch reconfiguration
is performed.

## 7. Synthetic incident scenarios

| Test time | Scenario | Source | Exporter | Expected behavioral change |
|---|---|---|---|---|
| Minute 125-129 | Port scan | `10.20.20.250` | SW-ACCESS-B | destination port/host diversity |
| Minute 145-149 | Bulk transfer | `10.20.10.17` | SW-ACCESS-A | byte and packet volume |
| Minute 165-169 | UDP flood | `10.20.30.99` | SW-ACCESS-C | flow volume and UDP ratio |

Each five-minute scenario becomes one positive aggregated window, giving three positive
windows in the evaluation set.

## 8. Results

The test period contained 361 exporter/device windows: 358 normal and three labelled
incident windows.

| Detector | Precision | Recall | F1 | Accuracy | TP | FP | TN | FN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Isolation Forest | 0.2143 | 1.0000 | 0.3529 | 0.9695 | 3 | 11 | 347 | 0 |
| Adaptive rules | 0.6000 | 1.0000 | 0.7500 | 0.9945 | 3 | 2 | 356 | 0 |
| Combined union | 0.2143 | 1.0000 | 0.3529 | 0.9695 | 3 | 11 | 347 | 0 |

Per-exporter output confirms one labelled incident at each synthetic switch:

| Switch | Evaluated windows | Model alerts | Rule alerts | Combined alerts | Incidents |
|---|---:|---:|---:|---:|---:|
| SW-ACCESS-A | 119 | 4 | 2 | 4 | 1 |
| SW-ACCESS-B | 121 | 5 | 1 | 5 | 1 |
| SW-ACCESS-C | 121 | 5 | 2 | 5 | 1 |

Accuracy is included for completeness but is not the principal metric because normal
windows dominate. Precision and false-positive count better represent operator burden.

## 9. Discussion

Both methods achieved complete recall on the three deliberately strong synthetic
patterns. The rule baseline was substantially more precise, producing nine fewer false
positives and more than twice the F1 score. The combined union inherited every model
false positive without improving recall, so it offered no benefit in this experiment.

The correct conclusion is not that anomaly detection never works. Rather, this dataset
does not show that its additional complexity is justified. Subtler multivariate events
might favor the model, while routine campus schedule changes could further hurt its
precision. Those hypotheses would require a larger and more representative dataset.

The switch context is operationally useful: an administrator can start investigation at
the exporter and ingress ifIndex that observed the behavior. However, an ifIndex may be
a trunk, routed interface, virtual interface, or link-aggregation member. Attribution
means observation point, not necessarily a physical user-facing port.

## 10. Limitations and threats to validity

- Synthetic traffic cannot reproduce all campus applications, schedules, failures, NAT,
  DHCP behavior, maintenance, backups, or human activity.
- Only three strong incident types and three positive windows are evaluated.
- Labels are exact because the events were generated; real ground truth is incomplete.
- Results depend on window size, contamination, thresholds, generator parameters, and
  random seed.
- Exporter sampling, packet loss, template loss, and clock differences are not simulated.
- Duplicate observation of routed traffic is retained but not correlated across paths.
- An anomaly score is not a vulnerability assessment or proof of compromise.

These limitations must remain visible in any presentation. The project demonstrates a
method and comparative experiment, not validated production protection.

## 11. Security, privacy, and ethics

The pipeline uses metadata and does not inspect payload contents. Even metadata can
reveal communication relationships, so a real deployment would require authorization,
access control, limited retention, pseudonymization, and protection of the secret salt.
NetFlow v9 itself does not impose confidentiality, integrity, or authentication and is
normally expected to remain in a protected network [1]. No active scanning, blocking,
or switch changes are part of the synthetic experiment.

## 12. Reproducibility

From the repository root:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
netguard-ai run-demo --output-dir outputs\demo
python -m pytest -q
```

The demo writes the dataset, model artifact, scored windows, per-switch summary, metrics,
and self-contained HTML report. Automated tests verify the end-to-end detector, schema
aliases, and that the same source address observed by two exporters is not merged.

## 13. Conclusion

The project successfully implements and evaluates a trained anomaly detector over
synthetic multi-exporter flow data. It correctly preserves switch and interface context,
detects all three synthetic incidents, and presents model results beside an interpretable
control. In the measured experiment, traditional adaptive rules are the preferred
detector because they achieve equal recall with substantially fewer false positives.
Isolation Forest should remain an optional secondary research signal until a larger
study demonstrates useful unique detections at acceptable review cost.

## References

[1] B. Claise, "Cisco Systems NetFlow Services Export Version 9," RFC 3954,
October 2004. https://www.rfc-editor.org/rfc/rfc3954.html

[2] B. Claise, B. Trammell, and P. Aitken, "Specification of the IP Flow
Information Export (IPFIX) Protocol for the Exchange of Flow Information," RFC 7011,
September 2013. https://www.rfc-editor.org/rfc/rfc7011.html

[3] F. T. Liu, K. M. Ting, and Z.-H. Zhou, "Isolation Forest," 2008 IEEE
International Conference on Data Mining, pp. 413-422, 2008.
https://doi.org/10.1109/ICDM.2008.17
