# Real-network experiment protocol

## 1. Authorization and data handling

Obtain written scope from the system administrator or designated authority. Record the
approved exporters, fields, storage location, access list, retention period, and whether
addresses must be pseudonymized. Do not capture payloads for this experiment. Never put
raw network telemetry or the anonymization salt in the repository.

## 2. Collection periods

- **Baseline:** ideally 7–14 representative days reviewed for known incidents and major
  maintenance. Include both working and non-working hours.
- **Observation:** a later, chronologically separate period of comparable length.
- Record exams, holidays, backups, updates, events, and outages as contextual labels.

If time is short, a shorter pilot can demonstrate the pipeline, but the report must say
that it cannot establish stable production performance.

## 3. Training

Train only on the baseline period. State the time window and contamination assumption.
Record the code revision, artifact hash, training date, number of flows/device windows,
and exporter sampling configuration. Do not tune against the final observation labels.

## 4. Ground truth and review

Because exhaustive ground truth is unlikely, use two evidence sources:

1. Controlled synthetic/replayed scenarios in an isolated or explicitly approved scope.
2. Sysadmin review of a randomized set containing alerts and non-alert windows, with the
   reviewer initially blind to detector type where practical.

Suggested review labels are `confirmed incident`, `useful operational anomaly`,
`expected change`, `false alert`, and `insufficient evidence`. Record review time.

## 5. Comparison

Freeze the model and rule thresholds before scoring the observation period. Report:

- precision, recall, F1, TP, FP, TN, and FN where labels exist;
- alert count and false alerts per day;
- overlap and unique detections between the model and rules;
- median/total operator review time;
- representative true positives, false positives, and misses; and
- sensitivity to window size and contamination as a secondary experiment.

Use chronology-preserving splits. Never randomly distribute adjacent flows from the
same incident across training and test data.

## 6. Acceptance criteria

Define acceptance criteria before examining results. Recommended criteria are:

- the complete pipeline runs reproducibly;
- controlled scenarios are detected with documented misses;
- comparative metrics and operator burden are reported with their limitations; and
- production adoption is recommended only if the learned detector contributes useful
  unique alerts without an unacceptable review burden.

## 7. Threats to validity

Discuss incomplete labels, synthetic/real distribution differences, limited duration,
seasonality, DHCP/NAT attribution, exporter loss or sampling, hyperparameter selection,
reviewer subjectivity, and the risk of training-data contamination.
