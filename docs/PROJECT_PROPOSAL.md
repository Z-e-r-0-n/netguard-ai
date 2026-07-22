# Project proposal: Explainable anomaly detection for campus flow telemetry

## Abstract

Small campus networks are commonly operated through established monitoring,
configuration, and manual troubleshooting practices. Those methods remain effective,
but static thresholds can miss unusual combinations of otherwise ordinary values.
This project develops and evaluates an unsupervised anomaly-detection layer over
NetFlow/IPFIX metadata. An Isolation Forest is trained on a reviewed baseline period
and compared with robust conventional thresholds. The system produces explainable,
ranked alert windows for human investigation. Its objective is to measure whether the
model adds useful signal—not to assume that machine learning is automatically better.

## Problem statement

The college already has flow exporters and operational monitoring, but has no measured
answer to whether learned behavioral detection improves incident discovery at its
scale. Labelled attack data is scarce, device behavior varies by schedule, and excessive
false positives would add work for a small administration team.

## Objectives

1. Build a privacy-conscious pipeline for flow collection, validation, aggregation,
   training, scoring, and operator reporting.
2. Learn a baseline of normal per-device behavior without requiring attack labels.
3. Implement a transparent rule/threshold detector as the experimental control.
4. Compare both approaches using labelled synthetic scenarios and a reviewed campus
   pilot, if approval and data availability permit.
5. Document false positives, operational usefulness, limitations, and safe deployment
   boundaries.

## Research questions

- RQ1: Does Isolation Forest improve recall or identify useful incidents missed by
  robust thresholds?
- RQ2: What false-positive and daily alert-review burden does each method create?
- RQ3: Which flow features and campus events are associated with detector disagreement?
- RQ4: Is any measured improvement large enough to justify operational complexity at
  this network's scale?

## Deliverables

- Source code and automated tests.
- Versioned input schema and privacy controls.
- Reproducible labelled synthetic dataset generator.
- Trained model artifact and baseline thresholds.
- Comparative evaluation JSON/CSV and HTML operator report.
- Pilot methodology, ethics/authorization record, results, limitations, and conclusion.

## Novelty and value

The contribution is a deployment-aware comparative study grounded in an actual campus
workflow. It integrates existing telemetry, a learned multivariate detector, an
interpretable control, privacy measures, and measurement of administrative burden.
Concluding that ML provides limited benefit would still be a useful negative result
because it prevents unnecessary operational complexity.

## Boundaries

The project uses flow metadata, not content inspection. It does not automatically block
hosts, alter switches, or assert that anomalies are compromises. Any vulnerability
assessment remains separately authorized and supervised. Raw identifiers must remain
access-controlled; publications use pseudonyms and aggregated evidence.

## Suggested evaluation table

| Measure | Isolation Forest | Rule baseline | Combined |
|---|---:|---:|---:|
| Precision | measured | measured | measured |
| Recall | measured | measured | measured |
| F1 | measured | measured | measured |
| False alerts/day | measured | measured | measured |
| Median review time | measured | measured | measured |
| Useful unique alerts | reviewed | reviewed | reviewed |

## Viva/defense summary

"Traditional monitoring is the control, not something I discarded. I trained an
unsupervised detector because the network lacks a large, trustworthy attack-labelled
dataset. I used chronological separation to avoid leakage, compared both approaches,
and kept a human in the loop. The result tells us whether ML earns its maintenance cost
for this particular environment."

