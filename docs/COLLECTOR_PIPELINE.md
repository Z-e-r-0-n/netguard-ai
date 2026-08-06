# nfdump collector pipeline

## Data flow

```text
Network exporter
    -> NetFlow v9 over UDP/2055
    -> nfcapd collector
    -> rotated nfcapd binary files
    -> nfdump NDJSON export
    -> NetGuard schema conversion
    -> five-minute behavioral aggregation
    -> baseline training
    -> later-period scoring
    -> CSV summaries and HTML report
```

## Validated collector

The compatibility run used Debian 13 with nfdump 1.7.5. The current operational
collector is managed by NfSen and listens on UDP port 2055:

```text
/usr/bin/nfcapd -D -p 2055 -u netflow -g www-data -B 200000 -S 1 \
  -P /data/nfsen/var/run/p2055.pid -z=lz4 -t 300 -I default \
  -w /data/nfsen/profiles-data/live/default
```

NfSen rotates five-minute capture files into a year/month/day hierarchy. A previous
Debian-managed collector also left a separate historical store under `/var/cache/nfdump`;
retain both stores, but never run two collectors on UDP 2055 simultaneously. Historical
records contain valid collector receive timestamps and exporter IPs, but the tested
export template does not provide usable flow start/end times or interface indexes.
NetGuard therefore uses receive time and marks interface values as unavailable.

Only one exporter address, `192.168.14.2`, is present in the validated historical data.
The results must not be described as per-switch detection until distinct exporters or
reliable interface/observation-domain fields are available.

## Export baseline and observation periods

Export two chronological, non-overlapping ranges. The baseline must precede the
observation period.

```bash
nfdump \
  -R /var/cache/nfdump/nfcapd.202604081410:nfcapd.202604081420 \
  -o ndjson > baseline.ndjson

nfdump \
  -R /var/cache/nfdump/nfcapd.202604081425:nfcapd.202604081435 \
  -o ndjson > observation.ndjson
```

## Run the pipeline

```bash
netguard-ai run-nfdump-pipeline \
  --baseline baseline.ndjson \
  --observation observation.ndjson \
  --output-dir outputs/collector-validation \
  --timezone Asia/Kolkata
```

When NetGuard runs on a host with `nfdump` and direct read access to the captures, use the
single-command workflow instead:

```bash
netguard-ai run-capture-pipeline \
  --baseline-range /data/nfsen/profiles-data/live/default/2026/03/25/nfcapd.202603250700:nfcapd.202603250715 \
  --observation-range /data/nfsen/profiles-data/live/default/2026/03/25/nfcapd.202603250720:nfcapd.202603250735 \
  --output-dir outputs/collector-validation \
  --timezone Asia/Kolkata \
  --inventory examples/switch_inventory.csv
```

This command retains `baseline.ndjson` and `observation.ndjson`, then performs conversion,
training, scoring, summarization, and report generation. Choose a reviewed baseline that
precedes the observation range. Do not include `nfcapd.current.*`, because it is still
being written.

Generated files:

| File | Purpose |
|---|---|
| `baseline_flows.csv` | Normalized records used for training |
| `observation_flows.csv` | Normalized later records used for scoring |
| `netguard_model.joblib` | Fitted preprocessing, Isolation Forest, and rule thresholds |
| `scored_windows.csv` | Per-device five-minute features and detector decisions |
| `switch_summary.csv` | Alert counts grouped by available exporter context |
| `pipeline_summary.json` | Run periods, volumes, and alert counts |
| `report.html` | Searchable dashboard with traffic, protocol, exporter, quality, and alert views |

## Validated run

| Measure | Value |
|---|---:|
| Baseline records | 164,847 |
| Observation records | 198,119 |
| Training windows | 7,404 |
| Scored windows | 7,766 |
| Isolation Forest alerts | 262 |
| Adaptive-rule alerts | 151 |
| Combined alerts | 279 |

The 279 combined alerts are anomaly candidates, not confirmed incidents. The operational
data has no incident labels, so precision, recall, F1, true positives, and false positives
cannot be calculated for this run.

## Deployment requirements

Before enabling scheduled processing:

1. Resume NetFlow export and confirm completed capture files contain records.
2. Keep the collector IP stable so exporter destinations do not become stale.
3. Record a reviewed baseline period that excludes known incidents and major maintenance.
4. Process only completed `nfcapd.YYYYMMDDHHMM` files, never `nfcapd.current.*`.
5. Protect raw flows, converted CSV files, model artifacts, and reports with appropriate
   access and retention controls.
6. Review and label a sample of alerts before assigning operational meaning to scores.
