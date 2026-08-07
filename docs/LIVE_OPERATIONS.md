# Live operations

NetGuard can operate as a five-minute batch service on the collector. It does not require
a continuously running application server. Each cycle reads only closed NfSen capture
files, scores them, stores results in SQLite, and atomically publishes browser assets for
Apache.

```text
Cisco exporter -> nfcapd/NfSen -> closed five-minute files
                                    |
                                    v
                            NetGuard live-cycle
                              |             |
                              v             v
                         SQLite history   static JSON/HTML -> Apache
                              ^                              |
                              | analyst review API <---------+
```

## Published resources

With the default deployment paths, Apache serves:

- `/netguard/`: live operational dashboard;
- `/netguard/api/status.json`: collector health, run status, totals, and timeline; and
- `/netguard/api/alerts.json`: up to 500 recent raw candidate windows; and
- `/netguard/api/incidents.json`: correlated operator-facing incidents; and
- `/netguard/review-api/`: a localhost-only endpoint for analyst dispositions and notes.

The browser refreshes every five minutes. Publishing is atomic, so a browser never reads
partially written JSON. The investigation drawer shows the top destination addresses and
destination ports retained for newly processed periods. Older stored periods remain valid,
but cannot gain destination detail that was not saved when they were first processed.

The supplied Apache policy permits local requests only because the output contains
internal addresses and alert context. From an authorized workstation, open an SSH
tunnel:

```bash
ssh -L 8080:127.0.0.1:80 operator@COLLECTOR_IP
```

Then browse to `http://127.0.0.1:8080/netguard/`. Do not expose the directory through the
default unrestricted Apache document root.

## Clock handling

Exporter clocks should be synchronized with NTP. Until that is complete,
`--prefer-receive-time` uses the collector's packet-arrival time for window placement
while retaining exporter first/last times for duration calculation. This prevents a bad
switch clock from placing fresh telemetry outside the current analysis window.

## Bootstrap

Train from a reviewed baseline before enabling the timer. The final closed file is held
out by default:

```bash
netguard-ai bootstrap-live \
  --capture-dir /data/nfsen/profiles-data/live/nagarjun \
  --state-dir /var/lib/netguard-ai \
  --model /var/lib/netguard-ai/netguard_model.joblib \
  --baseline-files 12 \
  --holdout-files 1 \
  --inventory /etc/netguard-ai/inventory.csv \
  --timezone Asia/Kolkata \
  --prefer-receive-time
```

Twelve files represent approximately one hour with the current five-minute NfSen
rotation. A longer, reviewed baseline covering normal daily and weekly schedules is
preferable for production decisions.

## Scheduled cycle

The files in `ops/` define a oneshot service and timer. The service runs as the existing
`netflow` account with the `www-data` group and has write access only to its state and
published dashboard directories.

```bash
sudo install -m 0644 ops/netguard-live.service /etc/systemd/system/
sudo install -m 0644 ops/netguard-live.timer /etc/systemd/system/
sudo install -m 0644 ops/netguard-review.service /etc/systemd/system/
sudo install -o root -g www-data -m 0640 \
  ops/netguard.env.example /etc/netguard-ai/netguard.env
sudo install -m 0644 ops/netguard-apache.conf /etc/apache2/conf-available/netguard.conf
sudo a2enmod proxy proxy_http
sudo a2enconf netguard
sudo systemctl reload apache2
sudo systemctl daemon-reload
sudo systemctl enable --now netguard-review.service
sudo systemctl enable --now netguard-live.timer
```

Edit `/etc/netguard-ai/netguard.env` before starting the service. Set the capture
directory to the selected NfSen source and set the timezone used for timezone-less
collector timestamps.

For an existing collector, prefer the snapshot-first release script from a clean staging
checkout:

```bash
sudo ./ops/deploy-netpc-upgrade
```

It creates a consistent backup, validates Apache before reload, starts one live cycle,
and runs `ops/netguard-verify`. Follow the full acceptance and rollback procedure in
[`NETPC_INTEGRATION.md`](NETPC_INTEGRATION.md).

Operational checks:

```bash
systemctl list-timers netguard-live.timer
sudo systemctl start netguard-live.service
systemctl status netguard-live.service --no-pager
journalctl -u netguard-live.service -n 100 --no-pager
systemctl status netguard-review.service --no-pager
curl -s http://127.0.0.1:8765/health
```

The SQLite primary key is derived from the exporter, domain, interface, source address,
and time window. Reprocessing a capture therefore updates the same window rather than
duplicating its alert.

## Alert volume and incident correlation

The detector preserves every model/rule candidate window. The operations queue then
groups consecutive candidates for the same exporter, ingress interface, and source when
their gap is no more than 15 minutes. A correlated incident is promoted for operator
review when at least one of these is true:

- both the learned detector and adaptive rules produced evidence;
- the behavior repeated in at least two windows; or
- the strongest adaptive rule exceeded twice its fitted threshold.

This controls repetitive review load without changing the Isolation Forest, changing
rule thresholds, or deleting raw candidate history. Correlation is triage logic, not an
additional claim that an attack occurred.

Open an investigation to assign an owner and classify it as `new`, `investigating`,
`expected`, `suspicious`, `false positive`, or `resolved`. These decisions are durable
SQLite records and are deliberately separate from the immutable detector evidence. The
default queue hides expected, false-positive, and resolved items; filters and CSV export
make the full history available. Feedback therefore improves operational triage
immediately, while model changes still use the reviewed champion/challenger process below.

## Controlled model improvement

The five-minute live cycle never silently retrains the production model. After at
least seven representative days have accumulated, build a challenger from older
non-candidate windows and evaluate it on the most recent 24 hours:

```bash
netguard-ai build-candidate \
  --database /var/lib/netguard-ai/netguard.sqlite3 \
  --champion /var/lib/netguard-ai/netguard_model.joblib \
  --candidate /var/lib/netguard-ai/netguard_candidate.joblib \
  --report /var/lib/netguard-ai/candidate_report.json
```

The report compares candidate-window rates, agreement, newly introduced candidates,
suppressed candidates, and rates per exporter/interface. These are stability and review
burden measurements; without ground-truth labels they are not detection-accuracy
metrics. Review changed cases and exclude known incidents or maintenance anomalies
before promotion.

Promotion is always explicit and retains the previous champion for rollback:

```bash
netguard-ai promote-candidate \
  --champion /var/lib/netguard-ai/netguard_model.joblib \
  --candidate /var/lib/netguard-ai/netguard_candidate.joblib \
  --rollback /var/lib/netguard-ai/netguard_model.previous.joblib
```

This champion/challenger process lets the baseline adapt to representative campus
traffic without automatically normalizing an ongoing attack or collection fault.

Scored windows and run records are retained for 30 days by default. SQLite reuses freed
pages; capture-file markers are removed only after the corresponding NfSen file no
longer exists. This keeps the application database bounded without accidentally
reprocessing an active retained capture.

## Historical archive

The pre-retention archive is a preserved input, not part of the active profile. Extract a
copy into a separate working directory and use it for offline training or backtesting.
Do not extract it over `/data/nfsen/profiles-data/live`.
