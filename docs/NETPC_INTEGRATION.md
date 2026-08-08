# NetPC integration gate

This procedure deploys the locally verified investigation upgrade when the collector
returns to service. It deliberately separates software validation from live collector
validation: a successful local test suite does not prove that tomorrow's NfSen paths,
permissions, services, or incoming NetFlow are healthy.

## 1. Workstation preflight

Confirm the current collector address and key-based access. Replace `NETPC_IP` in the
examples; do not save a password in a command or repository.

```bash
ssh -o BatchMode=yes dmj@NETPC_IP 'hostname; id; sudo -n true; systemctl is-active nfsen'
```

Expected results are host `netpc`, user `dmj`, a successful passwordless `sudo -n`
check, and `active` NfSen. Stop if any result differs.

## 2. Put the reviewed release in staging

After the feature branch is available on GitHub:

```bash
ssh dmj@NETPC_IP
cd /home/dmj/netguard-ai-staging
git fetch origin
git switch agent/netguard-live-operations
git pull --ff-only origin agent/netguard-live-operations
git rev-parse --short HEAD
```

The expected commit will be recorded in the pull request. Do not deploy a dirty staging
tree:

```bash
git status --short
```

The command must print nothing.

## 3. Run the guarded deployment

The deployment script performs these operations in order:

1. validates required release, model, environment, and inventory files;
2. installs and runs the consistent backup program;
3. stops only the NetGuard timer and review API;
4. updates `/opt/netguard-ai` while preserving protected `/etc` configuration and live
   `/var/lib` state;
5. upgrades the existing virtual environment;
6. installs the systemd and Apache definitions;
7. validates Apache configuration before reload;
8. starts the review API and one live analysis cycle; and
9. runs the complete integration verifier.

```bash
cd /home/dmj/netguard-ai-staging
sudo ./ops/deploy-netpc-upgrade
```

Any failure leaves the pre-deployment backup untouched and attempts to restart the
five-minute timer. Do not repeatedly rerun a failing deployment without reading the
reported service logs.

## 4. Independent verification

The verifier is safe to rerun:

```bash
sudo /opt/netguard-ai/ops/netguard-verify
```

It checks NfSen, Apache, the timer, the review API, the last oneshot result, all three
JSON resources, SQLite integrity, published files, the next timer firing, and recent
logs.

Also verify that NfSen is receiving the configured exporter:

```bash
sudo timeout 30 tcpdump -ni eno1 -nn 'udp dst port 2056'
sudo /data/nfsen/bin/nfsen status
```

After the next collector rotation:

```bash
sudo systemctl start netguard-live.service
sudo journalctl -u netguard-live.service -n 50 --no-pager
curl -fsS http://127.0.0.1/netguard/api/status.json | python3 -m json.tool | head -80
```

The last data cycle must report at least one newly processed closed capture. A cycle
that says “no newly closed capture files” is healthy software behavior, but does not
validate fresh live ingestion.

## 5. Browser and analyst-feedback test

From the authorized workstation:

```bash
ssh -L 8080:127.0.0.1:80 dmj@NETPC_IP
```

Open `http://127.0.0.1:8080/netguard/`. Confirm:

- source freshness advances after NfSen rotations;
- the open-investigation count is visible;
- workflow, severity, and evidence filters work;
- CSV export downloads the visible queue;
- a newly processed investigation shows destination and port context; and
- changing a test investigation to `investigating` persists after browser refresh.

Return the test item to its correct operational classification; do not label an item
solely to demonstrate the interface.

## 6. Backup and rollback evidence

List the snapshot produced before deployment:

```bash
sudo ls -lht /var/backups/netguard-ai | head
```

Copy the exact `.sha256` filename shown by the deployment, then verify it:

```bash
cd /var/backups/netguard-ai
sudo sha256sum -c netguard-ai-YYYYMMDDTHHMMSSZ.tar.gz.sha256
```

If rollback is required, stop the NetGuard timer and review API, extract the selected
archive into a new temporary directory, inspect `manifest/SCOPE.txt` and `SHA256SUMS`,
and restore only the application, NetGuard configuration, service definitions, and
SQLite/model state documented in that archive. NfSen raw captures are intentionally not
inside the NetGuard backup and must never be overwritten during application rollback.

## Acceptance record

Record these values after the live gate:

- deployed Git commit;
- backup archive and verified SHA-256 result;
- newest processed `nfcapd` filename;
- live-cycle exit status, duration, and peak memory;
- status/alerts/incidents HTTP results;
- SQLite integrity result;
- review write/read/refresh result; and
- any differences from the expected paths or services.

Only after this record is complete should the presentation call the new investigation
workflow “deployed.”
