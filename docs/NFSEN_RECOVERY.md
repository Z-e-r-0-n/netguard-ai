# NfSen collector recovery

## Diagnosis

The NfSen PHP frontend is installed at `/var/www/html/nfsen`, and Apache plus PHP-FPM
are healthy. The page fails with:

```text
nfsend connect() error: Connection refused
nfsend - connection failed
```

The backend was manually started during installation but did not have a systemd service.
After reboot, Debian's packaged `nfdump@default` service automatically claimed UDP port
2055. NfSen is configured to manage its own `nfcapd` process on the same port, so the two
collectors must not run simultaneously.

The two data stores are separate and should be retained:

- `/data/nfsen/profiles-data/live/default`: NfSen-managed historical captures;
- `/var/cache/nfdump`: captures made by Debian's packaged collector.

## Immediate recovery

Run on `netpc` with an authorized administrator account:

```bash
sudo systemctl stop nfdump@default
sudo /data/nfsen/bin/nfsen start
```

Verify:

```bash
sudo /data/nfsen/bin/nfsen status
sudo ss -ulpn | grep 2055
curl -fsS http://127.0.0.1/nfsen/nfsen.php >/dev/null
```

If NfSen fails to start, restore the packaged collector:

```bash
sudo /data/nfsen/bin/nfsen stop
sudo systemctl start nfdump@default
```

Do not delete either data directory during recovery.

## Persistent service

After immediate recovery succeeds, install the repository's reviewed unit:

```bash
sudo install -m 0644 ops/nfsen.service /etc/systemd/system/nfsen.service
sudo systemctl daemon-reload
sudo systemctl disable --now nfdump.service
sudo systemctl enable --now nfsen.service
```

The `Conflicts=` declaration prevents NfSen and Debian's packaged collector from owning
UDP 2055 at the same time. Verify the service and web page again after a controlled
reboot before relying on it operationally.

## Intended architecture

```text
authorized switch exporters
        -> UDP 2055
        -> NfSen-managed nfcapd
        -> five-minute nfcapd files under /data/nfsen
             -> NfSen profiling and graphs
             -> nfdump export for NetGuard offline analysis
```

This uses a single capture process and two read/analysis paths. NetGuard should read
closed five-minute files; it does not need another listener and should not modify NfSen's
capture directory.
