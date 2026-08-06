# Backup, restore, and GitHub boundaries

## Snapshot scope

`ops/netguard-backup` creates a compact application snapshot containing:

- NetGuard source and deployment templates;
- NfSen, systemd, Apache, and NetGuard configuration;
- NfSen live-profile RRD/stat metadata and custom filters/formats;
- the protected inventory mapping;
- the serialized detector artifact;
- a transactionally consistent SQLite history copy;
- Python package versions and system/service metadata; and
- checksums for every included file and for the final archive.

It intentionally excludes raw flow captures, SSH keys, passwords, logs, shell history,
and unrelated operating-system files. The existing 2.6 GB historical NfSen archive
remains a separate evidence backup.

Run on `netpc`:

```bash
sudo install -o root -g root -m 0750 \
  /opt/netguard-ai/ops/netguard-backup \
  /usr/local/sbin/netguard-backup

sudo /usr/local/sbin/netguard-backup
sudo ls -lh /var/backups/netguard-ai
sudo sha256sum -c /var/backups/netguard-ai/netguard-ai-TIMESTAMP.tar.gz.sha256
```

Archives are mode `0600` because the model, history, and inventory contain internal
operational information.

## Restore outline

Restoration changes live services and should be performed during an approved maintenance
window.

1. Verify the outer archive checksum.
2. Extract into a new temporary directory, never directly over `/`, `/etc`, or `/data`.
3. Verify the included `SHA256SUMS` from inside the extracted directory.
4. Review configuration differences against the target host.
5. Stop `netguard-live.timer` and `netguard-live.service`.
6. Reinstall application code and the Python virtual environment.
7. Restore configuration with the documented owners and modes.
8. Restore the model and SQLite database to `/var/lib/netguard-ai`.
9. Run one manual `netguard-live.service` cycle.
10. Verify all three local API endpoints before re-enabling the timer.

Do not restore capture directories from this archive; they are not included.

## What belongs in GitHub

Commit these reproducible assets:

- Python source and tests;
- generic inventory examples;
- systemd and Apache templates;
- the backup script;
- architecture, deployment, recovery, and security documentation; and
- synthetic test/demo data generation.

Do not commit:

- raw or converted campus flow records;
- `netguard.sqlite3` or its WAL files;
- `netguard_model.joblib` trained from campus traffic;
- the real `/etc/netguard-ai/inventory.csv`;
- internal snapshots or `.tar.gz` files;
- credentials, private keys, salts, shell history, or logs; or
- presentation screenshots containing unsanitized addresses.

GitHub is the reproducible source/deployment layer. The root-only snapshot is the
recoverable runtime state layer. They solve different problems and both are necessary.
