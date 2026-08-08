"""Low-overhead scheduled operation and persistent alert history."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
from typing import Any, Iterable

import pandas as pd


CAPTURE_PREFIX = "nfcapd."
MODEL_MIN_TRAINING_DAYS = 7.0
MODEL_HOLDOUT_HOURS = 24.0
MODEL_EXPECTED_INTERVAL_SECONDS = 300
REVIEW_STATUSES = {"new", "investigating", "expected", "suspicious", "false_positive", "resolved"}
RULE_PRESENTATION = {
    "high_flow_volume": {
        "label": "Flow-volume spike",
        "feature": "flow_count",
        "unit": "flow records / 5 min",
        "meaning": "The source created more exported flow records than the adaptive baseline.",
    },
    "high_byte_volume": {
        "label": "Byte-volume spike",
        "feature": "total_bytes",
        "unit": "bytes / 5 min",
        "meaning": "The source transferred more reported bytes than the adaptive baseline.",
    },
    "destination_fanout": {
        "label": "Destination fan-out",
        "feature": "unique_dst_ips",
        "unit": "unique destination IPs / 5 min",
        "meaning": "The source contacted an unusually large number of destination IP addresses.",
    },
    "possible_port_scan": {
        "label": "Destination-port diversity",
        "feature": "unique_dst_ports",
        "unit": "unique destination ports / 5 min",
        "meaning": "The source used unusually many destination ports; this is scan-like but not proof of a scan.",
    },
    "large_flows": {
        "label": "Large average flow",
        "feature": "bytes_per_flow",
        "unit": "bytes / flow",
        "meaning": "The average flow was larger than the adaptive baseline, as in a download or bulk transfer.",
    },
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def discover_closed_captures(directories: Iterable[str | Path]) -> list[Path]:
    """Return stable NfSen capture files, excluding current and metadata files."""
    captures: list[Path] = []
    for value in directories:
        directory = Path(value)
        if not directory.is_dir():
            raise ValueError(f"Capture directory does not exist: {directory}")
        captures.extend(
            path
            for path in directory.rglob(f"{CAPTURE_PREFIX}*")
            if path.is_file()
            and path.name.startswith(CAPTURE_PREFIX)
            and not path.name.startswith("nfcapd.current")
        )
    return sorted(captures, key=lambda path: (path.stat().st_mtime_ns, str(path)))


def timestamp_continuity(
    timestamps: Iterable[datetime], *, lookback_hours: float = 24,
    expected_interval_seconds: int = 300
) -> dict[str, Any]:
    """Summarize missing intervals across a recent sequence of timestamps."""
    ordered = sorted(set(timestamps))
    if not ordered:
        return {
            "continuity_state": "insufficient",
            "gap_count": 0,
            "largest_gap_seconds": 0,
            "last_gap_start": None,
            "last_gap_end": None,
        }
    cutoff = ordered[-1] - timedelta(hours=lookback_hours)
    recent = [timestamp for timestamp in ordered if timestamp >= cutoff]
    gaps = [
        (left, right, int((right - left).total_seconds()) - expected_interval_seconds)
        for left, right in zip(recent, recent[1:])
        if (right - left).total_seconds() > expected_interval_seconds * 1.5
    ]
    largest = max((gap[2] for gap in gaps), default=0)
    latest_gap = gaps[-1] if gaps else None
    return {
        "continuity_state": "gapped" if gaps else "continuous" if len(recent) >= 2 else "insufficient",
        "gap_count": len(gaps),
        "largest_gap_seconds": largest,
        "last_gap_start": latest_gap[0].isoformat() if latest_gap else None,
        "last_gap_end": latest_gap[1].isoformat() if latest_gap else None,
    }


def capture_continuity(
    captures: Iterable[Path], *, lookback_hours: float = 24, expected_interval_seconds: int = 300
) -> dict[str, Any]:
    """Summarize missing collector intervals using timestamps embedded in NfSen filenames."""
    timestamps = []
    for capture in captures:
        try:
            value = capture.name.removeprefix(CAPTURE_PREFIX)
            timestamps.append(datetime.strptime(value, "%Y%m%d%H%M").replace(tzinfo=timezone.utc))
        except ValueError:
            continue
    return timestamp_continuity(
        timestamps,
        lookback_hours=lookback_hours,
        expected_interval_seconds=expected_interval_seconds,
    )


def _json_value(value: Any) -> Any:
    if isinstance(value, (dict, list, tuple)):
        return value
    if pd.isna(value):
        return None
    if isinstance(value, pd.Timestamp):
        return value.isoformat()
    if hasattr(value, "item"):
        return value.item()
    return value


def _atomic_json(value: Any, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        dir=destination.parent, prefix=f".{destination.name}.", suffix=".tmp"
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(value, stream, indent=2, ensure_ascii=False)
        # mkstemp deliberately starts at 0600. The scheduled service publishes
        # with group www-data, so grant that group read access before replacement.
        os.chmod(temporary_name, 0o640)
        os.replace(temporary_name, destination)
    except Exception:
        Path(temporary_name).unlink(missing_ok=True)
        raise


class LiveStore:
    """SQLite state for idempotent capture processing and alert history."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(self.path, timeout=10)
        self.connection.row_factory = sqlite3.Row
        self.connection.executescript(
            """
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS processed_files (
                path TEXT PRIMARY KEY, size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL,
                processed_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS windows (
                window_id TEXT PRIMARY KEY, window_start TEXT NOT NULL,
                exporter_id TEXT NOT NULL, source_ip TEXT NOT NULL,
                severity TEXT NOT NULL, combined_alert INTEGER NOT NULL,
                model_alert INTEGER NOT NULL, rule_alert INTEGER NOT NULL,
                model_score REAL NOT NULL, rule_score REAL NOT NULL,
                flow_count INTEGER NOT NULL, total_bytes REAL NOT NULL,
                details_json TEXT NOT NULL, recorded_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS windows_time ON windows(window_start DESC);
            CREATE INDEX IF NOT EXISTS windows_alerts ON windows(combined_alert, window_start DESC);
            CREATE TABLE IF NOT EXISTS runs (
                run_id INTEGER PRIMARY KEY AUTOINCREMENT, started_at TEXT NOT NULL,
                finished_at TEXT NOT NULL, status TEXT NOT NULL,
                files_processed INTEGER NOT NULL, windows_scored INTEGER NOT NULL,
                alerts_found INTEGER NOT NULL, message TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS incident_reviews (
                incident_id TEXT PRIMARY KEY, status TEXT NOT NULL,
                analyst TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL DEFAULT '',
                classification_reason TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            """
        )

    def close(self) -> None:
        self.connection.close()

    def processed_paths(self) -> set[str]:
        rows = self.connection.execute("SELECT path FROM processed_files")
        return {row["path"] for row in rows}

    def mark_processed(self, paths: Iterable[Path]) -> None:
        now = utc_now()
        self.connection.executemany(
            "INSERT OR REPLACE INTO processed_files(path,size,mtime_ns,processed_at) VALUES(?,?,?,?)",
            [(str(path.resolve()), path.stat().st_size, path.stat().st_mtime_ns, now) for path in paths],
        )
        self.connection.commit()

    def add_windows(self, scored: pd.DataFrame) -> int:
        alerts = 0
        now = utc_now()
        for _, row in scored.iterrows():
            details = {column: _json_value(value) for column, value in row.items()}
            identity = "|".join(
                str(details.get(column, ""))
                for column in (
                    "window_start", "exporter_id", "observation_domain_id",
                    "input_interface", "src_ip",
                )
            )
            window_id = hashlib.sha256(identity.encode("utf-8")).hexdigest()
            combined = int(details.get("combined_alert") or 0)
            alerts += combined
            self.connection.execute(
                """
                INSERT OR REPLACE INTO windows(
                    window_id,window_start,exporter_id,source_ip,severity,combined_alert,
                    model_alert,rule_alert,model_score,rule_score,flow_count,total_bytes,
                    details_json,recorded_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    window_id, str(details.get("window_start", "unknown")),
                    str(details.get("exporter_id", "unknown")),
                    str(details.get("src_ip", "unknown")),
                    str(details.get("severity", "normal")), combined,
                    int(details.get("model_alert") or 0), int(details.get("rule_alert") or 0),
                    float(details.get("model_score") or 0), float(details.get("rule_score") or 0),
                    int(details.get("flow_count") or 0), float(details.get("total_bytes") or 0),
                    json.dumps(details, ensure_ascii=False), now,
                ),
            )
        self.connection.commit()
        return alerts

    def add_run(
        self, started_at: str, status: str, files: int, windows: int, alerts: int, message: str
    ) -> None:
        self.connection.execute(
            "INSERT INTO runs(started_at,finished_at,status,files_processed,windows_scored,alerts_found,message) VALUES(?,?,?,?,?,?,?)",
            (started_at, utc_now(), status, files, windows, alerts, message),
        )
        self.connection.commit()

    def save_review(
        self,
        incident_id: str,
        status: str,
        *,
        analyst: str = "",
        owner: str = "",
        classification_reason: str = "",
        note: str = "",
    ) -> dict[str, Any]:
        """Create or update an operator review without altering anomaly evidence."""
        if not incident_id or len(incident_id) > 128:
            raise ValueError("A valid incident_id is required.")
        if status not in REVIEW_STATUSES:
            raise ValueError("Invalid review status: " + status)
        fields = {
            "analyst": analyst.strip(), "owner": owner.strip(),
            "classification_reason": classification_reason.strip(), "note": note.strip(),
        }
        if any(len(value) > 2000 for value in fields.values()):
            raise ValueError("Review fields must be 2000 characters or fewer.")
        now = utc_now()
        self.connection.execute(
            """INSERT INTO incident_reviews(
            incident_id,status,analyst,owner,classification_reason,note,created_at,updated_at
            ) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(incident_id) DO UPDATE SET
            status=excluded.status, analyst=excluded.analyst, owner=excluded.owner,
            classification_reason=excluded.classification_reason, note=excluded.note,
            updated_at=excluded.updated_at""",
            (incident_id, status, fields["analyst"], fields["owner"],
             fields["classification_reason"], fields["note"], now, now),
        )
        self.connection.commit()
        return dict(self.connection.execute(
            "SELECT * FROM incident_reviews WHERE incident_id=?", (incident_id,)
        ).fetchone())

    def reviews(self) -> dict[str, dict[str, Any]]:
        return {
            row["incident_id"]: dict(row)
            for row in self.connection.execute("SELECT * FROM incident_reviews")
        }

    def review_metrics(self) -> dict[str, Any]:
        rows = self.connection.execute(
            "SELECT status, COUNT(*) count FROM incident_reviews GROUP BY status"
        ).fetchall()
        counts = {status: 0 for status in REVIEW_STATUSES}
        counts.update({row["status"]: int(row["count"]) for row in rows})
        reviewed = sum(value for key, value in counts.items() if key != "new")
        classified = counts["expected"] + counts["suspicious"] + counts["false_positive"]
        return {
            "counts": counts,
            "reviewed": reviewed,
            "classified": classified,
            "suspicious_share_percent": (
                100 * counts["suspicious"] / classified if classified else None
            ),
        }

    def model_readiness(self) -> dict[str, Any]:
        """Report whether retained history can support the guarded challenger workflow."""
        rows = self.connection.execute(
            "SELECT window_start, combined_alert FROM windows ORDER BY window_start"
        ).fetchall()
        if not rows:
            return {
                "ready": False,
                "state": "collecting",
                "continuous_hours": 0.0,
                "required_continuous_hours": 192.0,
                "clean_training_days": 0.0,
                "required_training_days": MODEL_MIN_TRAINING_DAYS,
                "holdout_hours": 0.0,
                "required_holdout_hours": MODEL_HOLDOUT_HOURS,
                "holdout_distinct_periods": 0,
                "required_holdout_periods": 144,
                "blockers": ["No scored telemetry windows are retained yet."],
            }

        timestamps = [datetime.fromisoformat(row["window_start"]) for row in rows]
        distinct = sorted(set(timestamps))
        latest = distinct[-1]
        continuous_start = distinct[0]
        for left, right in zip(distinct, distinct[1:]):
            if (right - left).total_seconds() > MODEL_EXPECTED_INTERVAL_SECONDS * 1.5:
                continuous_start = right
        continuous_hours = (latest - continuous_start).total_seconds() / 3600

        cutoff = latest - timedelta(hours=MODEL_HOLDOUT_HOURS)
        historical_clean = [
            timestamp for timestamp, row in zip(timestamps, rows)
            if timestamp < cutoff and not int(row["combined_alert"])
        ]
        clean_training_days = (
            (max(historical_clean) - min(historical_clean)).total_seconds() / 86400
            if historical_clean else 0.0
        )
        holdout = [timestamp for timestamp in timestamps if timestamp >= cutoff]
        holdout_distinct = sorted(set(holdout))
        holdout_hours = (
            (holdout_distinct[-1] - holdout_distinct[0]).total_seconds() / 3600
            if len(holdout_distinct) >= 2 else 0.0
        )
        required_continuous_hours = 24 * (MODEL_MIN_TRAINING_DAYS + 1)
        required_holdout_periods = int(MODEL_HOLDOUT_HOURS * 12 * 0.5)
        blockers = []
        if continuous_hours < required_continuous_hours:
            blockers.append(
                f"Continuous telemetry: {continuous_hours:.1f} of "
                f"{required_continuous_hours:.0f} required hours."
            )
        if clean_training_days < MODEL_MIN_TRAINING_DAYS:
            blockers.append(
                f"Clean pre-holdout history: {clean_training_days:.2f} of "
                f"{MODEL_MIN_TRAINING_DAYS:.0f} required days."
            )
        if holdout_hours < MODEL_HOLDOUT_HOURS * 0.8:
            blockers.append(
                f"Holdout time coverage: {holdout_hours:.1f} of at least "
                f"{MODEL_HOLDOUT_HOURS * 0.8:.1f} required hours."
            )
        if len(holdout_distinct) < required_holdout_periods:
            blockers.append(
                f"Holdout periods: {len(holdout_distinct)} of "
                f"{required_holdout_periods} required."
            )
        return {
            "ready": not blockers,
            "state": "ready" if not blockers else "collecting",
            "continuous_hours": continuous_hours,
            "required_continuous_hours": required_continuous_hours,
            "clean_training_days": clean_training_days,
            "required_training_days": MODEL_MIN_TRAINING_DAYS,
            "holdout_hours": holdout_hours,
            "required_holdout_hours": MODEL_HOLDOUT_HOURS,
            "holdout_distinct_periods": len(holdout_distinct),
            "required_holdout_periods": required_holdout_periods,
            "blockers": blockers,
        }

    def prune(self, history_days: int = 30) -> dict[str, int]:
        """Bound scored history and discard markers only for captures no longer present."""
        if history_days < 1:
            raise ValueError("history_days must be at least 1")
        cutoff = (datetime.now(timezone.utc) - timedelta(days=history_days)).isoformat()
        windows = self.connection.execute(
            "DELETE FROM windows WHERE recorded_at < ?", (cutoff,)
        ).rowcount
        runs = self.connection.execute(
            "DELETE FROM runs WHERE finished_at < ?", (cutoff,)
        ).rowcount
        reviews = self.connection.execute(
            "DELETE FROM incident_reviews WHERE updated_at < ?", (cutoff,)
        ).rowcount
        processed_rows = list(self.connection.execute("SELECT path FROM processed_files"))
        missing = [row["path"] for row in processed_rows if not Path(row["path"]).exists()]
        if missing:
            self.connection.executemany(
                "DELETE FROM processed_files WHERE path = ?", [(path,) for path in missing]
            )
        self.connection.commit()
        return {
            "windows": windows, "runs": runs, "reviews": reviews,
            "processed_files": len(missing),
        }

    def dashboard_payload(
        self, source_health: list[dict[str, Any]], history_days: int = 30
    ) -> tuple[dict, list[dict]]:
        totals = self.connection.execute(
            """SELECT COUNT(*) windows, COALESCE(SUM(flow_count),0) flows,
            COALESCE(SUM(total_bytes),0) bytes, COALESCE(SUM(combined_alert),0) alerts,
            COUNT(DISTINCT exporter_id) exporters, COUNT(DISTINCT source_ip) source_ips
            FROM windows"""
        ).fetchone()
        run = self.connection.execute("SELECT * FROM runs ORDER BY run_id DESC LIMIT 1").fetchone()
        data_run = self.connection.execute(
            "SELECT * FROM runs WHERE files_processed > 0 ORDER BY run_id DESC LIMIT 1"
        ).fetchone()
        timeline_rows = self.connection.execute(
            """SELECT window_start, SUM(total_bytes) bytes, SUM(combined_alert) alerts
            FROM windows GROUP BY window_start ORDER BY window_start DESC LIMIT 96"""
        ).fetchall()
        scored_time_rows = self.connection.execute(
            "SELECT DISTINCT window_start FROM windows ORDER BY window_start"
        ).fetchall()
        scored_continuity = timestamp_continuity(
            datetime.fromisoformat(row["window_start"]) for row in scored_time_rows
        )
        alert_rows = self.connection.execute(
            "SELECT details_json FROM windows WHERE combined_alert=1 ORDER BY window_start DESC LIMIT 500"
        ).fetchall()
        severity_rows = self.connection.execute(
            "SELECT severity, COUNT(*) count FROM windows WHERE combined_alert=1 GROUP BY severity"
        ).fetchall()
        detail_rows = self.connection.execute(
            "SELECT details_json FROM windows ORDER BY window_start DESC LIMIT 10000"
        ).fetchall()
        details = [json.loads(row["details_json"]) for row in detail_rows]

        talkers: dict[str, dict[str, Any]] = {}
        interfaces: dict[str, dict[str, Any]] = {}
        protocol = {"TCP": 0.0, "UDP": 0.0, "ICMP": 0.0, "Other": 0.0}
        detector = {"both": 0, "model_only": 0, "rule_only": 0, "normal": 0}
        for item in details:
            flows = int(item.get("flow_count") or 0)
            byte_count = float(item.get("total_bytes") or 0)
            alert = int(item.get("combined_alert") or 0)
            source_ip = str(item.get("src_ip") or "unknown")
            talker = talkers.setdefault(
                source_ip,
                {"source_ip": source_ip, "bytes": 0.0, "flows": 0, "alerts": 0, "windows": 0},
            )
            talker["bytes"] += byte_count
            talker["flows"] += flows
            talker["alerts"] += alert
            talker["windows"] += 1

            interface_name = str(item.get("interface_name") or item.get("input_interface") or "unknown")
            exporter_name = str(item.get("exporter_name") or item.get("exporter_id") or "unknown")
            interface_key = f"{exporter_name}|{interface_name}"
            interface = interfaces.setdefault(
                interface_key,
                {
                    "interface": interface_name,
                    "exporter": exporter_name,
                    "description": str(item.get("interface_description") or ""),
                    "bytes": 0.0,
                    "flows": 0,
                    "alerts": 0,
                    "source_ips": set(),
                },
            )
            interface["bytes"] += byte_count
            interface["flows"] += flows
            interface["alerts"] += alert
            interface["source_ips"].add(source_ip)

            tcp = flows * float(item.get("tcp_ratio") or 0)
            udp = flows * float(item.get("udp_ratio") or 0)
            icmp = flows * float(item.get("icmp_ratio") or 0)
            protocol["TCP"] += tcp
            protocol["UDP"] += udp
            protocol["ICMP"] += icmp
            protocol["Other"] += max(0.0, flows - tcp - udp - icmp)

            model = bool(item.get("model_alert"))
            rule = bool(item.get("rule_alert"))
            detector["both" if model and rule else "model_only" if model else "rule_only" if rule else "normal"] += 1

        interface_summary = []
        for item in interfaces.values():
            item["source_ips"] = len(item["source_ips"])
            interface_summary.append(item)
        top_talkers = sorted(talkers.values(), key=lambda item: item["bytes"], reverse=True)[:12]
        interface_summary.sort(key=lambda item: item["bytes"], reverse=True)
        total_windows = int(totals["windows"])
        status = {
            "generated_at": utc_now(),
            "refresh_seconds": 300,
            "history_days": history_days,
            "totals": {
                **dict(totals),
                "alert_rate": (100 * int(totals["alerts"]) / total_windows) if total_windows else 0,
                "interfaces": len(interface_summary),
            },
            "last_run": dict(run) if run else None,
            "last_data_run": dict(data_run) if data_run else None,
            "sources": source_health,
            "collection": {
                "state": (
                    "stale" if any(item["state"] == "stale" for item in source_health)
                    else "degraded" if (
                        any(item["state"] == "degraded" for item in source_health)
                        or scored_continuity["continuity_state"] == "gapped"
                    )
                    else "healthy"
                ),
                "capture_gap_count": sum(
                    int(item.get("gap_count") or 0) for item in source_health
                ),
                "data_gap_count": scored_continuity["gap_count"],
                "gap_count": (
                    sum(int(item.get("gap_count") or 0) for item in source_health)
                    + scored_continuity["gap_count"]
                ),
                "largest_gap_seconds": max(
                    [int(item.get("largest_gap_seconds") or 0) for item in source_health]
                    + [int(scored_continuity["largest_gap_seconds"])],
                ),
                "data_continuity": scored_continuity,
            },
            "model_readiness": self.model_readiness(),
            "severity": {row["severity"]: row["count"] for row in severity_rows},
            "timeline": [dict(row) for row in reversed(timeline_rows)],
            "protocol": protocol,
            "detector": detector,
            "interfaces": interface_summary,
            "top_talkers": top_talkers,
        }
        alerts = [json.loads(row["details_json"]) for row in alert_rows]
        return status, alerts


def source_health(directories: Iterable[str | Path]) -> list[dict[str, Any]]:
    result = []
    now = datetime.now(timezone.utc).timestamp()
    for value in directories:
        directory = Path(value)
        captures = discover_closed_captures([directory])
        latest = captures[-1] if captures else None
        age = round(now - latest.stat().st_mtime) if latest else None
        continuity = capture_continuity(captures)
        state = "healthy" if age is not None and age <= 900 else "stale"
        if state == "healthy" and continuity["continuity_state"] == "gapped":
            state = "degraded"
        result.append(
            {
                "name": directory.name,
                "path": str(directory),
                "state": state,
                "latest_file": latest.name if latest else None,
                "age_seconds": age,
                **continuity,
            }
        )
    return result


def correlate_incidents(alerts: list[dict[str, Any]], gap_minutes: int = 15) -> list[dict[str, Any]]:
    """Collapse recurring candidate windows into operator-facing incidents."""
    severity_rank = {"normal": 0, "low": 1, "medium": 2, "high": 3}
    ordered = sorted(
        alerts,
        key=lambda item: (
            str(item.get("exporter_id", "")),
            str(item.get("input_interface", "")),
            str(item.get("src_ip", "")),
            pd.Timestamp(item.get("window_start")),
        ),
    )
    groups: list[list[dict[str, Any]]] = []
    current: list[dict[str, Any]] = []
    current_key: tuple[str, str, str] | None = None
    previous_time: pd.Timestamp | None = None
    gap = pd.Timedelta(minutes=gap_minutes)
    for alert in ordered:
        key = (
            str(alert.get("exporter_id", "unknown")),
            str(alert.get("input_interface", "unknown")),
            str(alert.get("src_ip", "unknown")),
        )
        timestamp = pd.Timestamp(alert.get("window_start"))
        if current and (key != current_key or timestamp - previous_time > gap):
            groups.append(current)
            current = []
        current.append(alert)
        current_key = key
        previous_time = timestamp
    if current:
        groups.append(current)

    incidents = []
    for members in groups:
        members.sort(key=lambda item: pd.Timestamp(item.get("window_start")))
        latest = dict(members[-1])
        severity = max(
            (str(item.get("severity", "normal")) for item in members),
            key=lambda value: severity_rank.get(value, 0),
        )
        reasons = sorted(
            {
                reason.strip()
                for item in members
                for reason in str(item.get("rule_reasons", "none")).split(",")
                if reason.strip() and reason.strip() != "none"
            }
        )
        model_seen = any(bool(item.get("model_alert")) for item in members)
        rule_seen = any(bool(item.get("rule_alert")) for item in members)
        max_rule = max(float(item.get("rule_score") or 0) for item in members)
        max_model = max(float(item.get("model_score") or 0) for item in members)
        trigger_details = []
        for reason in reasons:
            presentation = RULE_PRESENTATION.get(reason)
            if not presentation:
                continue
            ratio_key = f"rule_ratio_{reason}"
            strongest = max(members, key=lambda item: float(item.get(ratio_key) or 0))
            ratio = float(strongest.get(ratio_key) or 0)
            observed = float(strongest.get(presentation["feature"]) or 0)
            # Older retained rows predate per-rule ratio persistence. Keep the
            # behavior name visible and leave unavailable measurements explicit.
            threshold = observed / ratio if ratio > 0 else None
            trigger_details.append(
                {
                    "technical_name": reason,
                    "label": presentation["label"],
                    "meaning": presentation["meaning"],
                    "observed": observed,
                    "threshold": threshold,
                    "ratio": ratio or (max_rule if len(reasons) == 1 else None),
                    "unit": presentation["unit"],
                }
            )
        actionable_reasons = []
        if model_seen and rule_seen:
            actionable_reasons.append("Isolation Forest and adaptive threshold detector agreed")
        if len(members) >= 2:
            actionable_reasons.append(
                f"detected in {len(members)} distinct five-minute observation periods"
            )
        if max_rule >= 2.0:
            actionable_reasons.append(
                f"maximum measured feature was {max_rule:.2f}× its learned threshold"
            )
        behavior_summary = (
            ", ".join(detail["label"] for detail in trigger_details)
            if trigger_details
            else "Multivariate behavioral anomaly"
        )
        destination_totals: dict[str, dict[str, Any]] = {}
        port_totals: dict[tuple[str, int], dict[str, Any]] = {}
        for item in members:
            for destination in item.get("top_destinations") or []:
                ip = str(destination.get("ip") or "unknown")
                total = destination_totals.setdefault(
                    ip, {"ip": ip, "scope": destination.get("scope", "unknown"),
                         "bytes": 0.0, "packets": 0, "flows": 0},
                )
                for field in ("bytes", "packets", "flows"):
                    total[field] += destination.get(field) or 0
            for port in item.get("top_destination_ports") or []:
                key = (str(port.get("protocol") or "OTHER"), int(port.get("port") or 0))
                total = port_totals.setdefault(
                    key, {"protocol": key[0], "port": key[1],
                          "service": port.get("service", "unknown"), "bytes": 0.0, "flows": 0},
                )
                total["bytes"] += port.get("bytes") or 0
                total["flows"] += port.get("flows") or 0
        top_destinations = sorted(
            destination_totals.values(), key=lambda value: (value["bytes"], value["flows"]),
            reverse=True,
        )[:10]
        top_ports = sorted(
            port_totals.values(), key=lambda value: (value["bytes"], value["flows"]),
            reverse=True,
        )[:10]
        latest.update(
            {
                "incident_id": hashlib.sha256(
                    "|".join(
                        [
                            str(latest.get("exporter_id", "")),
                            str(latest.get("input_interface", "")),
                            str(latest.get("src_ip", "")),
                            str(members[0].get("window_start", "")),
                        ]
                    ).encode("utf-8")
                ).hexdigest()[:16],
                "first_seen": str(members[0].get("window_start")),
                "last_seen": str(members[-1].get("window_start")),
                "window_count": len(members),
                "severity": severity,
                "model_alert": int(model_seen),
                "rule_alert": int(rule_seen),
                "model_score": max_model,
                "rule_score": max_rule,
                "rule_reasons": ", ".join(reasons) or "none",
                "reported_bytes": sum(float(item.get("total_bytes") or 0) for item in members),
                "observation_period_minutes": 5,
                "behavior_summary": behavior_summary,
                "trigger_details": trigger_details,
                "actionable": bool(actionable_reasons),
                "priority_reasons": actionable_reasons,
                "top_destinations": top_destinations,
                "top_destination_ports": top_ports,
            }
        )
        incidents.append(latest)
    return sorted(
        incidents,
        key=lambda item: (
            bool(item["actionable"]),
            severity_rank.get(str(item["severity"]), 0),
            float(item["rule_score"]),
            pd.Timestamp(item["last_seen"]),
        ),
        reverse=True,
    )


def publish_dashboard(
    store: LiveStore, public_dir: str | Path, capture_dirs=(), history_days: int = 30
) -> None:
    root = Path(public_dir)
    api = root / "api"
    status, alerts = store.dashboard_payload(source_health(capture_dirs), history_days)
    incidents = correlate_incidents(alerts)
    reviews = store.reviews()
    for incident in incidents:
        review = reviews.get(incident["incident_id"])
        incident["review"] = review or {"status": "new", "analyst": "", "owner": "",
                                        "classification_reason": "", "note": ""}
    status["incidents"] = {
        "total": len(incidents),
        "actionable": sum(bool(item["actionable"]) for item in incidents),
        "open": sum(
            bool(item["actionable"])
            and item["review"]["status"] not in {"expected", "false_positive", "resolved"}
            for item in incidents
        ),
    }
    review_metrics = store.review_metrics()
    review_metrics["stored_records"] = sum(review_metrics["counts"].values())
    review_metrics["reviewed"] = sum(
        item["review"]["status"] != "new" for item in incidents if item["actionable"]
    )
    review_metrics["review_rate"] = (
        100 * review_metrics["reviewed"] / status["incidents"]["actionable"]
        if status["incidents"]["actionable"] else 0.0
    )
    status["review"] = review_metrics
    _atomic_json(status, api / "status.json")
    _atomic_json(alerts, api / "alerts.json")
    _atomic_json(incidents, api / "incidents.json")
    destination = root / "index.html"
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(LIVE_DASHBOARD, encoding="utf-8")


LIVE_DASHBOARD = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NetGuard AI — Operations Console</title><style>
:root{--bg:#06101d;--panel:#0d1b2c;--panel2:#11243a;--line:#203750;--text:#eef7ff;--muted:#8da5bd;--cyan:#35d4c3;--blue:#578bff;--violet:#9a7cff;--red:#ff6478;--amber:#ffb64b;--green:#54d69b}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 80% -10%,#174b72 0,transparent 33%),linear-gradient(180deg,#071423,#06101d 520px);color:var(--text);font:14px/1.45 Inter,ui-sans-serif,system-ui,sans-serif}header,main{width:min(1540px,94vw);margin:auto}header{display:flex;justify-content:space-between;align-items:end;padding:30px 0 20px;border-bottom:1px solid var(--line)}h1{margin:2px 0;font-size:31px;letter-spacing:-.7px}.eyebrow{color:var(--cyan);font-weight:800;letter-spacing:1.5px;text-transform:uppercase;font-size:11px}.muted,.hint{color:var(--muted)}.hint{font-size:12px;margin-top:3px}.status{text-align:right}.status strong{font-size:15px}.status .good{color:var(--green)}.status .bad{color:var(--red)}.cards{display:grid;grid-template-columns:repeat(6,1fr);gap:12px;margin:20px 0}.card,.panel{background:linear-gradient(150deg,var(--panel2),var(--panel));border:1px solid var(--line);border-radius:15px;box-shadow:0 15px 42px #0004}.card{padding:16px}.card span{display:block;color:var(--muted);font-size:10px;text-transform:uppercase;letter-spacing:.8px}.card strong{display:block;font-size:25px;margin-top:6px}.card small{color:var(--muted)}.grid-main{display:grid;grid-template-columns:2fr 1fr;gap:14px}.grid-3{display:grid;grid-template-columns:repeat(3,1fr);gap:14px}.grid-2{display:grid;grid-template-columns:1fr 1fr;gap:14px}.panel{padding:18px;margin-bottom:14px;min-width:0}.panel-head{display:flex;justify-content:space-between;gap:12px;align-items:start;margin-bottom:15px}.panel h2{font-size:16px;margin:0}.source{display:grid;grid-template-columns:12px 1fr auto;gap:9px;align-items:center;padding:11px 3px;border-bottom:1px solid var(--line)}.dot{width:9px;height:9px;border-radius:50%;background:var(--red);box-shadow:0 0 12px currentColor}.healthy .dot{background:var(--cyan)}svg{width:100%;height:235px}.axis{stroke:#31485f}.area{fill:#578bff22}.trend{fill:none;stroke:var(--blue);stroke-width:3}.alert-dot{fill:var(--amber);stroke:#fff;stroke-width:1.5}.chart-label{fill:var(--muted);font-size:11px}.donut-wrap{display:flex;align-items:center;justify-content:center;gap:24px;min-height:165px}.donut{width:145px;height:145px;border-radius:50%;display:grid;place-items:center;position:relative}.donut:after{content:"";position:absolute;width:88px;height:88px;border-radius:50%;background:var(--panel)}.donut-center{z-index:1;text-align:center}.donut-center strong,.donut-center span{display:block}.donut-center strong{font-size:21px}.donut-center span{color:var(--muted);font-size:11px}.legend{display:grid;gap:8px;min-width:125px}.legend-row{display:grid;grid-template-columns:9px 1fr auto;gap:8px;align-items:center}.swatch{width:8px;height:8px;border-radius:50%}.bars{display:grid;gap:12px}.bar-row{display:grid;grid-template-columns:minmax(110px,1fr) 2fr 78px;gap:10px;align-items:center}.bar-label{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.bar-track{height:9px;background:#071421;border-radius:8px;overflow:hidden}.bar-fill{height:100%;border-radius:8px;background:linear-gradient(90deg,var(--blue),var(--cyan))}.bar-value{text-align:right;font-weight:700}.toolbar{display:flex;gap:9px;margin-bottom:12px;flex-wrap:wrap}.toolbar input,.toolbar select{background:#071421;border:1px solid var(--line);color:var(--text);padding:9px 11px;border-radius:9px;font:inherit}.toolbar input{flex:1;min-width:240px}table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:10px;border-bottom:1px solid var(--line);white-space:nowrap}th{color:var(--muted);font-size:10px;text-transform:uppercase;letter-spacing:.5px}.table{overflow:auto;max-height:500px}tbody tr.alert-record{cursor:pointer}tbody tr.alert-record:hover{background:#578bff12}.pill{padding:3px 8px;border-radius:20px;font-weight:700}.high{background:#ffb64b33;color:#ffd18c}.medium{background:#578bff33;color:#b4c9ff}.low{background:#68798b33;color:#b8c7d5}.confirmed{background:#ff647833;color:#ff9cab}.detector{font-size:11px;color:var(--muted)}.empty{padding:35px;text-align:center;color:var(--muted)}dialog{width:min(760px,92vw);border:1px solid var(--line);border-radius:17px;background:#0b1929;color:var(--text);padding:0;box-shadow:0 30px 100px #000a}dialog::backdrop{background:#02070dcc;backdrop-filter:blur(4px)}.modal-head{display:flex;justify-content:space-between;padding:20px;border-bottom:1px solid var(--line)}.modal-head h2{margin:0}.close{border:0;background:#1a3048;color:white;width:32px;height:32px;border-radius:50%;cursor:pointer}.modal-body{padding:20px}.detail-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin:14px 0}.detail{padding:12px;background:#10243a;border-radius:10px}.detail span,.detail strong{display:block}.detail span{color:var(--muted);font-size:10px;text-transform:uppercase}.explanation{padding:14px;border-left:3px solid var(--amber);background:#ffb64b12;border-radius:5px}.trigger{padding:12px 0;border-bottom:1px solid var(--line)}.trigger:last-child{border:0}.glossary-grid{display:grid;grid-template-columns:repeat(2,1fr);gap:12px;margin-top:14px}.term{padding:13px;background:#10243a;border-radius:10px}.term strong{display:block;margin-bottom:4px}.footer-note{color:var(--muted);font-size:11px;margin:14px 0 24px}@media(max-width:1050px){.cards{grid-template-columns:repeat(3,1fr)}.grid-3{grid-template-columns:1fr 1fr}.grid-3 .panel:last-child{grid-column:span 2}}@media(max-width:760px){header{align-items:start}.grid-main,.grid-2,.grid-3{grid-template-columns:1fr}.grid-3 .panel:last-child{grid-column:auto}.cards{grid-template-columns:repeat(2,1fr)}.donut-wrap{flex-direction:column}.detail-grid,.glossary-grid{grid-template-columns:1fr 1fr}}
.toolbar button,.review-form input,.review-form select,.review-form textarea{background:#071421;border:1px solid var(--line);color:var(--text);padding:9px 11px;border-radius:9px;font:inherit}.toolbar button,.review-form button{cursor:pointer;background:var(--blue);color:white;border:0;font-weight:800}.suspicious{background:#ffb64b33;color:#ffd18c}.investigating{background:#578bff33;color:#b4c9ff}.new{background:#68798b33;color:#b8c7d5}.expected,.resolved{background:#54d69b22;color:#84e6b8}.false_positive{background:#9a7cff22;color:#c1afff}.context-grid{display:grid;grid-template-columns:1fr 1fr;gap:14px}.context-grid .table{max-height:280px}.review-form{display:grid;grid-template-columns:repeat(2,1fr);gap:10px;padding:16px;background:#10243a;border-radius:12px}.review-form label{display:grid;gap:5px;color:var(--muted);font-size:11px}.review-form .wide{grid-column:1/-1}.review-form textarea{min-height:80px;resize:vertical}.review-form button{padding:11px;border-radius:9px}.save-state{align-self:center;color:var(--green)}@media(max-width:760px){.context-grid,.review-form{grid-template-columns:1fr}.review-form .wide{grid-column:auto}}
</style></head><body>
<header><div><div class="eyebrow">Live network behavior analytics</div><h1>NetGuard AI</h1><div class="muted">Explainable detection · persistent history · five-minute telemetry</div></div><div class="status"><strong id="state">Loading telemetry…</strong><div class="muted" id="updated"></div><div class="muted" id="countdown"></div></div></header>
<main><section class="cards" id="cards"></section>
<div class="grid-main"><section class="panel"><div class="panel-head"><div><h2>Traffic and candidate timeline</h2><div class="hint">Reported bytes per five-minute window; amber markers show candidate windows.</div></div><strong id="timelineRange"></strong></div><svg id="timeline" viewBox="0 0 900 235"></svg></section><section class="panel"><div class="panel-head"><div><h2>Telemetry sources</h2><div class="hint">Freshness, continuity, and safe model-update readiness.</div></div></div><div id="sources"></div><div class="footer-note" id="lastData"></div><div id="modelReadiness"></div></section></div>
<div class="grid-3"><section class="panel"><div class="panel-head"><div><h2>Protocol mix</h2><div class="hint">Approximate flow-record distribution.</div></div></div><div id="protocol"></div></section><section class="panel"><div class="panel-head"><div><h2>Detector evidence</h2><div class="hint">Whether Isolation Forest, adaptive thresholds, or both identified unusual behavior.</div></div></div><div id="detector"></div></section><section class="panel"><div class="panel-head"><div><h2>Review priority</h2><div class="hint">Queue ordering based on evidence; never a verdict of compromise.</div></div></div><div id="severityChart"></div></section></div>
<div class="grid-2"><section class="panel"><div class="panel-head"><div><h2>Interface observation points</h2><div class="hint">Traffic and alert attribution by switch ingress interface.</div></div></div><div class="bars" id="interfaces"></div></section><section class="panel"><div class="panel-head"><div><h2>Top talkers</h2><div class="hint">Sources ranked by reported bytes across retained scored windows.</div></div></div><div class="table"><table><thead><tr><th>Source</th><th>Traffic</th><th>Flows</th><th>Alerts</th></tr></thead><tbody id="talkers"></tbody></table></div></section></div>
<section class="panel"><div class="panel-head"><div><h2>Correlated investigation queue</h2><div class="hint">Open a row for destination context, measurements, ownership, notes, and classification.</div></div><strong id="visibleAlerts"></strong></div><div class="toolbar"><input id="search" placeholder="Search source, behavior, exporter, interface, owner, or note"><select id="reviewFilter"><option value="open">Open queue</option><option value="all">All retained investigations</option><option value="new">New</option><option value="investigating">Investigating</option><option value="expected">Expected</option><option value="suspicious">Suspicious</option><option value="false_positive">False positive</option><option value="resolved">Resolved</option></select><select id="severity"><option value="">All review priorities</option><option value="high">Review first</option><option value="medium">Review</option><option value="low">Context</option></select><select id="detectorFilter"><option value="">All evidence types</option><option value="both">Isolation Forest + threshold</option><option value="model">Isolation Forest only</option><option value="rule">Threshold only</option></select><button id="exportCsv">Export visible CSV</button></div><div class="table"><table><thead><tr><th>Last observed</th><th>Workflow</th><th>Review priority</th><th>Observed behavior</th><th>Source</th><th>Ingress interface</th><th>5-minute periods</th><th>Detection evidence</th><th>Max threshold ratio</th></tr></thead><tbody id="alerts"></tbody></table></div></section><details class="panel"><summary><strong>What these technical terms mean</strong> <span class="hint">Open dashboard glossary</span></summary><div class="glossary-grid"><div class="term"><strong>Five-minute observation period</strong>All NetFlow records from one source, exporter, and ingress interface are aggregated into one fixed five-minute interval. Three periods means three separately detected intervals, not three packets or three attacks.</div><div class="term"><strong>Isolation Forest</strong>An unsupervised model that compares thirteen traffic features. It reports statistical rarity, not malicious intent or attack probability.</div><div class="term"><strong>Adaptive threshold</strong>A robust limit learned from baseline traffic using the larger of the 99.5th percentile and median plus six scaled median absolute deviations.</div><div class="term"><strong>Threshold ratio</strong>Observed measurement divided by its learned limit. 1.04× means 4% above the limit; 2.00× means twice the limit.</div><div class="term"><strong>Detector agreement</strong>Isolation Forest and at least one explicit threshold both identified unusual behavior. Agreement raises review priority but does not confirm compromise.</div><div class="term"><strong>Correlation</strong>Repeated detections for one source on one ingress interface are grouped to reduce duplicate operator work. Raw evidence remains available below.</div></div></details><details class="panel"><summary><strong>Raw five-minute candidate history</strong> <span class="hint" id="rawCount"></span></summary><div class="table"><table><thead><tr><th>Observation period</th><th>Review priority</th><th>Source</th><th>Ingress interface</th><th>Detection evidence</th><th>Technical trigger</th></tr></thead><tbody id="rawAlerts"></tbody></table></div></details><div class="footer-note">NetGuard analyzes NetFlow metadata, not packet payloads. Operator classifications are stored separately from detector evidence and never rewrite historical model or rule results.</div></main>
<dialog id="detailModal"><div class="modal-head"><div><div class="eyebrow">Candidate window</div><h2 id="modalTitle"></h2></div><button class="close" onclick="detailModal.close()">×</button></div><div class="modal-body" id="modalBody"></div></dialog>
<script>
const esc=v=>String(v??'—').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));const compact=n=>Intl.NumberFormat('en',{notation:'compact',maximumFractionDigits:1}).format(Number(n||0));const bytes=n=>{let v=Number(n||0),u=['B','KB','MB','GB','TB'],i=0;while(v>=1000&&i<u.length-1){v/=1000;i++}return `${v.toFixed(i?1:0)} ${u[i]}`};const when=v=>v?new Date(v).toLocaleString():'—';let alertData=[],incidentData=[],visibleIncidents=[],activeIncident=null,refreshSeconds=300,nextRefresh=0;
const detectorName=a=>a.model_alert&&a.rule_alert?'Isolation Forest + threshold':a.model_alert?'Isolation Forest only':'Adaptive threshold only';const detectorKey=a=>a.model_alert&&a.rule_alert?'both':a.model_alert?'model':'rule';const priorityName=a=>a.severity==='high'?'Review first':a.severity==='medium'?'Review':'Context';const behaviorName=a=>a.behavior_summary||(a.rule_reasons&&a.rule_reasons!=='none'?a.rule_reasons.replaceAll('_',' '):'Multivariate behavioral anomaly');
const reviewStatus=a=>a.review?.status||'new';const reviewLabel=v=>String(v||'new').replaceAll('_',' ').replace(/\\b\\w/g,c=>c.toUpperCase());
function donut(target,data,colors,centerLabel){const entries=Object.entries(data),total=entries.reduce((s,x)=>s+Number(x[1]),0)||1;let at=0,stops=[];entries.forEach(([k,v],i)=>{const end=at+100*Number(v)/total;stops.push(`${colors[i]} ${at}% ${end}%`);at=end});target.innerHTML=`<div class="donut-wrap"><div class="donut" style="background:conic-gradient(${stops.join(',')})"><div class="donut-center"><strong>${compact(total)}</strong><span>${esc(centerLabel)}</span></div></div><div class="legend">${entries.map(([k,v],i)=>`<div class="legend-row"><i class="swatch" style="background:${colors[i]}"></i><span>${esc(k.replaceAll('_',' '))}</span><strong>${compact(v)}</strong></div>`).join('')}</div></div>`}
function bars(target,data,label,value,display){const max=Math.max(...data.map(value),1);target.innerHTML=data.map(x=>`<div class="bar-row"><span class="bar-label" title="${esc(label(x))}">${esc(label(x))}</span><div class="bar-track"><div class="bar-fill" style="width:${100*value(x)/max}%"></div></div><span class="bar-value">${esc(display(x))}</span></div>`).join('')||'<div class="empty">Waiting for data</div>'}
function renderTimeline(data){const svg=document.querySelector('#timeline'),w=900,h=235,p=30,vals=data.map(x=>Number(x.bytes||0)),max=Math.max(...vals,1);if(!data.length){svg.innerHTML='<text x="450" y="115" text-anchor="middle" class="chart-label">Waiting for scored windows</text>';return}const pts=vals.map((v,i)=>[data.length===1?w/2:p+i*(w-2*p)/(data.length-1),h-p-v*(h-2*p)/max]),line=pts.map(x=>x.join(',')).join(' '),area=`M ${pts[0][0]},${h-p} L ${line.replaceAll(' ',' L ')} L ${pts.at(-1)[0]},${h-p} Z`;svg.innerHTML=`<line class="axis" x1="${p}" y1="${h-p}" x2="${w-p}" y2="${h-p}"/><path class="area" d="${area}"/><polyline class="trend" points="${line}"/>`+data.map((x,i)=>`<g><circle class="${Number(x.alerts)>0?'alert-dot':''}" cx="${pts[i][0]}" cy="${pts[i][1]}" r="${Number(x.alerts)>0?5:2}"><title>${when(x.window_start)} · ${bytes(x.bytes)} · ${x.alerts} alerts</title></circle></g>`).join('')+`<text x="${p}" y="15" class="chart-label">Peak ${bytes(max)}</text>`;document.querySelector('#timelineRange').textContent=data.length+' windows'}
function renderAlerts(){const q=document.querySelector('#search').value.toLowerCase(),sev=document.querySelector('#severity').value,det=document.querySelector('#detectorFilter').value,workflow=document.querySelector('#reviewFilter').value,closed=['expected','false_positive','resolved'];visibleIncidents=incidentData.filter(a=>{const state=reviewStatus(a),workflowMatch=workflow==='all'||(workflow==='open'?!closed.includes(state):state===workflow);return a.actionable&&workflowMatch&&(!sev||a.severity===sev)&&(!det||detectorKey(a)===det)&&(!q||JSON.stringify(a).toLowerCase().includes(q))});document.querySelector('#visibleAlerts').textContent=visibleIncidents.length+' visible investigations';document.querySelector('#alerts').innerHTML=visibleIncidents.map(a=>{const i=incidentData.indexOf(a),state=reviewStatus(a);return `<tr class="alert-record" data-index="${i}"><td>${esc(when(a.last_seen))}</td><td><span class="pill ${esc(state)}">${esc(reviewLabel(state))}</span></td><td><span class="pill ${esc(a.severity)}">${esc(priorityName(a))}</span></td><td>${esc(behaviorName(a))}</td><td>${esc(a.src_ip)}</td><td>${esc(a.interface_name||a.input_interface)}</td><td>${Number(a.window_count||1)}</td><td><span class="detector">${esc(detectorName(a))}</span></td><td>${Number(a.rule_score||0).toFixed(2)}×</td></tr>`}).join('')||'<tr><td colspan="9" class="empty">No matching investigations</td></tr>';document.querySelectorAll('.alert-record').forEach(row=>row.onclick=()=>showDetail(incidentData[Number(row.dataset.index)]));document.querySelector('#rawCount').textContent=`(${alertData.length} retained five-minute periods)`;document.querySelector('#rawAlerts').innerHTML=alertData.map(a=>`<tr><td>${esc(when(a.window_start))}</td><td><span class="pill ${esc(a.severity)}">${esc(priorityName(a))}</span></td><td>${esc(a.src_ip)}</td><td>${esc(a.interface_name||a.input_interface)}</td><td>${esc(detectorName(a))}</td><td>${esc(a.rule_reasons)}</td></tr>`).join('')}
function showDetail(a){
  activeIncident=a;document.querySelector('#modalTitle').textContent=a.src_ip+' · '+behaviorName(a);
  const explanation=a.model_alert&&a.rule_alert?'Isolation Forest found the combined thirteen-feature pattern statistically unusual, and at least one explicit adaptive threshold was also exceeded. This is stronger anomaly evidence, but it is not an attack verdict.':a.model_alert?'Isolation Forest found the combined thirteen-feature pattern statistically unusual. No explicit traffic-volume, fan-out, port-diversity, or average-flow threshold was exceeded.':'At least one explicit adaptive threshold was exceeded, while Isolation Forest considered the combined feature pattern consistent with its baseline.';
  const triggers=(a.trigger_details||[]).map(t=>`<div class="trigger"><strong>${esc(t.label)} <span class="muted">(${esc(t.technical_name)})</span></strong><div>${esc(t.meaning)}</div><div class="muted">${t.threshold==null?'Exact historical threshold unavailable for this older retained period':`Observed ${esc(compact(t.observed))} ${esc(t.unit)} · learned threshold ${esc(compact(t.threshold))} · ${Number(t.ratio).toFixed(2)}× threshold`}</div></div>`).join('');
  const periods=a.window_count||1,periodText=`Detected in ${periods} distinct five-minute observation period${periods===1?'':'s'} between ${when(a.first_seen||a.window_start)} and ${when(a.last_seen||a.window_start)}. Periods are aggregated telemetry intervals, not a count of attacks.`;
  const destinations=(a.top_destinations||[]).map(x=>`<tr><td>${esc(x.ip)}</td><td>${esc(reviewLabel(x.scope))}</td><td>${bytes(x.bytes)}</td><td>${compact(x.flows)}</td></tr>`).join('');
  const ports=(a.top_destination_ports||[]).map(x=>`<tr><td>${esc(String(x.protocol||'IP')+' / '+String(x.port||0))}</td><td>${esc(x.service||'Unmapped')}</td><td>${bytes(x.bytes)}</td><td>${compact(x.flows)}</td></tr>`).join('');
  const context=destinations||ports?`<h3>Observed destination context</h3><div class="context-grid"><div><div class="hint">Top destinations in the correlated periods</div><div class="table"><table><thead><tr><th>Destination</th><th>Scope</th><th>Traffic</th><th>Flows</th></tr></thead><tbody>${destinations||'<tr><td colspan="4" class="empty">None retained</td></tr>'}</tbody></table></div></div><div><div class="hint">Top destination ports in the correlated periods</div><div class="table"><table><thead><tr><th>Protocol / port</th><th>Service</th><th>Traffic</th><th>Flows</th></tr></thead><tbody>${ports||'<tr><td colspan="4" class="empty">None retained</td></tr>'}</tbody></table></div></div></div>`:'<div class="explanation"><strong>Destination context pending</strong><div>It becomes available for observation periods processed after this upgrade; historical detector evidence is preserved unchanged.</div></div>';
  const r=a.review||{},statuses=['new','investigating','expected','suspicious','false_positive','resolved'];
  document.querySelector('#modalBody').innerHTML=`<div class="muted">${esc(a.exporter_name)} · ${esc(a.interface_name)} · ${esc(a.interface_description)}</div><div class="detail-grid">${[['Review priority',priorityName(a)],['Observed behavior',behaviorName(a)],['5-minute periods',compact(periods)],['Reported traffic',bytes(a.reported_bytes||a.total_bytes)],['Latest flow records',compact(a.flow_count)],['Unique destination IPs',compact(a.unique_dst_ips)],['Unique destination ports',compact(a.unique_dst_ports)],['External flow ratio',a.external_flow_ratio==null?'—':Math.round(100*a.external_flow_ratio)+'%'],['Max threshold ratio',Number(a.rule_score||0).toFixed(2)+'×']].map(x=>`<div class="detail"><span>${x[0]}</span><strong>${esc(x[1])}</strong></div>`).join('')}</div><div class="explanation"><strong>${esc(detectorName(a))}</strong><div>${esc(explanation)}</div><div class="muted" style="margin-top:8px">${esc(periodText)}</div></div>${triggers?`<h3>Threshold measurements</h3>${triggers}`:''}${context}<h3>Operator review</h3><form class="review-form" id="reviewForm"><label>Status<select name="status">${statuses.map(x=>`<option value="${x}" ${reviewStatus(a)===x?'selected':''}>${esc(reviewLabel(x))}</option>`).join('')}</select></label><label>Analyst<input name="analyst" maxlength="120" value="${esc(r.analyst||'')}"></label><label>Owner<input name="owner" maxlength="120" value="${esc(r.owner||'')}"></label><label>Classification reason<input name="reason" maxlength="500" value="${esc(r.classification_reason||'')}"></label><label class="wide">Investigation note<textarea name="note" maxlength="4000">${esc(r.note||'')}</textarea></label><button type="submit">Save review</button><span id="saveState" class="save-state"></span></form><p class="footer-note">Suggested checks: map the source IP using DHCP or authentication records; validate destination context; correlate the time with firewall, endpoint, LibreNMS, NfSen, and maintenance activity.</p>`;
  document.querySelector('#reviewForm').addEventListener('submit',saveReview);document.querySelector('#detailModal').showModal();
}
async function saveReview(event){event.preventDefault();const state=document.querySelector('#saveState'),form=new FormData(event.currentTarget),payload={incident_id:activeIncident.incident_id,status:form.get('status'),analyst:form.get('analyst'),owner:form.get('owner'),classification_reason:form.get('reason'),note:form.get('note')};state.textContent='Saving…';try{const response=await fetch('review-api/review',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});if(!response.ok)throw Error(await response.text());activeIncident.review=await response.json();state.textContent='Saved';renderAlerts()}catch(error){state.textContent='Save failed: '+error.message}}
function exportVisibleCsv(){const fields=['last_seen','status','priority','behavior','source_ip','interface','periods','detector','max_threshold_ratio','owner','analyst','classification_reason','note'],quote=v=>'"'+String(v??'').replaceAll('"','""')+'"',rows=visibleIncidents.map(a=>[a.last_seen,reviewStatus(a),priorityName(a),behaviorName(a),a.src_ip,a.interface_name||a.input_interface,a.window_count,detectorName(a),Number(a.rule_score||0).toFixed(2),a.review?.owner,a.review?.analyst,a.review?.classification_reason,a.review?.note]);const blob=new Blob([[fields,...rows].map(row=>row.map(quote).join(',')).join('\\n')],{type:'text/csv'}),link=document.createElement('a');link.href=URL.createObjectURL(blob);link.download='netguard-investigations.csv';link.click();setTimeout(()=>URL.revokeObjectURL(link.href),1000)}
function renderModelReadiness(r){const ready=Boolean(r.ready),continuous=Number(r.continuous_hours||0),required=Number(r.required_continuous_hours||192),progress=Math.min(100,100*continuous/required),blockers=(r.blockers||[]).map(x=>`<div>• ${esc(x)}</div>`).join('');document.querySelector('#modelReadiness').innerHTML=`<div class="explanation" style="margin-top:14px"><strong>${ready?'Challenger evaluation ready':'Model update safely waiting for data'}</strong><div class="muted">Continuous telemetry ${continuous.toFixed(1)} / ${required.toFixed(0)} hours · ${progress.toFixed(1)}%</div><div style="margin-top:7px">${ready?'Training and chronological holdout requirements are satisfied. Promotion still requires operator review.':blockers}</div></div>`}
function render(s,a,i){const t=s.totals,collection=s.collection||{},operational=s.last_run?.status==='ok'&&collection.state==='healthy',review=s.review||{},stateText=collection.state==='degraded'?`Telemetry recovered · ${collection.gap_count} recent collection gap${collection.gap_count===1?'':'s'}`:collection.state==='stale'?'Telemetry stale · collector attention required':operational?'Telemetry operational':'Telemetry attention required';document.querySelector('#cards').innerHTML=[['Flow records',compact(t.flows),'retained scored metadata'],['Reported traffic',bytes(t.bytes),'exporter counters'],['Open investigations',compact(s.incidents.open??s.incidents.actionable),'after operator dispositions'],['Reviewed',compact(review.reviewed||0),(review.review_rate||0).toFixed(1)+'% of actionable queue'],['Raw candidate periods',compact(t.alerts),Number(t.alert_rate).toFixed(1)+'% of source periods'],['Observation points',compact(t.interfaces),'switch ingress interfaces']].map(x=>`<div class="card"><span>${x[0]}</span><strong>${x[1]}</strong><small>${x[2]}</small></div>`).join('');document.querySelector('#state').innerHTML=`<span class="${operational?'good':'bad'}">● ${esc(stateText)}</span>`;document.querySelector('#updated').textContent='Dashboard '+when(s.generated_at);refreshSeconds=s.refresh_seconds||300;nextRefresh=Date.now()+refreshSeconds*1000;document.querySelector('#sources').innerHTML=s.sources.map(x=>`<div class="source ${x.state}"><i class="dot"></i><div><strong>${esc(x.name)}</strong><div class="muted">${esc(x.latest_file)}</div></div><span>${x.gap_count?x.gap_count+' gap'+(x.gap_count===1?'':'s')+' · max '+Math.round(x.largest_gap_seconds/60)+'m':x.age_seconds==null?'no data':Math.round(x.age_seconds/60)+'m ago'}</span></div>`).join('')||'<div class="empty">No sources configured</div>';document.querySelector('#lastData').textContent=s.last_data_run?'Last data cycle: '+when(s.last_data_run.finished_at)+' · '+s.last_data_run.message:'No completed data cycle';renderModelReadiness(s.model_readiness||{});renderTimeline(s.timeline);donut(document.querySelector('#protocol'),s.protocol,['#578bff','#35d4c3','#ffb64b','#68798b'],'flow records');donut(document.querySelector('#detector'),{'both detectors':s.detector.both,'Isolation Forest only':s.detector.model_only,'threshold only':s.detector.rule_only},['#ffb64b','#9a7cff','#578bff'],'candidate periods');donut(document.querySelector('#severityChart'),{'review first':s.severity.high||0,'review':s.severity.medium||0,'context':s.severity.low||0},['#ffb64b','#578bff','#68798b'],'candidate periods');bars(document.querySelector('#interfaces'),s.interfaces,x=>x.interface,x=>Number(x.bytes),x=>bytes(x.bytes));document.querySelector('#talkers').innerHTML=s.top_talkers.map(x=>`<tr><td>${esc(x.source_ip)}</td><td>${bytes(x.bytes)}</td><td>${compact(x.flows)}</td><td>${x.alerts}</td></tr>`).join('')||'<tr><td colspan="4" class="empty">Waiting for data</td></tr>';alertData=a;incidentData=i;renderAlerts()}
async function refresh(){try{const stamp=Date.now(),responses=await Promise.all([fetch('api/status.json?'+stamp),fetch('api/alerts.json?'+stamp),fetch('api/incidents.json?'+stamp),fetch('review-api/reviews?'+stamp)]);if(responses.some(r=>!r.ok))throw Error('API unavailable');const s=await responses[0].json(),a=await responses[1].json(),incidents=await responses[2].json(),reviews=await responses[3].json(),byId=Object.fromEntries(reviews.map(r=>[r.incident_id,r]));incidents.forEach(item=>{if(byId[item.incident_id])item.review=byId[item.incident_id]});const actionable=incidents.filter(item=>item.actionable),reviewed=actionable.filter(item=>reviewStatus(item)!=='new').length;s.incidents.open=actionable.filter(item=>!['expected','false_positive','resolved'].includes(reviewStatus(item))).length;s.review=s.review||{};s.review.reviewed=reviewed;s.review.review_rate=actionable.length?100*reviewed/actionable.length:0;render(s,a,incidents)}catch(e){document.querySelector('#state').innerHTML='<span class="bad">● Dashboard data unavailable</span>'}}
document.querySelector('#search').addEventListener('input',renderAlerts);document.querySelector('#reviewFilter').addEventListener('change',renderAlerts);document.querySelector('#severity').addEventListener('change',renderAlerts);document.querySelector('#detectorFilter').addEventListener('change',renderAlerts);document.querySelector('#exportCsv').addEventListener('click',exportVisibleCsv);document.querySelector('#detailModal').addEventListener('click',e=>{if(e.target===e.currentTarget)e.currentTarget.close()});setInterval(()=>{const left=Math.max(0,Math.ceil((nextRefresh-Date.now())/1000));document.querySelector('#countdown').textContent=`Refresh in ${Math.floor(left/60)}:${String(left%60).padStart(2,'0')}`;if(left===0){nextRefresh=Date.now()+refreshSeconds*1000;refresh()}},1000);refresh();
</script></body></html>"""
