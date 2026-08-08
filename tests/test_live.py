import json
import stat
from pathlib import Path

import pandas as pd
import pytest

from netguard_ai.features import FEATURE_COLUMNS
from netguard_ai.lifecycle import build_candidate, promote_candidate
from netguard_ai.live import (
    LiveStore,
    capture_continuity,
    correlate_incidents,
    discover_closed_captures,
    publish_dashboard,
    source_health,
)
from netguard_ai.model import save_artifact, score_features, train_detector
from netguard_ai.review_api import _route_path, serve_review_api


def test_discover_closed_captures_ignores_current_and_metadata(tmp_path: Path):
    dated = tmp_path / "2026" / "08" / "06"
    dated.mkdir(parents=True)
    (dated / "nfcapd.202608062100").write_bytes(b"closed")
    (tmp_path / "nfcapd.current.123").write_bytes(b"current")
    (tmp_path / ".nfstat").write_bytes(b"metadata")

    captures = discover_closed_captures([tmp_path])

    assert [path.name for path in captures] == ["nfcapd.202608062100"]


def test_source_health_reports_recent_collection_gap(tmp_path: Path):
    for name in ("nfcapd.202608081200", "nfcapd.202608081205", "nfcapd.202608081220"):
        (tmp_path / name).write_bytes(b"capture")

    continuity = capture_continuity(discover_closed_captures([tmp_path]))
    health = source_health([tmp_path])[0]

    assert continuity["continuity_state"] == "gapped"
    assert continuity["gap_count"] == 1
    assert continuity["largest_gap_seconds"] == 600
    assert health["state"] == "degraded"
    assert health["last_gap_start"].endswith("12:05:00+00:00")
    assert health["last_gap_end"].endswith("12:20:00+00:00")

    store = LiveStore(tmp_path / "state.sqlite3")
    store.add_windows(pd.DataFrame([
        {"window_start": pd.Timestamp("2026-08-08T12:00:00Z"), "exporter_id": "switch-a",
         "input_interface": "23", "src_ip": "10.0.0.1", "flow_count": 1,
         "total_bytes": 100},
        {"window_start": pd.Timestamp("2026-08-08T12:20:00Z"), "exporter_id": "switch-a",
         "input_interface": "23", "src_ip": "10.0.0.1", "flow_count": 1,
         "total_bytes": 100},
    ]))
    public = tmp_path / "public"
    publish_dashboard(store, public, [tmp_path])
    status = json.loads((public / "api/status.json").read_text())
    dashboard = (public / "index.html").read_text()
    assert status["collection"]["state"] == "degraded"
    assert status["collection"]["capture_gap_count"] == 1
    assert status["collection"]["data_gap_count"] == 1
    assert status["collection"]["gap_count"] == 2
    assert status["model_readiness"]["ready"] is False
    assert status["model_readiness"]["blockers"]
    assert "Telemetry recovered" in dashboard
    assert "modelReadiness" in dashboard
    store.close()


def test_model_readiness_accepts_eight_continuous_days(tmp_path: Path):
    timestamps = pd.date_range("2026-08-01", periods=8 * 24 * 12 + 2, freq="5min", tz="UTC")
    scored = pd.DataFrame([
        {"window_start": timestamp, "exporter_id": "switch-a", "input_interface": "23",
         "src_ip": "10.0.0.1", "flow_count": 1, "total_bytes": 100}
        for timestamp in timestamps
    ])
    store = LiveStore(tmp_path / "state.sqlite3")
    store.add_windows(scored)

    readiness = store.model_readiness()

    assert readiness["ready"] is True
    assert readiness["continuous_hours"] >= 192
    assert readiness["clean_training_days"] >= 7
    assert readiness["holdout_distinct_periods"] >= 144
    assert readiness["blockers"] == []
    store.close()


def test_live_store_is_idempotent_and_publishes_dashboard(tmp_path: Path):
    store = LiveStore(tmp_path / "state.sqlite3")
    scored = pd.DataFrame(
        [
            {
                "window_start": pd.Timestamp("2026-08-06T16:20:00Z"),
                "exporter_id": "192.0.2.2",
                "exporter_name": "nagarjun",
                "observation_domain_id": "1",
                "input_interface": "23",
                "src_ip": "10.20.52.1",
                "severity": "high",
                "combined_alert": 1,
                "model_alert": 1,
                "rule_alert": 1,
                "model_score": 0.3,
                "rule_score": 2.0,
                "rule_reasons": "unique_dst_ports",
                "flow_count": 100,
                "total_bytes": 5000,
            }
        ]
    )
    store.add_windows(scored)
    store.add_windows(scored)
    store.add_run("2026-08-06T16:20:00Z", "ok", 1, 1, 1, "test")
    public = tmp_path / "public"

    publish_dashboard(store, public)

    status = json.loads((public / "api/status.json").read_text(encoding="utf-8"))
    alerts = json.loads((public / "api/alerts.json").read_text(encoding="utf-8"))
    incidents = json.loads((public / "api/incidents.json").read_text(encoding="utf-8"))
    assert status["totals"]["windows"] == 1
    assert status["totals"]["alerts"] == 1
    assert status["totals"]["interfaces"] == 1
    assert status["detector"]["both"] == 1
    assert status["top_talkers"][0]["source_ip"] == "10.20.52.1"
    assert status["interfaces"][0]["alerts"] == 1
    assert len(alerts) == 1
    assert len(incidents) == 1
    assert incidents[0]["actionable"] is True
    dashboard = (public / "index.html").read_text(encoding="utf-8")
    assert "Operations Console" in dashboard
    assert "Export visible CSV" in dashboard
    assert "review-api/review" in dashboard
    assert "review-api/reviews" in dashboard
    assert "top_destination_ports" in dashboard
    assert "join('\\n')" in dashboard
    assert "join('\n')" not in dashboard
    assert stat.S_IMODE((public / "api/status.json").stat().st_mode) == 0o640
    assert stat.S_IMODE((public / "api/alerts.json").stat().st_mode) == 0o640
    assert stat.S_IMODE((public / "api/incidents.json").stat().st_mode) == 0o640
    store.close()


def test_live_store_tracks_processed_capture_boundary(tmp_path: Path):
    capture = tmp_path / "nfcapd.202608062200"
    capture.write_bytes(b"capture")
    store = LiveStore(tmp_path / "state.sqlite3")

    store.mark_processed([capture])

    assert store.processed_paths() == {str(capture.resolve())}
    capture.unlink()
    removed = store.prune(history_days=30)
    assert removed["processed_files"] == 1
    assert store.processed_paths() == set()
    store.close()


def test_incident_review_is_durable_and_merged_into_dashboard(tmp_path: Path):
    store = LiveStore(tmp_path / "state.sqlite3")
    scored = pd.DataFrame([{
        "window_start": pd.Timestamp("2026-08-06T16:20:00Z"),
        "exporter_id": "192.0.2.2", "exporter_name": "switch-a",
        "observation_domain_id": "1", "input_interface": "23",
        "src_ip": "10.20.52.1", "severity": "high", "combined_alert": 1,
        "model_alert": 1, "rule_alert": 1, "model_score": 0.3, "rule_score": 2.0,
        "rule_reasons": "high_byte_volume", "rule_ratio_high_byte_volume": 2.0,
        "flow_count": 100, "total_bytes": 5000,
        "top_destinations": [{"ip": "203.0.113.8", "scope": "external", "bytes": 4000,
                              "packets": 40, "flows": 8}],
        "top_destination_ports": [{"protocol": "TCP", "port": 443, "service": "HTTPS",
                                   "bytes": 4000, "flows": 8}],
    }])
    store.add_windows(scored)
    _, alerts = store.dashboard_payload([])
    incident_id = correlate_incidents(alerts)[0]["incident_id"]
    saved = store.save_review(
        incident_id, "expected", analyst="operator", owner="update service",
        classification_reason="scheduled update", note="Verified in maintenance window",
    )
    assert saved["status"] == "expected"

    public = tmp_path / "public"
    publish_dashboard(store, public)
    status = json.loads((public / "api/status.json").read_text())
    incidents = json.loads((public / "api/incidents.json").read_text())
    assert incidents[0]["review"]["status"] == "expected"
    assert incidents[0]["top_destinations"][0]["ip"] == "203.0.113.8"
    assert incidents[0]["top_destination_ports"][0]["service"] == "HTTPS"
    assert status["review"]["counts"]["expected"] == 1
    assert status["review"]["review_rate"] == 100.0
    assert status["incidents"]["open"] == 0
    store.close()


def test_review_validation_rejects_unknown_status(tmp_path: Path):
    store = LiveStore(tmp_path / "state.sqlite3")
    with pytest.raises(ValueError, match="Invalid review status"):
        store.save_review("abc", "confirmed-malware")
    store.close()


def test_review_api_rejects_non_loopback_binding(tmp_path: Path):
    with pytest.raises(ValueError, match="loopback"):
        serve_review_api(tmp_path / "state.sqlite3", host="0.0.0.0", port=0)


def test_review_api_route_ignores_cache_busting_query():
    assert _route_path("/reviews?1723456789") == "/reviews"
    assert _route_path("/health/?probe=1") == "/health"


def test_live_store_prunes_expired_history(tmp_path: Path):
    store = LiveStore(tmp_path / "state.sqlite3")
    scored = pd.DataFrame(
        [{
            "window_start": pd.Timestamp("2026-01-01T00:00:00Z"),
            "exporter_id": "192.0.2.2", "observation_domain_id": "1",
            "input_interface": "1", "src_ip": "10.20.0.1", "severity": "normal",
            "combined_alert": 0, "model_alert": 0, "rule_alert": 0,
            "model_score": 0, "rule_score": 0, "flow_count": 1, "total_bytes": 1,
        }]
    )
    store.add_windows(scored)
    store.connection.execute(
        "UPDATE windows SET recorded_at='2020-01-01T00:00:00+00:00'"
    )
    store.connection.commit()

    removed = store.prune(history_days=30)

    assert removed["windows"] == 1
    assert store.dashboard_payload([])[0]["totals"]["windows"] == 0
    store.close()


def test_correlate_incidents_groups_recurrence_without_losing_detector_evidence():
    base = {
        "exporter_id": "192.0.2.2",
        "input_interface": "26",
        "src_ip": "10.20.57.228",
        "severity": "medium",
        "model_alert": 1,
        "rule_alert": 0,
        "model_score": 0.04,
        "rule_score": 0.8,
        "rule_reasons": "none",
        "total_bytes": 1000,
    }
    alerts = [
        {**base, "window_start": "2026-08-06T16:45:00+00:00"},
        {
            **base,
            "window_start": "2026-08-06T16:50:00+00:00",
            "severity": "high",
            "rule_alert": 1,
            "rule_score": 2.2,
            "rule_reasons": "high_byte_volume",
            "rule_ratio_high_byte_volume": 2.2,
            "total_bytes": 2200,
        },
        {**base, "window_start": "2026-08-06T17:30:00+00:00"},
    ]

    incidents = correlate_incidents(alerts)

    assert len(incidents) == 2
    repeated = next(item for item in incidents if item["window_count"] == 2)
    assert repeated["severity"] == "high"
    assert repeated["model_alert"] == 1
    assert repeated["rule_alert"] == 1
    assert repeated["reported_bytes"] == 3200
    assert repeated["actionable"] is True
    assert repeated["observation_period_minutes"] == 5
    assert "distinct five-minute observation periods" in " ".join(
        repeated["priority_reasons"]
    )
    assert repeated["behavior_summary"] == "Byte-volume spike"
    assert repeated["trigger_details"][0]["threshold"] == pytest.approx(1000)


def test_candidate_lifecycle_requires_review_and_keeps_rollback(tmp_path: Path):
    timestamps = pd.date_range("2026-08-01", periods=72, freq="5min", tz="UTC")
    rows = []
    for index, timestamp in enumerate(timestamps):
        row = {
            "window_start": timestamp,
            "exporter_id": "192.0.2.2",
            "exporter_name": "switch-a",
            "observation_domain_id": "1",
            "input_interface": "25" if index % 2 else "26",
            "src_ip": f"10.20.0.{index % 12 + 1}",
        }
        row.update(
            {
                column: float(index % 9 + offset + 1)
                for offset, column in enumerate(FEATURE_COLUMNS)
            }
        )
        rows.append(row)
    features = pd.DataFrame(rows)
    champion = train_detector(features.iloc[:48], contamination=0.03)
    champion_path = tmp_path / "champion.joblib"
    candidate_path = tmp_path / "candidate.joblib"
    report_path = tmp_path / "candidate.json"
    rollback_path = tmp_path / "previous.joblib"
    save_artifact(champion, champion_path)

    store = LiveStore(tmp_path / "state.sqlite3")
    store.add_windows(score_features(features, champion))
    store.close()

    report = build_candidate(
        tmp_path / "state.sqlite3",
        champion_path,
        candidate_path,
        report_path,
        minimum_training_days=0.05,
        holdout_hours=2,
        contamination=0.01,
    )

    assert report["decision"] == "manual-review-required"
    assert report["holdout"]["windows"] >= 12
    assert candidate_path.is_file()
    previous = champion_path.read_bytes()
    promote_candidate(champion_path, candidate_path, rollback_path)
    assert rollback_path.read_bytes() == previous
    assert champion_path.read_bytes() == candidate_path.read_bytes()


def test_candidate_lifecycle_rejects_temporally_degenerate_holdout(tmp_path: Path):
    training_times = pd.date_range("2026-08-01", periods=36, freq="5min", tz="UTC")
    holdout_time = pd.Timestamp("2026-08-01T06:00:00Z")
    timestamps = list(training_times) + [holdout_time] * 30
    rows = []
    for index, timestamp in enumerate(timestamps):
        row = {
            "window_start": timestamp,
            "exporter_id": "192.0.2.2",
            "exporter_name": "switch-a",
            "observation_domain_id": "1",
            "input_interface": "25",
            "src_ip": f"10.20.0.{index % 30 + 1}",
        }
        row.update(
            {
                column: float(index % 9 + offset + 1)
                for offset, column in enumerate(FEATURE_COLUMNS)
            }
        )
        rows.append(row)
    features = pd.DataFrame(rows)
    champion = train_detector(features.iloc[:30], contamination=0.03)
    champion_path = tmp_path / "champion.joblib"
    candidate_path = tmp_path / "candidate.joblib"
    report_path = tmp_path / "candidate.json"
    save_artifact(champion, champion_path)

    store = LiveStore(tmp_path / "state.sqlite3")
    store.add_windows(score_features(features, champion))
    store.close()

    with pytest.raises(ValueError, match="does not cover enough time"):
        build_candidate(
            tmp_path / "state.sqlite3",
            champion_path,
            candidate_path,
            report_path,
            minimum_training_days=0.05,
            holdout_hours=2,
            contamination=0.01,
        )

    assert not candidate_path.exists()
    assert not report_path.exists()
