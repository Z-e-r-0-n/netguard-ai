from pathlib import Path

from netguard_ai.demo import generate_demo
from netguard_ai.evaluation import evaluate
from netguard_ai.features import FEATURE_COLUMNS, aggregate_flows
from netguard_ai.model import load_artifact, save_artifact, score_features, train_detector
from netguard_ai.report import write_report
from netguard_ai.schema import normalize_flows


def test_end_to_end_model_detects_demo_incidents(tmp_path: Path):
    flows = normalize_flows(generate_demo(seed=7))
    cutoff = flows.timestamp.min() + __import__("pandas").Timedelta(minutes=120)
    training = aggregate_flows(flows[flows.timestamp < cutoff])
    testing = aggregate_flows(flows[flows.timestamp >= cutoff])

    artifact = train_detector(training, contamination=0.03, random_state=7)
    path = tmp_path / "model.joblib"
    save_artifact(artifact, path)
    scored = score_features(testing, load_artifact(path))
    metrics = evaluate(scored)

    assert set(FEATURE_COLUMNS).issubset(scored.columns)
    assert scored["label"].sum() >= 3
    assert metrics["isolation_forest"]["recall"] >= 0.5
    assert metrics["combined"]["recall"] >= metrics["isolation_forest"]["recall"]


def test_alias_schema_is_accepted():
    frame = generate_demo(seed=3, minutes=1).rename(
        columns={"timestamp": "ts", "src_ip": "srcaddr", "dst_ip": "dstaddr", "bytes": "octets"}
    )
    normalized = normalize_flows(frame)
    assert {"timestamp", "src_ip", "dst_ip", "bytes"}.issubset(normalized.columns)


def test_same_source_from_two_exporters_is_not_merged():
    flows = normalize_flows(generate_demo(seed=5, minutes=1))
    duplicate = flows.iloc[[0]].copy()
    duplicate["exporter_id"] = "10.255.0.99"
    duplicate["observation_domain_id"] = "999"
    duplicate["bytes"] = 1
    combined = __import__("pandas").concat([flows.iloc[[0]], duplicate], ignore_index=True)

    windows = aggregate_flows(combined)

    assert len(windows) == 2
    assert set(windows["exporter_id"]) == {flows.iloc[0]["exporter_id"], "10.255.0.99"}


def test_aggregation_retains_bounded_destination_investigation_context():
    flows = normalize_flows(generate_demo(seed=17, minutes=3))
    windows = aggregate_flows(flows)
    row = windows.iloc[0]

    assert len(row["top_destinations"]) <= 10
    assert len(row["top_destination_ports"]) <= 10
    assert {"ip", "scope", "bytes", "packets", "flows"}.issubset(
        row["top_destinations"][0]
    )
    assert {"protocol", "port", "service", "bytes", "flows"}.issubset(
        row["top_destination_ports"][0]
    )
    assert 0 <= row["external_flow_ratio"] <= 1


def test_training_is_invariant_to_feature_row_order():
    flows = normalize_flows(generate_demo(seed=11, minutes=60))
    features = aggregate_flows(flows)
    shuffled = features.sample(frac=1, random_state=99).reset_index(drop=True)

    ordered_artifact = train_detector(features, random_state=11)
    shuffled_artifact = train_detector(shuffled, random_state=11)
    ordered_scores = score_features(features, ordered_artifact)
    shuffled_scores = score_features(features, shuffled_artifact)

    assert ordered_scores["model_alert"].equals(shuffled_scores["model_alert"])
    assert ordered_scores["model_score"].equals(shuffled_scores["model_score"])


def test_unlabelled_report_uses_candidate_counts_without_inventing_incidents(tmp_path: Path):
    flows = normalize_flows(generate_demo(seed=13, minutes=20).drop(columns="label"))
    features = aggregate_flows(flows)
    artifact = train_detector(features, contamination=0.1, random_state=13)
    scored = score_features(features, artifact)
    destination = tmp_path / "report.html"

    write_report(scored, {}, destination)

    document = destination.read_text(encoding="utf-8")
    assert "candidates" in document
    assert "Detector agreement" in document
    assert ">—</td>" in document
