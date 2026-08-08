"""Command-line workflow for training, scoring, evaluation, and demo generation."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pandas as pd

from .capture import export_capture_files, export_capture_range
from .demo import generate_demo
from .evaluation import evaluate
from .features import aggregate_flows
from .inventory import enrich_observations, load_inventory, pseudonymize_inventory_exporters
from .lifecycle import build_candidate, promote_candidate
from .live import LiveStore, discover_closed_captures, publish_dashboard, utc_now
from .model import load_artifact, save_artifact, score_features, train_detector
from .nfdump import convert_file
from .report import write_report
from .review_api import serve_review_api
from .schema import normalize_flows, read_flows


def _write_json(value, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2), encoding="utf-8")


def _aggregate(
    flows: pd.DataFrame,
    window: str,
    inventory_path: str | None = None,
    anonymize_salt: str | None = None,
) -> pd.DataFrame:
    features = aggregate_flows(flows, window)
    if not inventory_path:
        return features
    inventory = load_inventory(inventory_path)
    if anonymize_salt:
        inventory = pseudonymize_inventory_exporters(inventory, anonymize_salt)
    return enrich_observations(features, inventory)


def command_generate(args: argparse.Namespace) -> None:
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    frame = generate_demo(seed=args.seed, minutes=args.minutes)
    frame.to_csv(output, index=False)
    print(f"Generated {len(frame):,} labelled flows at {output}")


def command_convert_nfdump(args: argparse.Namespace) -> None:
    count = convert_file(args.input, args.output, args.timezone, args.prefer_receive_time)
    print(f"Converted {count:,} nfdump records to {args.output}")


def command_bootstrap_live(args: argparse.Namespace) -> None:
    """Train the initial operational model from closed collector files."""
    files = discover_closed_captures(args.capture_dir)
    if len(files) <= args.holdout_files:
        raise ValueError("Not enough closed captures to retain a holdout and train a live model.")
    end = len(files) - args.holdout_files if args.holdout_files else len(files)
    selected = files[:end][-args.baseline_files :]
    root = Path(args.state_dir)
    root.mkdir(parents=True, exist_ok=True)
    ndjson = root / "bootstrap.ndjson"
    csv_path = root / "bootstrap_flows.csv"
    export_capture_files(selected, ndjson, args.nfdump_binary, args.flow_filter)
    records = convert_file(str(ndjson), str(csv_path), args.timezone, args.prefer_receive_time)
    flows = read_flows(str(csv_path), args.anonymize_salt)
    features = _aggregate(flows, args.window, args.inventory, args.anonymize_salt)
    artifact = train_detector(features, args.contamination, args.seed)
    artifact["metadata"].update(
        {
            "window": args.window,
            "source": "scheduled-nfsen",
            "capture_files": len(selected),
            "baseline_records": records,
            "prefer_receive_time": args.prefer_receive_time,
            "baseline_start": flows["timestamp"].min().isoformat(),
            "baseline_end": flows["timestamp"].max().isoformat(),
        }
    )
    save_artifact(artifact, args.model)
    # Files used for baseline training are historical context, not new operational
    # observations. Mark every file before the holdout boundary so the first live
    # cycle starts with the holdout instead of publishing baseline alerts.
    store = LiveStore(root / "netguard.sqlite3")
    try:
        store.mark_processed(files[:end])
        store.add_run(
            utc_now(), "ok", len(files[:end]), len(features), 0,
            "Bootstrapped model and initialized the live-processing boundary.",
        )
    finally:
        store.close()
    print(json.dumps(artifact["metadata"], indent=2))
    print(f"Live model ready at {args.model}")


def command_live_cycle(args: argparse.Namespace) -> None:
    """Process only new closed captures and atomically publish dashboard state."""
    started = utc_now()
    root = Path(args.state_dir)
    root.mkdir(parents=True, exist_ok=True)
    store = LiveStore(args.database)
    selected: list[Path] = []
    try:
        processed = store.processed_paths()
        pending = [
            path
            for path in discover_closed_captures(args.capture_dir)
            if str(path.resolve()) not in processed
        ]
        selected = pending[: args.max_files]
        if not selected:
            store.prune(args.history_days)
            store.add_run(started, "ok", 0, 0, 0, "No newly closed capture files.")
            publish_dashboard(
                store, args.public_dir, args.capture_dir, args.history_days
            )
            print("Live dashboard refreshed; no new capture files were available.")
            return

        ndjson = root / "latest.ndjson"
        csv_path = root / "latest_flows.csv"
        scores_path = root / "latest_scored_windows.csv"
        export_capture_files(selected, ndjson, args.nfdump_binary, args.flow_filter)
        records = convert_file(
            str(ndjson), str(csv_path), args.timezone, args.prefer_receive_time
        )
        if records == 0:
            store.mark_processed(selected)
            store.prune(args.history_days)
            store.add_run(started, "ok", len(selected), 0, 0, "Capture files contained no flows.")
            publish_dashboard(
                store, args.public_dir, args.capture_dir, args.history_days
            )
            print(f"Marked {len(selected)} empty capture files as processed.")
            return

        flows = read_flows(str(csv_path), args.anonymize_salt)
        features = _aggregate(flows, args.window, args.inventory, args.anonymize_salt)
        artifact = load_artifact(args.model)
        scored = score_features(features, artifact)
        scored.to_csv(scores_path, index=False)
        alerts = store.add_windows(scored)
        store.mark_processed(selected)
        store.prune(args.history_days)
        store.add_run(
            started, "ok", len(selected), len(scored), alerts,
            f"Processed {records} flow records.",
        )
        publish_dashboard(store, args.public_dir, args.capture_dir, args.history_days)
        print(
            f"Processed {len(selected)} captures, {records:,} flows, "
            f"{len(scored):,} windows, and {alerts:,} alert windows."
        )
    except Exception as error:
        store.add_run(started, "error", len(selected), 0, 0, str(error))
        publish_dashboard(store, args.public_dir, args.capture_dir, args.history_days)
        raise
    finally:
        store.close()


def command_build_candidate(args: argparse.Namespace) -> None:
    report = build_candidate(
        args.database,
        args.champion,
        args.candidate,
        args.report,
        minimum_training_days=args.minimum_training_days,
        holdout_hours=args.holdout_hours,
        contamination=args.contamination,
        seed=args.seed,
    )
    print(json.dumps(report, indent=2))
    print(f"Candidate saved at {args.candidate}; review {args.report} before promotion.")


def command_promote_candidate(args: argparse.Namespace) -> None:
    promote_candidate(args.champion, args.candidate, args.rollback)
    print(f"Promoted {args.candidate} to {args.champion}")
    print(f"Previous champion retained at {args.rollback}")


def command_review_incident(args: argparse.Namespace) -> None:
    store = LiveStore(args.database)
    try:
        review = store.save_review(
            args.incident_id, args.status, analyst=args.analyst, owner=args.owner,
            classification_reason=args.reason, note=args.note,
        )
    finally:
        store.close()
    print(json.dumps(review, indent=2))


def command_serve_review_api(args: argparse.Namespace) -> None:
    serve_review_api(args.database, args.host, args.port)


def command_nfdump_pipeline(args: argparse.Namespace) -> None:
    root = Path(args.output_dir)
    root.mkdir(parents=True, exist_ok=True)
    baseline_path = root / "baseline_flows.csv"
    observation_path = root / "observation_flows.csv"
    model_path = root / "netguard_model.joblib"
    scores_path = root / "scored_windows.csv"
    switch_summary_path = root / "switch_summary.csv"
    summary_path = root / "pipeline_summary.json"
    report_path = root / "report.html"

    baseline_records = convert_file(args.baseline, str(baseline_path), args.timezone)
    observation_records = convert_file(args.observation, str(observation_path), args.timezone)
    baseline_flows = read_flows(str(baseline_path), args.anonymize_salt)
    observation_flows = read_flows(str(observation_path), args.anonymize_salt)

    baseline_features = _aggregate(
        baseline_flows, args.window, args.inventory, args.anonymize_salt
    )
    artifact = train_detector(baseline_features, args.contamination, args.seed)
    artifact["metadata"].update(
        {
            "window": args.window,
            "source": "nfdump",
            "baseline_start": baseline_flows["timestamp"].min().isoformat(),
            "baseline_end": baseline_flows["timestamp"].max().isoformat(),
        }
    )
    save_artifact(artifact, model_path)

    observation_features = _aggregate(
        observation_flows, args.window, args.inventory, args.anonymize_salt
    )
    scored = score_features(observation_features, artifact)
    scored.to_csv(scores_path, index=False)
    scored.groupby(
        ["exporter_id", "exporter_name", "observation_domain_id"], as_index=False
    ).agg(
        device_windows=("src_ip", "size"),
        model_alerts=("model_alert", "sum"),
        rule_alerts=("rule_alert", "sum"),
        combined_alerts=("combined_alert", "sum"),
    ).to_csv(switch_summary_path, index=False)

    summary = {
        "baseline_records": baseline_records,
        "observation_records": observation_records,
        "training_windows": len(baseline_features),
        "scored_windows": len(scored),
        "model_alerts": int(scored["model_alert"].sum()),
        "rule_alerts": int(scored["rule_alert"].sum()),
        "combined_alerts": int(scored["combined_alert"].sum()),
        "baseline_start": baseline_flows["timestamp"].min().isoformat(),
        "baseline_end": baseline_flows["timestamp"].max().isoformat(),
        "observation_start": observation_flows["timestamp"].min().isoformat(),
        "observation_end": observation_flows["timestamp"].max().isoformat(),
        "exporters": sorted(observation_flows["exporter_id"].unique().tolist()),
        "window": args.window,
        "contamination": args.contamination,
        "inventory": args.inventory,
        "inventory_match_rate": (
            float(scored["inventory_matched"].mean())
            if "inventory_matched" in scored.columns
            else None
        ),
    }
    _write_json(summary, summary_path)
    write_report(scored, {}, report_path)
    print(json.dumps(summary, indent=2))
    print(f"Pipeline complete. Open {report_path}")


def command_capture_pipeline(args: argparse.Namespace) -> None:
    root = Path(args.output_dir)
    root.mkdir(parents=True, exist_ok=True)
    baseline_ndjson = root / "baseline.ndjson"
    observation_ndjson = root / "observation.ndjson"
    export_capture_range(
        args.baseline_range,
        baseline_ndjson,
        nfdump_binary=args.nfdump_binary,
        flow_filter=args.flow_filter,
    )
    export_capture_range(
        args.observation_range,
        observation_ndjson,
        nfdump_binary=args.nfdump_binary,
        flow_filter=args.flow_filter,
    )
    args.baseline = str(baseline_ndjson)
    args.observation = str(observation_ndjson)
    command_nfdump_pipeline(args)


def command_train(args: argparse.Namespace) -> None:
    flows = read_flows(args.input, args.anonymize_salt)
    features = _aggregate(flows, args.window, args.inventory, args.anonymize_salt)
    artifact = train_detector(features, args.contamination, args.seed)
    artifact["metadata"]["window"] = args.window
    save_artifact(artifact, args.model)
    print(json.dumps(artifact["metadata"], indent=2))
    print(f"Saved model to {args.model}")


def command_score(args: argparse.Namespace) -> None:
    artifact = load_artifact(args.model)
    window = args.window or artifact["metadata"].get("window", "5min")
    flows = read_flows(args.input, args.anonymize_salt)
    features = _aggregate(flows, window, args.inventory, args.anonymize_salt)
    scored = score_features(features, artifact)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    scored.to_csv(output, index=False)
    print(f"Scored {len(scored):,} device windows; {int(scored.combined_alert.sum()):,} alerts at {output}")


def command_evaluate(args: argparse.Namespace) -> None:
    scored = pd.read_csv(args.scored)
    metrics = evaluate(scored)
    _write_json(metrics, Path(args.output))
    print(json.dumps(metrics, indent=2))


def command_report(args: argparse.Namespace) -> None:
    scored = pd.read_csv(args.scored)
    if args.inventory:
        inventory = load_inventory(args.inventory)
        if args.anonymize_salt:
            inventory = pseudonymize_inventory_exporters(inventory, args.anonymize_salt)
        scored = enrich_observations(scored, inventory)
    metrics = json.loads(Path(args.metrics).read_text(encoding="utf-8")) if args.metrics else {}
    write_report(scored, metrics, args.output)
    print(f"Wrote report to {args.output}")


def command_demo(args: argparse.Namespace) -> None:
    root = Path(args.output_dir)
    root.mkdir(parents=True, exist_ok=True)
    data_path = root / "demo_netflow.csv"
    model_path = root / "netguard_model.joblib"
    scores_path = root / "scored_windows.csv"
    metrics_path = root / "metrics.json"
    report_path = root / "report.html"
    switch_summary_path = root / "switch_summary.csv"

    raw = generate_demo(seed=args.seed)
    raw.to_csv(data_path, index=False)
    flows = normalize_flows(raw)
    cutoff = flows["timestamp"].min() + pd.Timedelta(minutes=120)
    train_flows = flows[flows["timestamp"] < cutoff]
    test_flows = flows[flows["timestamp"] >= cutoff]
    train_features = aggregate_flows(train_flows, args.window)
    artifact = train_detector(train_features, args.contamination, args.seed)
    artifact["metadata"].update({"window": args.window, "demo_cutoff": cutoff.isoformat()})
    save_artifact(artifact, model_path)

    scored = score_features(aggregate_flows(test_flows, args.window), artifact)
    scored.to_csv(scores_path, index=False)
    scored.groupby(["exporter_id", "exporter_name", "observation_domain_id"], as_index=False).agg(
        device_windows=("src_ip", "size"),
        model_alerts=("model_alert", "sum"),
        rule_alerts=("rule_alert", "sum"),
        combined_alerts=("combined_alert", "sum"),
        labelled_incidents=("label", "sum"),
    ).to_csv(switch_summary_path, index=False)
    metrics = evaluate(scored)
    _write_json(metrics, metrics_path)
    write_report(scored, metrics, report_path)
    print(json.dumps(metrics, indent=2))
    print(f"Demo complete. Open {report_path}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="netguard-ai", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    generate = sub.add_parser("generate-demo", help="create labelled synthetic NetFlow CSV")
    generate.add_argument("--output", default="data/demo_netflow.csv")
    generate.add_argument("--minutes", type=int, default=180)
    generate.add_argument("--seed", type=int, default=42)
    generate.set_defaults(func=command_generate)

    convert_nfdump = sub.add_parser(
        "convert-nfdump",
        help="convert nfdump JSON or NDJSON to the NetGuard CSV schema",
    )
    convert_nfdump.add_argument("--input", required=True, help="nfdump JSON/NDJSON path or -")
    convert_nfdump.add_argument("--output", required=True)
    convert_nfdump.add_argument(
        "--timezone",
        default="UTC",
        help="timezone for nfdump timestamps that do not include an offset",
    )
    convert_nfdump.add_argument(
        "--prefer-receive-time",
        action="store_true",
        help="use collector arrival time when exporter clocks cannot be trusted",
    )
    convert_nfdump.set_defaults(func=command_convert_nfdump)

    bootstrap_live = sub.add_parser(
        "bootstrap-live",
        help="train an operational model from recent closed NfSen captures",
    )
    bootstrap_live.add_argument("--capture-dir", action="append", required=True)
    bootstrap_live.add_argument("--state-dir", default="var/live")
    bootstrap_live.add_argument("--model", default="var/live/netguard_model.joblib")
    bootstrap_live.add_argument("--baseline-files", type=int, default=12)
    bootstrap_live.add_argument("--holdout-files", type=int, default=1)
    bootstrap_live.add_argument("--nfdump-binary", default="nfdump")
    bootstrap_live.add_argument("--flow-filter")
    bootstrap_live.add_argument("--timezone", default="UTC")
    bootstrap_live.add_argument(
        "--prefer-receive-time", action=argparse.BooleanOptionalAction, default=True
    )
    bootstrap_live.add_argument("--window", default="5min")
    bootstrap_live.add_argument("--contamination", type=float, default=0.03)
    bootstrap_live.add_argument("--seed", type=int, default=42)
    bootstrap_live.add_argument("--anonymize-salt")
    bootstrap_live.add_argument("--inventory")
    bootstrap_live.set_defaults(func=command_bootstrap_live)

    live_cycle = sub.add_parser(
        "live-cycle",
        help="score newly closed captures, retain alert history, and publish the dashboard",
    )
    live_cycle.add_argument("--capture-dir", action="append", required=True)
    live_cycle.add_argument("--state-dir", default="var/live")
    live_cycle.add_argument("--database", default="var/live/netguard.sqlite3")
    live_cycle.add_argument("--public-dir", default="var/live/public")
    live_cycle.add_argument("--model", default="var/live/netguard_model.joblib")
    live_cycle.add_argument("--max-files", type=int, default=24)
    live_cycle.add_argument(
        "--history-days", type=int, default=30,
        help="retain scored windows and run history for this many days",
    )
    live_cycle.add_argument("--nfdump-binary", default="nfdump")
    live_cycle.add_argument("--flow-filter")
    live_cycle.add_argument("--timezone", default="UTC")
    live_cycle.add_argument(
        "--prefer-receive-time", action=argparse.BooleanOptionalAction, default=True
    )
    live_cycle.add_argument("--window", default="5min")
    live_cycle.add_argument("--anonymize-salt")
    live_cycle.add_argument("--inventory")
    live_cycle.set_defaults(func=command_live_cycle)

    candidate = sub.add_parser(
        "build-candidate",
        help="train a candidate from retained clean history and compare it chronologically",
    )
    candidate.add_argument("--database", default="var/live/netguard.sqlite3")
    candidate.add_argument("--champion", default="var/live/netguard_model.joblib")
    candidate.add_argument("--candidate", default="var/live/netguard_candidate.joblib")
    candidate.add_argument("--report", default="var/live/candidate_report.json")
    candidate.add_argument("--minimum-training-days", type=float, default=7.0)
    candidate.add_argument("--holdout-hours", type=float, default=24.0)
    candidate.add_argument("--contamination", type=float, default=0.01)
    candidate.add_argument("--seed", type=int, default=42)
    candidate.set_defaults(func=command_build_candidate)

    promote = sub.add_parser(
        "promote-candidate",
        help="replace the champion with a reviewed candidate and retain rollback",
    )
    promote.add_argument("--champion", default="var/live/netguard_model.joblib")
    promote.add_argument("--candidate", default="var/live/netguard_candidate.joblib")
    promote.add_argument("--rollback", default="var/live/netguard_model.previous.joblib")
    promote.set_defaults(func=command_promote_candidate)

    review = sub.add_parser(
        "review-incident", help="persist analyst classification and notes for an incident"
    )
    review.add_argument("--database", default="var/live/netguard.sqlite3")
    review.add_argument("--incident-id", required=True)
    review.add_argument(
        "--status", required=True,
        choices=["new", "investigating", "expected", "suspicious", "false_positive", "resolved"],
    )
    review.add_argument("--analyst", default="")
    review.add_argument("--owner", default="")
    review.add_argument("--reason", default="")
    review.add_argument("--note", default="")
    review.set_defaults(func=command_review_incident)

    review_api = sub.add_parser(
        "serve-review-api", help="serve the localhost-only analyst feedback endpoint"
    )
    review_api.add_argument("--database", default="var/live/netguard.sqlite3")
    review_api.add_argument("--host", default="127.0.0.1")
    review_api.add_argument("--port", type=int, default=8765)
    review_api.set_defaults(func=command_serve_review_api)

    nfdump_pipeline = sub.add_parser(
        "run-nfdump-pipeline",
        help="train on baseline nfdump data and score a later observation period",
    )
    nfdump_pipeline.add_argument("--baseline", required=True, help="baseline JSON/NDJSON path")
    nfdump_pipeline.add_argument(
        "--observation", required=True, help="later observation JSON/NDJSON path"
    )
    nfdump_pipeline.add_argument("--output-dir", default="outputs/nfdump")
    nfdump_pipeline.add_argument("--timezone", default="UTC")
    nfdump_pipeline.add_argument("--window", default="5min")
    nfdump_pipeline.add_argument("--contamination", type=float, default=0.03)
    nfdump_pipeline.add_argument("--seed", type=int, default=42)
    nfdump_pipeline.add_argument("--anonymize-salt")
    nfdump_pipeline.add_argument(
        "--inventory", help="CSV mapping exporters/interfaces to switch and topology context"
    )
    nfdump_pipeline.set_defaults(func=command_nfdump_pipeline)

    capture_pipeline = sub.add_parser(
        "run-capture-pipeline",
        help="export two nfcapd ranges with nfdump, then train and score chronologically",
    )
    capture_pipeline.add_argument(
        "--baseline-range",
        required=True,
        help="nfdump -R expression for the earlier baseline files",
    )
    capture_pipeline.add_argument(
        "--observation-range",
        required=True,
        help="nfdump -R expression for the later observation files",
    )
    capture_pipeline.add_argument("--output-dir", default="outputs/captures")
    capture_pipeline.add_argument("--nfdump-binary", default="nfdump")
    capture_pipeline.add_argument("--flow-filter")
    capture_pipeline.add_argument("--timezone", default="UTC")
    capture_pipeline.add_argument("--window", default="5min")
    capture_pipeline.add_argument("--contamination", type=float, default=0.03)
    capture_pipeline.add_argument("--seed", type=int, default=42)
    capture_pipeline.add_argument("--anonymize-salt")
    capture_pipeline.add_argument("--inventory")
    capture_pipeline.set_defaults(func=command_capture_pipeline)

    train = sub.add_parser("train", help="train on a clean/baseline NetFlow period")
    train.add_argument("--input", required=True)
    train.add_argument("--model", default="artifacts/netguard_model.joblib")
    train.add_argument("--window", default="5min")
    train.add_argument("--contamination", type=float, default=0.03)
    train.add_argument("--seed", type=int, default=42)
    train.add_argument("--anonymize-salt")
    train.add_argument("--inventory")
    train.set_defaults(func=command_train)

    score = sub.add_parser("score", help="score new NetFlow CSV")
    score.add_argument("--input", required=True)
    score.add_argument("--model", required=True)
    score.add_argument("--output", default="outputs/scored_windows.csv")
    score.add_argument("--window")
    score.add_argument("--anonymize-salt")
    score.add_argument("--inventory")
    score.set_defaults(func=command_score)

    evaluation = sub.add_parser("evaluate", help="evaluate labelled scored windows")
    evaluation.add_argument("--scored", required=True)
    evaluation.add_argument("--output", default="outputs/metrics.json")
    evaluation.set_defaults(func=command_evaluate)

    report = sub.add_parser("report", help="create a self-contained HTML report")
    report.add_argument("--scored", required=True)
    report.add_argument("--metrics")
    report.add_argument("--output", default="outputs/report.html")
    report.add_argument("--inventory")
    report.add_argument("--anonymize-salt")
    report.set_defaults(func=command_report)

    demo = sub.add_parser("run-demo", help="run the complete reproducible experiment")
    demo.add_argument("--output-dir", default="outputs/demo")
    demo.add_argument("--window", default="5min")
    demo.add_argument("--contamination", type=float, default=0.03)
    demo.add_argument("--seed", type=int, default=42)
    demo.set_defaults(func=command_demo)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
