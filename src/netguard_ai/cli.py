"""Command-line workflow for training, scoring, evaluation, and demo generation."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pandas as pd

from .demo import generate_demo
from .evaluation import evaluate
from .features import aggregate_flows
from .model import load_artifact, save_artifact, score_features, train_detector
from .report import write_report
from .schema import normalize_flows, read_flows


def _write_json(value, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2), encoding="utf-8")


def command_generate(args: argparse.Namespace) -> None:
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    frame = generate_demo(seed=args.seed, minutes=args.minutes)
    frame.to_csv(output, index=False)
    print(f"Generated {len(frame):,} labelled flows at {output}")


def command_train(args: argparse.Namespace) -> None:
    flows = read_flows(args.input, args.anonymize_salt)
    features = aggregate_flows(flows, args.window)
    artifact = train_detector(features, args.contamination, args.seed)
    artifact["metadata"]["window"] = args.window
    save_artifact(artifact, args.model)
    print(json.dumps(artifact["metadata"], indent=2))
    print(f"Saved model to {args.model}")


def command_score(args: argparse.Namespace) -> None:
    artifact = load_artifact(args.model)
    window = args.window or artifact["metadata"].get("window", "5min")
    flows = read_flows(args.input, args.anonymize_salt)
    scored = score_features(aggregate_flows(flows, window), artifact)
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

    train = sub.add_parser("train", help="train on a clean/baseline NetFlow period")
    train.add_argument("--input", required=True)
    train.add_argument("--model", default="artifacts/netguard_model.joblib")
    train.add_argument("--window", default="5min")
    train.add_argument("--contamination", type=float, default=0.03)
    train.add_argument("--seed", type=int, default=42)
    train.add_argument("--anonymize-salt")
    train.set_defaults(func=command_train)

    score = sub.add_parser("score", help="score new NetFlow CSV")
    score.add_argument("--input", required=True)
    score.add_argument("--model", required=True)
    score.add_argument("--output", default="outputs/scored_windows.csv")
    score.add_argument("--window")
    score.add_argument("--anonymize-salt")
    score.set_defaults(func=command_score)

    evaluation = sub.add_parser("evaluate", help="evaluate labelled scored windows")
    evaluation.add_argument("--scored", required=True)
    evaluation.add_argument("--output", default="outputs/metrics.json")
    evaluation.set_defaults(func=command_evaluate)

    report = sub.add_parser("report", help="create a self-contained HTML report")
    report.add_argument("--scored", required=True)
    report.add_argument("--metrics")
    report.add_argument("--output", default="outputs/report.html")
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
