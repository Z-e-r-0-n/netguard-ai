"""Controlled champion/candidate model lifecycle for live operation."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
from typing import Any

import pandas as pd

from .features import FEATURE_COLUMNS
from .model import load_artifact, save_artifact, score_features, train_detector


def load_retained_windows(database: str | Path) -> pd.DataFrame:
    """Load feature-complete scored windows retained by the live SQLite store."""
    connection = sqlite3.connect(database)
    try:
        rows = connection.execute(
            "SELECT details_json FROM windows ORDER BY window_start"
        ).fetchall()
    finally:
        connection.close()
    frame = pd.DataFrame(json.loads(row[0]) for row in rows)
    missing = [column for column in ["window_start", *FEATURE_COLUMNS] if column not in frame]
    if missing:
        raise ValueError(f"Retained windows are missing required fields: {', '.join(missing)}")
    frame["window_start"] = pd.to_datetime(frame["window_start"], utc=True)
    return frame.sort_values("window_start").reset_index(drop=True)


def build_candidate(
    database: str | Path,
    champion_path: str | Path,
    candidate_path: str | Path,
    report_path: str | Path,
    *,
    minimum_training_days: float = 7.0,
    holdout_hours: float = 24.0,
    contamination: float = 0.01,
    seed: int = 42,
) -> dict[str, Any]:
    """Train a candidate from older clean windows and compare on a later holdout."""
    if minimum_training_days <= 0 or holdout_hours <= 0:
        raise ValueError("Training duration and holdout duration must be positive.")
    retained = load_retained_windows(database)
    latest = retained["window_start"].max()
    cutoff = latest - pd.Timedelta(hours=holdout_hours)
    historical = retained[retained["window_start"] < cutoff]
    holdout = retained[retained["window_start"] >= cutoff]
    clean = historical[historical.get("combined_alert", 0).fillna(0).astype(int) == 0]
    if clean.empty:
        raise ValueError("No non-alert historical windows are available for candidate training.")
    span_days = (
        clean["window_start"].max() - clean["window_start"].min()
    ).total_seconds() / 86400
    if span_days < minimum_training_days:
        raise ValueError(
            f"Only {span_days:.2f} days of clean training history are available; "
            f"{minimum_training_days:.2f} days are required."
        )
    if len(holdout) < 20:
        raise ValueError("The chronological holdout contains fewer than 20 windows.")
    holdout_periods = holdout["window_start"].nunique()
    holdout_span_hours = (
        holdout["window_start"].max() - holdout["window_start"].min()
    ).total_seconds() / 3600
    minimum_span_hours = holdout_hours * 0.8
    minimum_periods = max(2, math.ceil(holdout_hours * 12 * 0.5))
    if holdout_span_hours < minimum_span_hours or holdout_periods < minimum_periods:
        raise ValueError(
            "The chronological holdout does not cover enough time: "
            f"{holdout_span_hours:.2f} hours across {holdout_periods} distinct five-minute "
            f"periods; require at least {minimum_span_hours:.2f} hours and "
            f"{minimum_periods} periods. Check for collection gaps before retraining."
        )

    champion = load_artifact(champion_path)
    candidate = train_detector(clean, contamination=contamination, random_state=seed)
    candidate["metadata"].update(
        {
            "lifecycle": "candidate",
            "training_start": clean["window_start"].min().isoformat(),
            "training_end": clean["window_start"].max().isoformat(),
            "excluded_prior_candidates": int(len(historical) - len(clean)),
            "holdout_start": holdout["window_start"].min().isoformat(),
            "holdout_end": holdout["window_start"].max().isoformat(),
        }
    )
    score_columns = [
        column for column in holdout
        if column == "severity"
        or column == "combined_alert"
        or column.startswith("model_")
        or column.startswith("rule_")
    ]
    holdout_features = holdout.drop(columns=score_columns).reset_index(drop=True)
    champion_scored = score_features(holdout_features.copy(), champion)
    candidate_scored = score_features(holdout_features.copy(), candidate)
    champion_alert = champion_scored["combined_alert"].astype(bool)
    candidate_alert = candidate_scored["combined_alert"].astype(bool)
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "decision": "manual-review-required",
        "training": {
            "retained_windows": int(len(retained)),
            "eligible_clean_windows": int(len(clean)),
            "span_days": span_days,
            "prior_candidates_excluded": int(len(historical) - len(clean)),
        },
        "holdout": {
            "windows": int(len(holdout)),
            "distinct_periods": int(holdout_periods),
            "span_hours": holdout_span_hours,
            "start": holdout["window_start"].min().isoformat(),
            "end": holdout["window_start"].max().isoformat(),
        },
        "comparison": {
            "champion_candidate_windows": int(champion_alert.sum()),
            "candidate_candidate_windows": int(candidate_alert.sum()),
            "champion_rate_percent": float(100 * champion_alert.mean()),
            "candidate_rate_percent": float(100 * candidate_alert.mean()),
            "agreement_windows": int((champion_alert == candidate_alert).sum()),
            "new_candidates": int((~champion_alert & candidate_alert).sum()),
            "suppressed_candidates": int((champion_alert & ~candidate_alert).sum()),
        },
        "warning": (
            "This comparison measures stability and review burden, not attack-detection "
            "accuracy. Promotion requires operator review of introduced and suppressed cases."
        ),
    }
    contexts = holdout_features[["exporter_id", "input_interface"]].astype(str).agg("/".join, axis=1)
    report["comparison_by_observation_point"] = [
        {
            "observation_point": name,
            "windows": int(mask.sum()),
            "champion_rate_percent": float(100 * champion_alert[mask].mean()),
            "candidate_rate_percent": float(100 * candidate_alert[mask].mean()),
        }
        for name in sorted(contexts.unique())
        if int((mask := contexts == name).sum())
    ]
    save_artifact(candidate, candidate_path)
    destination = Path(report_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def promote_candidate(
    champion_path: str | Path, candidate_path: str | Path, rollback_path: str | Path
) -> None:
    """Promote an explicitly reviewed candidate while retaining one-step rollback."""
    champion = Path(champion_path)
    candidate = Path(candidate_path)
    rollback = Path(rollback_path)
    if not champion.is_file() or not candidate.is_file():
        raise ValueError("Both champion and candidate model files must exist.")
    rollback.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(champion, rollback)
    descriptor, temporary_name = tempfile.mkstemp(dir=champion.parent, prefix=".model-", suffix=".tmp")
    os.close(descriptor)
    try:
        shutil.copy2(candidate, temporary_name)
        os.replace(temporary_name, champion)
    except Exception:
        Path(temporary_name).unlink(missing_ok=True)
        raise
