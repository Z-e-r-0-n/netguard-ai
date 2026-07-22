"""Evaluation helpers for labelled experiments."""

from __future__ import annotations

from typing import Any

import pandas as pd
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support


def _metrics(y_true: pd.Series, y_pred: pd.Series) -> dict[str, Any]:
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true, y_pred, average="binary", zero_division=0
    )
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "precision": round(float(precision), 4),
        "recall": round(float(recall), 4),
        "f1": round(float(f1), 4),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "true_positive": int(tp),
        "false_positive": int(fp),
        "true_negative": int(tn),
        "false_negative": int(fn),
    }


def evaluate(scored: pd.DataFrame) -> dict[str, Any]:
    if "label" not in scored.columns:
        raise ValueError("Evaluation requires a 'label' column (0=normal, 1=incident).")
    return {
        "windows": int(len(scored)),
        "positive_windows": int(scored["label"].sum()),
        "isolation_forest": _metrics(scored["label"], scored["model_alert"]),
        "rule_baseline": _metrics(scored["label"], scored["rule_alert"]),
        "combined": _metrics(scored["label"], scored["combined_alert"]),
    }

