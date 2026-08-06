"""Conventional adaptive thresholds used as an interpretable baseline."""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd


RULE_FEATURES = {
    "high_flow_volume": "flow_count",
    "high_byte_volume": "total_bytes",
    "destination_fanout": "unique_dst_ips",
    "possible_port_scan": "unique_dst_ports",
    "large_flows": "bytes_per_flow",
}


@dataclass
class RuleBaseline:
    quantile: float = 0.995
    thresholds: dict[str, float] | None = None

    def fit(self, features: pd.DataFrame) -> "RuleBaseline":
        self.thresholds = {}
        for name, column in RULE_FEATURES.items():
            quantile_value = float(features[column].quantile(self.quantile))
            median = float(features[column].median())
            mad = float((features[column] - median).abs().median())
            robust_limit = median + 6.0 * 1.4826 * mad
            self.thresholds[name] = max(quantile_value, robust_limit, 1.0)
        return self

    def score(self, features: pd.DataFrame) -> pd.DataFrame:
        if not self.thresholds:
            raise ValueError("Rule baseline has not been fitted.")
        ratios = pd.DataFrame(index=features.index)
        for name, column in RULE_FEATURES.items():
            ratios[name] = features[column] / self.thresholds[name]
        reasons = ratios.apply(
            lambda row: ", ".join(name for name, value in row.items() if value >= 1.0) or "none",
            axis=1,
        )
        return pd.DataFrame(
            {
                "rule_score": ratios.max(axis=1).replace([np.inf, -np.inf], 0).fillna(0),
                "rule_alert": (ratios >= 1.0).any(axis=1).astype(int),
                "rule_reasons": reasons,
                **{
                    f"rule_ratio_{name}": ratios[name]
                    .replace([np.inf, -np.inf], 0)
                    .fillna(0)
                    for name in RULE_FEATURES
                },
            }
        )
