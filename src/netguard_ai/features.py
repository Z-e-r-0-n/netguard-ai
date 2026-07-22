"""Aggregate raw flows into per-device time-window behavior features."""

from __future__ import annotations

import numpy as np
import pandas as pd


FEATURE_COLUMNS = [
    "flow_count",
    "total_bytes",
    "total_packets",
    "unique_dst_ips",
    "unique_dst_ports",
    "unique_src_ports",
    "mean_duration_ms",
    "bytes_per_packet",
    "bytes_per_flow",
    "packets_per_flow",
    "tcp_ratio",
    "udp_ratio",
    "icmp_ratio",
]


def aggregate_flows(flows: pd.DataFrame, window: str = "5min") -> pd.DataFrame:
    """Aggregate flows by source device and time window."""
    if flows.empty:
        raise ValueError("Cannot aggregate an empty flow dataset.")
    work = flows.copy()
    work["window_start"] = work["timestamp"].dt.floor(window)
    work["is_tcp"] = work["protocol"].isin(["6", "TCP"]).astype(int)
    work["is_udp"] = work["protocol"].isin(["17", "UDP"]).astype(int)
    work["is_icmp"] = work["protocol"].isin(["1", "ICMP"]).astype(int)

    aggregations: dict[str, tuple[str, str]] = {
        "flow_count": ("dst_ip", "size"),
        "total_bytes": ("bytes", "sum"),
        "total_packets": ("packets", "sum"),
        "unique_dst_ips": ("dst_ip", "nunique"),
        "unique_dst_ports": ("dst_port", "nunique"),
        "unique_src_ports": ("src_port", "nunique"),
        "mean_duration_ms": ("duration_ms", "mean"),
        "tcp_ratio": ("is_tcp", "mean"),
        "udp_ratio": ("is_udp", "mean"),
        "icmp_ratio": ("is_icmp", "mean"),
    }
    if "label" in work.columns:
        aggregations["label"] = ("label", "max")

    identity = [
        "window_start",
        "exporter_id",
        "exporter_name",
        "observation_domain_id",
        "input_interface",
        "src_ip",
    ]
    grouped = work.groupby(identity, as_index=False).agg(**aggregations)
    grouped["bytes_per_packet"] = grouped["total_bytes"] / grouped["total_packets"].clip(lower=1)
    grouped["bytes_per_flow"] = grouped["total_bytes"] / grouped["flow_count"].clip(lower=1)
    grouped["packets_per_flow"] = grouped["total_packets"] / grouped["flow_count"].clip(lower=1)
    grouped[FEATURE_COLUMNS] = grouped[FEATURE_COLUMNS].replace([np.inf, -np.inf], 0).fillna(0)
    return grouped.sort_values(identity).reset_index(drop=True)
