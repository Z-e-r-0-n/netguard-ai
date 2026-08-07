"""Aggregate raw flows into per-device time-window behavior features."""

from __future__ import annotations

from ipaddress import ip_address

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

COMMON_SERVICES = {
    22: "SSH", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP",
    123: "NTP", 443: "HTTPS", 445: "SMB", 500: "IKE", 1900: "SSDP",
    3389: "RDP", 3478: "STUN", 5222: "XMPP", 5228: "Google push", 5353: "mDNS",
    7680: "Windows delivery optimization",
}


def _address_scope(value: str) -> str:
    try:
        address = ip_address(value)
    except ValueError:
        return "unknown"
    if address.is_private or address.is_loopback or address.is_link_local:
        return "internal"
    if address.is_global:
        return "external"
    return "special"


def _observation_context(work: pd.DataFrame, identity: list[str]) -> pd.DataFrame:
    """Retain bounded investigation context without changing model inputs."""
    rows = []
    for key, group in work.groupby(identity, sort=False, observed=True):
        if not isinstance(key, tuple):
            key = (key,)
        destination_rows = (
            group.groupby("dst_ip", as_index=False)
            .agg(bytes=("bytes", "sum"), packets=("packets", "sum"), flows=("dst_ip", "size"))
            .sort_values(["bytes", "flows"], ascending=False)
            .head(10)
        )
        top_destinations = [
            {
                "ip": str(item.dst_ip),
                "scope": _address_scope(str(item.dst_ip)),
                "bytes": float(item.bytes),
                "packets": int(item.packets),
                "flows": int(item.flows),
            }
            for item in destination_rows.itertuples(index=False)
        ]
        port_rows = (
            group.groupby(["protocol", "dst_port"], as_index=False)
            .agg(bytes=("bytes", "sum"), flows=("dst_ip", "size"))
            .sort_values(["bytes", "flows"], ascending=False)
            .head(10)
        )
        top_ports = []
        for item in port_rows.itertuples(index=False):
            port = int(item.dst_port)
            top_ports.append(
                {
                    "protocol": str(item.protocol),
                    "port": port,
                    "service": COMMON_SERVICES.get(port, "unknown"),
                    "bytes": float(item.bytes),
                    "flows": int(item.flows),
                }
            )
        scopes = group["dst_ip"].astype(str).map(_address_scope)
        row = dict(zip(identity, key))
        row.update(
            {
                "top_destinations": top_destinations,
                "top_destination_ports": top_ports,
                "external_flow_ratio": float(scopes.eq("external").mean()),
                "internal_flow_ratio": float(scopes.eq("internal").mean()),
            }
        )
        rows.append(row)
    return pd.DataFrame(rows)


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
    grouped = grouped.merge(_observation_context(work, identity), on=identity, how="left")
    return grouped.sort_values(identity).reset_index(drop=True)
