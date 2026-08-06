"""Input normalization for common NetFlow/IPFIX CSV exports."""

from __future__ import annotations

import hashlib
from typing import Iterable

import pandas as pd


REQUIRED_COLUMNS = (
    "timestamp",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "bytes",
    "packets",
    "duration_ms",
)

ALIASES = {
    "ts": "timestamp",
    "time": "timestamp",
    "date_first_seen": "timestamp",
    "srcaddr": "src_ip",
    "srcaddr4": "src_ip",
    "source_ip": "src_ip",
    "dstaddr": "dst_ip",
    "dstaddr4": "dst_ip",
    "destination_ip": "dst_ip",
    "srcport": "src_port",
    "source_port": "src_port",
    "dstport": "dst_port",
    "destination_port": "dst_port",
    "proto": "protocol",
    "bytes_in": "bytes",
    "in_bytes": "bytes",
    "octets": "bytes",
    "pkts": "packets",
    "in_pkts": "packets",
    "duration": "duration_ms",
    "exporter": "exporter_id",
    "exporter_ip": "exporter_id",
    "router_ip": "exporter_id",
    "exporter_address": "exporter_id",
    "host": "exporter_id",
    "switch_name": "exporter_name",
    "router_name": "exporter_name",
    "ident": "exporter_name",
    "source_id": "observation_domain_id",
    "observation_domain": "observation_domain_id",
    "observationdomainid": "observation_domain_id",
    "input_snmp": "input_interface",
    "in_if": "input_interface",
    "ingress_interface": "input_interface",
    "output_snmp": "output_interface",
    "out_if": "output_interface",
    "egress_interface": "output_interface",
}


def normalize_flows(frame: pd.DataFrame) -> pd.DataFrame:
    """Return a validated, consistently typed flow frame."""
    renamed = {
        column: ALIASES.get(str(column).strip().lower(), str(column).strip().lower())
        for column in frame.columns
    }
    flows = frame.rename(columns=renamed).copy()
    missing = [column for column in REQUIRED_COLUMNS if column not in flows.columns]
    if missing:
        raise ValueError(
            "Missing required NetFlow columns: " + ", ".join(missing) + ". "
            "See README.md for the accepted CSV schema."
        )

    flows["timestamp"] = pd.to_datetime(flows["timestamp"], utc=True, errors="coerce")
    for column in ("src_port", "dst_port", "bytes", "packets", "duration_ms"):
        flows[column] = pd.to_numeric(flows[column], errors="coerce").fillna(0).clip(lower=0)

    flows["src_ip"] = flows["src_ip"].fillna("unknown").astype(str)
    flows["dst_ip"] = flows["dst_ip"].fillna("unknown").astype(str)
    flows["protocol"] = flows["protocol"].fillna("OTHER").astype(str).str.upper()
    # Exporter identity is optional so older/single-exporter CSVs remain usable.
    # For multi-exporter analysis the collector should persist these fields.
    defaults = {
        "exporter_id": "unknown-exporter",
        "observation_domain_id": "0",
        "input_interface": "unknown",
        "output_interface": "unknown",
    }
    for column, default in defaults.items():
        if column not in flows.columns:
            flows[column] = default
        flows[column] = flows[column].fillna(default).astype(str)
    if "exporter_name" not in flows.columns:
        flows["exporter_name"] = flows["exporter_id"]
    flows["exporter_name"] = flows["exporter_name"].fillna(flows["exporter_id"]).astype(str)
    flows = flows.dropna(subset=["timestamp"])
    if flows.empty:
        raise ValueError("No rows contain a valid timestamp.")

    if "label" in flows.columns:
        values = flows["label"].fillna(0)
        if values.dtype == object:
            values = values.astype(str).str.lower().map(
                lambda value: 0 if value in {"0", "normal", "benign", "false", "no"} else 1
            )
        flows["label"] = pd.to_numeric(values, errors="coerce").fillna(0).astype(int).clip(0, 1)
    return flows.sort_values("timestamp").reset_index(drop=True)


def anonymize_addresses(frame: pd.DataFrame, salt: str) -> pd.DataFrame:
    """Pseudonymize IPs while preserving repeatable device relationships."""
    result = frame.copy()
    for column, prefix in (("src_ip", "src"), ("dst_ip", "dst"), ("exporter_id", "exp")):
        result[column] = result[column].map(lambda value: pseudonymize_value(value, salt, prefix))
    result["exporter_name"] = result["exporter_id"]
    return result


def pseudonymize_value(value, salt: str, prefix: str) -> str:
    """Create the deterministic pseudonym used by exported presentation artifacts."""
    digest = hashlib.sha256((salt + str(value)).encode()).hexdigest()[:12]
    return f"{prefix}-{digest}"


def read_flows(path: str, anonymize_salt: str | None = None) -> pd.DataFrame:
    flows = normalize_flows(pd.read_csv(path))
    return anonymize_addresses(flows, anonymize_salt) if anonymize_salt else flows


def require_columns(columns: Iterable[str], available: Iterable[str]) -> None:
    missing = sorted(set(columns) - set(available))
    if missing:
        raise ValueError("Missing feature columns: " + ", ".join(missing))
