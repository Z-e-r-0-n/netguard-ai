"""Streaming conversion from nfdump JSON records to NetGuard AI CSV."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import IO, Iterable, Iterator
from zoneinfo import ZoneInfo


OUTPUT_COLUMNS = (
    "timestamp",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "bytes",
    "packets",
    "duration_ms",
    "exporter_id",
    "exporter_name",
    "observation_domain_id",
    "input_interface",
    "output_interface",
)

PROTOCOL_NAMES = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
    58: "ICMP",
}


def _first_value(record: dict, names: tuple[str, ...], default=None):
    for name in names:
        value = record.get(name)
        if value is not None and value != "":
            return value
    return default


def _parse_time(value, assumed_timezone: ZoneInfo) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=assumed_timezone)
    return parsed.astimezone(timezone.utc)


def _valid_flow_time(value: datetime | None) -> bool:
    # nfdump renders a missing NetFlow timestamp at the Unix epoch. Treat it as absent.
    return value is not None and value.year >= 2000


def convert_record(
    record: dict,
    assumed_timezone: ZoneInfo,
    prefer_receive_time: bool = False,
) -> dict:
    """Map one nfdump JSON record to the normalized NetGuard input schema."""
    received = _parse_time(record.get("received"), assumed_timezone)
    first = _parse_time(record.get("first"), assumed_timezone)
    last = _parse_time(record.get("last"), assumed_timezone)
    timestamp = received if prefer_receive_time and received is not None else first
    if not _valid_flow_time(timestamp):
        timestamp = received
    if timestamp is None:
        raise ValueError("nfdump record has neither a valid flow time nor receive time")

    duration_ms = 0
    if _valid_flow_time(first) and _valid_flow_time(last) and last >= first:
        duration_ms = round((last - first).total_seconds() * 1000)

    protocol_value = _first_value(record, ("proto", "protocol"), "OTHER")
    try:
        protocol = PROTOCOL_NAMES.get(int(protocol_value), str(protocol_value).upper())
    except (TypeError, ValueError):
        protocol = str(protocol_value).upper()

    exporter_id = str(
        _first_value(
            record,
            ("ip4_router", "ip6_router", "exporter_ip", "router_ip"),
            "unknown-exporter",
        )
    )
    observation_domain = _first_value(
        record,
        ("odid", "observation_domain_id", "export_sysid"),
        "0",
    )

    return {
        "timestamp": timestamp.isoformat(timespec="milliseconds"),
        "src_ip": str(_first_value(record, ("src4_addr", "src6_addr", "src_addr"), "unknown")),
        "dst_ip": str(_first_value(record, ("dst4_addr", "dst6_addr", "dst_addr"), "unknown")),
        "src_port": _first_value(record, ("src_port", "srcport"), 0),
        "dst_port": _first_value(record, ("dst_port", "dstport"), 0),
        "protocol": protocol,
        "bytes": _first_value(record, ("in_bytes", "bytes"), 0),
        "packets": _first_value(record, ("in_packets", "packets"), 0),
        "duration_ms": duration_ms,
        "exporter_id": exporter_id,
        "exporter_name": exporter_id,
        "observation_domain_id": str(observation_domain),
        "input_interface": str(
            _first_value(record, ("input_snmp", "in_if", "input_interface"), "unknown")
        ),
        "output_interface": str(
            _first_value(record, ("output_snmp", "out_if", "output_interface"), "unknown")
        ),
    }


def _iter_ndjson(stream: IO[str]) -> Iterator[dict]:
    for line_number, line in enumerate(stream, start=1):
        stripped = line.strip()
        if not stripped or stripped == "No matching flows":
            continue
        try:
            value = json.loads(stripped)
        except json.JSONDecodeError as error:
            raise ValueError(f"Invalid nfdump NDJSON at line {line_number}: {error.msg}") from error
        if not isinstance(value, dict):
            raise ValueError(f"Expected an object at nfdump NDJSON line {line_number}")
        if value.get("type", "FLOW") == "FLOW":
            yield value


def iter_records(path: str) -> Iterable[dict]:
    """Yield flow objects from nfdump NDJSON, JSON array, or standard input."""
    if path == "-":
        yield from _iter_ndjson(sys.stdin)
        return

    source = Path(path)
    with source.open("r", encoding="utf-8") as stream:
        first_character = stream.read(1)
        stream.seek(0)
        if first_character == "[":
            value = json.load(stream)
            if not isinstance(value, list):
                raise ValueError("Expected an array in nfdump JSON input")
            for record in value:
                if isinstance(record, dict) and record.get("type", "FLOW") == "FLOW":
                    yield record
        else:
            yield from _iter_ndjson(stream)


def convert_file(
    input_path: str,
    output_path: str,
    assumed_timezone: str = "UTC",
    prefer_receive_time: bool = False,
) -> int:
    """Convert nfdump JSON to CSV atomically and return the number of flow rows."""
    try:
        source_timezone = ZoneInfo(assumed_timezone)
    except (KeyError, ValueError) as error:
        raise ValueError(f"Unknown timezone: {assumed_timezone}") from error

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary_name: str | None = None
    count = 0
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="",
            dir=output.parent,
            prefix=f".{output.name}.",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary_name = stream.name
            writer = csv.DictWriter(stream, fieldnames=OUTPUT_COLUMNS)
            writer.writeheader()
            for record in iter_records(input_path):
                writer.writerow(convert_record(record, source_timezone, prefer_receive_time))
                count += 1
        os.replace(temporary_name, output)
    except Exception:
        if temporary_name:
            Path(temporary_name).unlink(missing_ok=True)
        raise
    return count
