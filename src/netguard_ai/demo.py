"""Synthetic, labelled campus-like flow telemetry for a reproducible demo."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import numpy as np
import pandas as pd


def generate_demo(seed: int = 42, minutes: int = 180) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    start = datetime(2026, 1, 12, 8, 0, tzinfo=timezone.utc)
    internal = [f"10.20.{vlan}.{host}" for vlan in (10, 20, 30) for host in range(10, 20)]
    services = ["10.20.1.2", "10.20.1.3", "10.20.1.5", "192.0.2.10", "198.51.100.20"]
    common_ports = [53, 80, 123, 443, 445, 993]
    rows: list[dict] = []

    exporters = {
        "10": ("10.255.0.11", "101", "SW-ACCESS-A"),
        "20": ("10.255.0.12", "102", "SW-ACCESS-B"),
        "30": ("10.255.0.13", "103", "SW-ACCESS-C"),
    }

    def observation_for(src: str) -> tuple[str, str, str, str]:
        vlan = src.split(".")[2] if src.startswith("10.20.") else "10"
        exporter_id, domain, switch_name = exporters.get(vlan, exporters["10"])
        host = int(src.split(".")[-1]) if src.split(".")[-1].isdigit() else 1
        return exporter_id, domain, str(100 + host % 24), switch_name

    def add_flow(ts, src, dst, sport, dport, proto, size, packets, duration, label=0, attack="normal"):
        exporter_id, domain, input_interface, switch_name = observation_for(src)
        rows.append(
            {
                "timestamp": ts.isoformat(),
                "exporter_id": exporter_id,
                "observation_domain_id": domain,
                "switch_name": switch_name,
                "input_interface": input_interface,
                "output_interface": "48",
                "src_ip": src,
                "dst_ip": dst,
                "src_port": int(sport),
                "dst_port": int(dport),
                "protocol": proto,
                "bytes": int(size),
                "packets": int(packets),
                "duration_ms": int(duration),
                "label": label,
                "attack_type": attack,
            }
        )

    for minute in range(minutes):
        timestamp = start + timedelta(minutes=minute)
        normal_count = int(rng.poisson(30)) + 10
        for _ in range(normal_count):
            src = rng.choice(internal)
            dst = rng.choice(services if rng.random() < 0.65 else internal)
            port = int(rng.choice(common_ports))
            proto = "UDP" if port in (53, 123) else "TCP"
            packets = max(1, int(rng.lognormal(2.1, 0.7)))
            size = max(64, int(packets * rng.lognormal(6.0, 0.35)))
            add_flow(
                timestamp + timedelta(seconds=int(rng.integers(0, 60))),
                src,
                dst,
                rng.integers(1024, 65535),
                port,
                proto,
                size,
                packets,
                rng.integers(5, 8000),
            )

        # Three distinct incident patterns, all after the clean training period.
        if 125 <= minute < 130:  # horizontal/vertical port scan
            for target in range(12):
                for port in range(20, 50):
                    add_flow(
                        timestamp + timedelta(seconds=int(rng.integers(0, 60))),
                        "10.20.20.250",
                        f"10.20.30.{20 + target}",
                        rng.integers(20000, 65000),
                        port,
                        "TCP",
                        rng.integers(40, 100),
                        1,
                        rng.integers(1, 50),
                        1,
                        "port_scan",
                    )
        if 145 <= minute < 150:  # sustained high-volume transfer
            for _ in range(15):
                packets = int(rng.integers(1000, 3000))
                add_flow(
                    timestamp + timedelta(seconds=int(rng.integers(0, 60))),
                    "10.20.10.17",
                    "203.0.113.77",
                    rng.integers(20000, 65000),
                    443,
                    "TCP",
                    packets * 1300,
                    packets,
                    rng.integers(10000, 60000),
                    1,
                    "bulk_exfiltration",
                )
        if 165 <= minute < 170:  # UDP flood-like behavior
            for _ in range(300):
                add_flow(
                    timestamp + timedelta(seconds=int(rng.integers(0, 60))),
                    "10.20.30.99",
                    "10.20.1.2",
                    rng.integers(1024, 65535),
                    53,
                    "UDP",
                    rng.integers(60, 180),
                    1,
                    rng.integers(1, 25),
                    1,
                    "udp_flood",
                )
    return pd.DataFrame(rows).sort_values("timestamp").reset_index(drop=True)
