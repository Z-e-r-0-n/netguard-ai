import json

import pandas as pd

from netguard_ai.nfdump import convert_file
from netguard_ai.schema import read_flows


def test_convert_nfdump_uses_receive_time_and_maps_fields(tmp_path):
    source = tmp_path / "flows.ndjson"
    output = tmp_path / "flows.csv"
    records = [
        {
            "type": "FLOW",
            "export_sysid": 7,
            "first": "1970-01-01T05:30:00.000",
            "last": "1970-01-01T05:30:00.000",
            "received": "2026-04-09T00:05:02.359",
            "in_packets": 10,
            "in_bytes": 3803,
            "proto": 17,
            "src_port": 54834,
            "dst_port": 443,
            "src4_addr": "10.14.60.30",
            "dst4_addr": "192.0.2.10",
            "ip4_router": "192.168.14.2",
        },
        {
            "type": "FLOW",
            "export_sysid": 7,
            "first": "2026-04-09T00:05:03.000",
            "last": "2026-04-09T00:05:04.250",
            "received": "2026-04-09T00:05:05.000",
            "in_packets": 2,
            "in_bytes": 120,
            "proto": 6,
            "src_port": 12345,
            "dst_port": 80,
            "src4_addr": "10.14.60.31",
            "dst4_addr": "198.51.100.10",
            "ip4_router": "192.168.14.2",
            "input_snmp": 12,
            "output_snmp": 48,
        },
    ]
    source.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")

    assert convert_file(str(source), str(output), "Asia/Kolkata") == 2

    converted = pd.read_csv(output)
    assert converted.loc[0, "timestamp"] == "2026-04-08T18:35:02.359+00:00"
    assert converted.loc[0, "protocol"] == "UDP"
    assert converted.loc[0, "duration_ms"] == 0
    assert converted.loc[0, "exporter_id"] == "192.168.14.2"
    assert converted.loc[0, "observation_domain_id"] == 7
    assert converted.loc[1, "protocol"] == "TCP"
    assert converted.loc[1, "duration_ms"] == 1250
    assert converted.loc[1, "input_interface"] == "12"

    normalized = read_flows(str(output))
    assert len(normalized) == 2
    assert normalized["timestamp"].notna().all()


def test_convert_nfdump_can_prefer_collector_receive_time(tmp_path):
    source = tmp_path / "clock-skew.ndjson"
    output = tmp_path / "clock-skew.csv"
    source.write_text(
        json.dumps(
            {
                "type": "FLOW",
                "first": "2026-08-06T13:55:00",
                "last": "2026-08-06T13:55:01",
                "received": "2026-08-06T21:50:02",
                "src4_addr": "10.20.52.1",
                "dst4_addr": "192.0.2.1",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    convert_file(str(source), str(output), "Asia/Kolkata", prefer_receive_time=True)

    converted = pd.read_csv(output)
    assert converted.loc[0, "timestamp"] == "2026-08-06T16:20:02.000+00:00"
    assert converted.loc[0, "duration_ms"] == 1000
