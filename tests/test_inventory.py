from pathlib import Path

import pandas as pd
import pytest

from netguard_ai.inventory import enrich_observations, load_inventory


def test_specific_interface_inventory_overrides_exporter_defaults(tmp_path: Path):
    path = tmp_path / "inventory.csv"
    path.write_text(
        "exporter_id,observation_domain_id,input_interface,exporter_name,site,interface_name\n"
        "10.0.0.1,,,SW-A,Block A,\n"
        "10.0.0.1,101,12,SW-A,Block A,GigabitEthernet0/12\n",
        encoding="utf-8",
    )
    observations = pd.DataFrame(
        [
            {
                "exporter_id": "10.0.0.1",
                "observation_domain_id": "101",
                "input_interface": "12",
            },
            {
                "exporter_id": "10.0.0.1",
                "observation_domain_id": "101",
                "input_interface": "15",
            },
            {
                "exporter_id": "10.0.0.2",
                "observation_domain_id": "102",
                "input_interface": "12",
            },
        ]
    )

    enriched = enrich_observations(observations, load_inventory(path))

    assert enriched.loc[0, "interface_name"] == "GigabitEthernet0/12"
    assert enriched.loc[1, "exporter_name"] == "SW-A"
    assert bool(enriched.loc[0, "inventory_matched"])
    assert not bool(enriched.loc[2, "inventory_matched"])


def test_inventory_rejects_duplicate_match_keys(tmp_path: Path):
    path = tmp_path / "inventory.csv"
    path.write_text(
        "exporter_id,input_interface,exporter_name\n"
        "10.0.0.1,12,SW-A\n"
        "10.0.0.1,12,SW-A-DUPLICATE\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="duplicate match keys"):
        load_inventory(path)
