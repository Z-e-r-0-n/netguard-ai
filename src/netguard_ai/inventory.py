"""Enrich flow observation windows with operator-maintained network inventory."""

from __future__ import annotations

from pathlib import Path

import pandas as pd

from .schema import pseudonymize_value


MATCH_COLUMNS = ("exporter_id", "observation_domain_id", "input_interface")
CONTEXT_COLUMNS = (
    "exporter_name",
    "site",
    "device_role",
    "interface_name",
    "interface_description",
    "vlan",
    "neighbor",
    "criticality",
)
WILDCARDS = {"", "*", "any", "all", "nan", "none"}


def _clean_match_value(value) -> str | None:
    cleaned = str(value).strip()
    return None if cleaned.lower() in WILDCARDS else cleaned


def load_inventory(path: str | Path) -> pd.DataFrame:
    """Read and validate an exporter/interface inventory CSV."""
    inventory = pd.read_csv(path, dtype=str, keep_default_na=False)
    inventory.columns = [str(column).strip().lower() for column in inventory.columns]
    if "exporter_id" not in inventory.columns:
        raise ValueError("Inventory must contain an exporter_id column.")
    if not any(column in inventory.columns for column in CONTEXT_COLUMNS):
        raise ValueError(
            "Inventory must contain at least one context column: "
            + ", ".join(CONTEXT_COLUMNS)
        )

    for column in MATCH_COLUMNS:
        if column not in inventory.columns:
            inventory[column] = ""
        inventory[column] = inventory[column].map(_clean_match_value)
    if inventory["exporter_id"].isna().any():
        raise ValueError("Every inventory row must specify exporter_id; wildcards are not allowed.")

    duplicate = inventory.duplicated(list(MATCH_COLUMNS), keep=False)
    if duplicate.any():
        keys = inventory.loc[duplicate, list(MATCH_COLUMNS)].to_dict(orient="records")
        raise ValueError(f"Inventory contains duplicate match keys: {keys}")

    for column in CONTEXT_COLUMNS:
        if column not in inventory.columns:
            inventory[column] = ""
        inventory[column] = inventory[column].astype(str).str.strip()
    inventory["_specificity"] = inventory[list(MATCH_COLUMNS)].notna().sum(axis=1)
    return inventory.sort_values("_specificity", kind="stable").reset_index(drop=True)


def enrich_observations(frame: pd.DataFrame, inventory: pd.DataFrame) -> pd.DataFrame:
    """Apply general inventory rows first and more-specific rows as overrides."""
    enriched = frame.copy()
    for column in MATCH_COLUMNS:
        if column not in enriched.columns:
            enriched[column] = "unknown"
        enriched[column] = enriched[column].fillna("unknown").astype(str)
    for column in CONTEXT_COLUMNS:
        if column not in enriched.columns:
            enriched[column] = "unknown"
        enriched[column] = enriched[column].fillna("unknown").astype(str)

    enriched["inventory_matched"] = False
    for _, rule in inventory.sort_values("_specificity", kind="stable").iterrows():
        mask = enriched["exporter_id"].eq(rule["exporter_id"])
        if pd.notna(rule["observation_domain_id"]):
            mask &= enriched["observation_domain_id"].eq(rule["observation_domain_id"])
        if pd.notna(rule["input_interface"]):
            mask &= enriched["input_interface"].eq(rule["input_interface"])
        if not mask.any():
            continue
        enriched.loc[mask, "inventory_matched"] = True
        for column in CONTEXT_COLUMNS:
            value = rule[column]
            if value:
                enriched.loc[mask, column] = value
    return enriched


def pseudonymize_inventory_exporters(inventory: pd.DataFrame, salt: str) -> pd.DataFrame:
    """Match inventory against a frame whose exporter addresses were pseudonymized."""
    result = inventory.copy()
    result["exporter_id"] = result["exporter_id"].map(
        lambda value: pseudonymize_value(value, salt, "exp")
    )
    return result
