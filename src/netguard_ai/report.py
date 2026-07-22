"""Generate a self-contained HTML report without a web service."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

import pandas as pd


def _metric_cards(metrics: dict[str, Any]) -> str:
    cards = []
    for label, key in (("Isolation Forest", "isolation_forest"), ("Rule baseline", "rule_baseline"), ("Combined", "combined")):
        values = metrics.get(key, {})
        cards.append(
            f'<section class="card"><h3>{label}</h3><strong>F1 {values.get("f1", "—")}</strong>'
            f'<span>Precision {values.get("precision", "—")} · Recall {values.get("recall", "—")}</span>'
            f'<span>FP {values.get("false_positive", "—")} · FN {values.get("false_negative", "—")}</span></section>'
        )
    return "".join(cards)


def write_report(scored: pd.DataFrame, metrics: dict[str, Any], destination: str | Path) -> None:
    alerts = scored[scored["combined_alert"] == 1].copy().head(100)
    switches = (
        scored.groupby(["exporter_id", "exporter_name", "observation_domain_id"], as_index=False)
        .agg(
            device_windows=("src_ip", "size"),
            combined_alerts=("combined_alert", "sum"),
            model_alerts=("model_alert", "sum"),
            rule_alerts=("rule_alert", "sum"),
            labelled_incidents=("label", "sum") if "label" in scored.columns else ("combined_alert", "sum"),
        )
        .sort_values("combined_alerts", ascending=False)
    )
    switch_rows = "".join(
        "<tr>"
        f'<td>{html.escape(str(row["exporter_name"]))}</td>'
        f'<td>{html.escape(str(row["exporter_id"]))}</td>'
        f'<td>{html.escape(str(row["observation_domain_id"]))}</td>'
        f'<td>{int(row["device_windows"])}</td>'
        f'<td>{int(row["model_alerts"])}</td>'
        f'<td>{int(row["rule_alerts"])}</td>'
        f'<td>{int(row["combined_alerts"])}</td>'
        f'<td>{int(row["labelled_incidents"])}</td>'
        "</tr>"
        for _, row in switches.iterrows()
    )
    rows = []
    for _, row in alerts.iterrows():
        rows.append(
            "<tr>"
            f'<td>{html.escape(str(row["window_start"]))}</td>'
            f'<td>{html.escape(str(row["exporter_name"]))}</td>'
            f'<td>{html.escape(str(row["exporter_id"]))}</td>'
            f'<td>{html.escape(str(row["observation_domain_id"]))}</td>'
            f'<td>{html.escape(str(row["input_interface"]))}</td>'
            f'<td>{html.escape(str(row["src_ip"]))}</td>'
            f'<td><span class="pill {row["severity"]}">{row["severity"]}</span></td>'
            f'<td>{float(row["model_score"]):.3f}</td>'
            f'<td>{float(row["rule_score"]):.2f}</td>'
            f'<td>{html.escape(str(row["rule_reasons"]))}</td>'
            f'<td>{int(row["flow_count"])}</td>'
            f'<td>{int(row["unique_dst_ports"])}</td>'
            "</tr>"
        )
    payload = html.escape(json.dumps(metrics, indent=2))
    document = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NetGuard AI — Detection Report</title>
<style>
:root{{--ink:#152238;--muted:#607087;--bg:#f3f6f9;--panel:#fff;--blue:#1769e0;--red:#c53939;--amber:#b66b00;--green:#17704a}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,sans-serif}}
header{{padding:34px max(5vw,24px);background:#10233f;color:white}}header p{{color:#bdcbe0;max-width:800px}}
main{{padding:28px max(5vw,24px)}}.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;margin-bottom:26px}}
.card{{background:var(--panel);padding:18px;border-radius:12px;box-shadow:0 2px 10px #243b5a12}}.card h3{{margin:0 0 12px;font-size:14px;color:var(--muted)}}.card strong{{display:block;font-size:26px}}.card span{{display:block;color:var(--muted)}}
.table-wrap{{overflow:auto;background:white;border-radius:12px;box-shadow:0 2px 10px #243b5a12}}table{{border-collapse:collapse;width:100%;min-width:900px}}th,td{{padding:11px 13px;border-bottom:1px solid #e6ebf1;text-align:left}}th{{font-size:12px;text-transform:uppercase;color:var(--muted)}}
.pill{{padding:3px 8px;border-radius:12px;font-size:12px;font-weight:700}}.high{{background:#fde3e3;color:var(--red)}}.medium{{background:#fff0d8;color:var(--amber)}}.low{{background:#e4efff;color:var(--blue)}}
details{{margin-top:22px}}pre{{background:#10233f;color:#d7e2f2;padding:18px;border-radius:10px;overflow:auto}}
</style></head><body>
<header><h1>NetGuard AI</h1><p>Explainable anomaly detection over flow metadata. Machine-learning alerts are reported alongside a conventional adaptive-rule baseline; alerts require operator investigation and are not proof of compromise.</p></header>
<main><div class="cards">{_metric_cards(metrics)}</div>
<h2>Exporter / switch summary</h2><p>Each exporter and observation domain is analyzed independently.</p>
<div class="table-wrap"><table><thead><tr><th>Switch</th><th>Exporter</th><th>Observation domain</th><th>Device windows</th><th>ML alerts</th><th>Rule alerts</th><th>Combined</th><th>Labelled incidents</th></tr></thead><tbody>{switch_rows}</tbody></table></div>
<h2>Prioritized device windows</h2><p>{len(alerts)} alert windows shown from {len(scored)} evaluated windows.</p>
<div class="table-wrap"><table><thead><tr><th>Window</th><th>Switch</th><th>Exporter</th><th>Domain</th><th>Ingress ifIndex</th><th>Source</th><th>Severity</th><th>ML score</th><th>Rule ratio</th><th>Rule reason</th><th>Flows</th><th>Dst ports</th></tr></thead><tbody>{''.join(rows) or '<tr><td colspan="12">No alerts</td></tr>'}</tbody></table></div>
<details><summary>Evaluation JSON</summary><pre>{payload}</pre></details></main></body></html>"""
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(document, encoding="utf-8")
