"""Generate a self-contained HTML report without a web service."""

from __future__ import annotations

import html
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd


def _format_bytes(value: float) -> str:
    size = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if abs(size) < 1000 or unit == "PB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{size:,.0f} B"
        size /= 1000
    return f"{size:.1f} PB"


def _metric_cards(metrics: dict[str, Any], scored: pd.DataFrame) -> str:
    if not metrics:
        total = len(scored)
        cards = []
        for label, column in (
            ("Isolation Forest", "model_alert"),
            ("Adaptive rules", "rule_alert"),
            ("Combined triage", "combined_alert"),
        ):
            count = int(scored[column].sum())
            rate = (100 * count / total) if total else 0
            cards.append(
                f'<section class="card"><h3>{label}</h3><strong>{count:,} candidates</strong>'
                f'<span>{rate:.2f}% of {total:,} scored windows</span></section>'
            )
        return "".join(cards) + _traffic_cards(scored)

    cards = []
    for label, key in (("Isolation Forest", "isolation_forest"), ("Rule baseline", "rule_baseline"), ("Combined", "combined")):
        values = metrics.get(key, {})
        cards.append(
            f'<section class="card"><h3>{label}</h3><strong>F1 {values.get("f1", "—")}</strong>'
            f'<span>Precision {values.get("precision", "—")} · Recall {values.get("recall", "—")}</span>'
            f'<span>FP {values.get("false_positive", "—")} · FN {values.get("false_negative", "—")}</span></section>'
        )
    return "".join(cards) + _traffic_cards(scored)


def _traffic_cards(scored: pd.DataFrame) -> str:
    exporters = scored["exporter_id"].nunique() if "exporter_id" in scored else 0
    flow_count = int(scored["flow_count"].sum()) if "flow_count" in scored else 0
    total_bytes = float(scored["total_bytes"].sum()) if "total_bytes" in scored else 0
    return (
        '<section class="card accent"><h3>Observed flow records</h3>'
        f'<strong>{flow_count:,}</strong><span>represented by aggregated windows</span></section>'
        '<section class="card accent"><h3>Represented traffic</h3>'
        f'<strong>{_format_bytes(total_bytes)}</strong><span>flow-reported byte counters</span></section>'
        '<section class="card accent"><h3>Exporters observed</h3>'
        f'<strong>{exporters:,}</strong><span>independent exporter identities</span></section>'
    )


def _bar_row(label: str, value: int, maximum: int, css_class: str) -> str:
    width = 0 if maximum == 0 or value == 0 else max(1.0, 100 * value / maximum)
    return (
        '<div class="bar-row">'
        f'<span>{html.escape(label)}</span><div class="bar-track">'
        f'<i class="bar {css_class}" style="width:{width:.2f}%"></i></div>'
        f'<strong>{value:,}</strong></div>'
    )


def _value_bar_row(
    label: str, value: float, maximum: float, display: str, css_class: str
) -> str:
    width = 0 if maximum == 0 or value == 0 else max(1.0, 100 * value / maximum)
    return (
        '<div class="bar-row wide">'
        f'<span title="{html.escape(label)}">{html.escape(label)}</span>'
        f'<div class="bar-track"><i class="bar {css_class}" style="width:{width:.2f}%"></i></div>'
        f'<strong>{html.escape(display)}</strong></div>'
    )


def _traffic_timeline(scored: pd.DataFrame) -> str:
    timeline = (
        scored.assign(window_start=pd.to_datetime(scored["window_start"], errors="coerce"))
        .dropna(subset=["window_start"])
        .groupby("window_start", as_index=False)
        .agg(total_bytes=("total_bytes", "sum"), candidates=("combined_alert", "sum"))
        .sort_values("window_start")
        .tail(96)
    )
    if timeline.empty:
        return '<p class="empty">No valid timestamps available.</p>'

    width, height, left, top, bottom = 820, 240, 50, 18, 38
    plot_width, plot_height = width - left - 18, height - top - bottom
    values = timeline["total_bytes"].astype(float).tolist()
    maximum = max(values) or 1
    count = len(values)
    points = []
    for index, value in enumerate(values):
        x = left + (plot_width / max(count - 1, 1)) * index
        y = top + plot_height * (1 - value / maximum)
        points.append((x, y))
    line = " ".join(f"{x:.1f},{y:.1f}" for x, y in points)
    area = (
        f"M {points[0][0]:.1f},{top + plot_height:.1f} L "
        + " L ".join(f"{x:.1f},{y:.1f}" for x, y in points)
        + f" L {points[-1][0]:.1f},{top + plot_height:.1f} Z"
    )
    max_candidates = int(timeline["candidates"].max()) or 1
    candidate_points = "".join(
        f'<circle cx="{points[index][0]:.1f}" '
        f'cy="{top + plot_height * (1 - int(value) / max_candidates):.1f}" r="4">'
        f'<title>{int(value)} candidate windows</title></circle>'
        for index, value in enumerate(timeline["candidates"])
        if int(value) > 0
    )
    start = timeline.iloc[0]["window_start"].strftime("%Y-%m-%d %H:%M")
    end = timeline.iloc[-1]["window_start"].strftime("%Y-%m-%d %H:%M")
    return f"""<svg class="traffic-chart" viewBox="0 0 {width} {height}" role="img" aria-label="Traffic volume and candidate timeline">
<defs><linearGradient id="areaFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#4f8cff" stop-opacity=".45"/><stop offset="1" stop-color="#4f8cff" stop-opacity=".03"/></linearGradient></defs>
<line x1="{left}" y1="{top + plot_height}" x2="{left + plot_width}" y2="{top + plot_height}" class="axis"/>
<line x1="{left}" y1="{top}" x2="{left}" y2="{top + plot_height}" class="axis"/>
<path d="{area}" fill="url(#areaFill)"/><polyline points="{line}" class="traffic-line"/>
<g class="candidate-points">{candidate_points}</g>
<text x="{left}" y="{height - 10}" class="chart-label">{html.escape(start)}</text>
<text x="{left + plot_width}" y="{height - 10}" text-anchor="end" class="chart-label">{html.escape(end)}</text>
<text x="{left + 6}" y="{top + 13}" class="chart-label">peak {_format_bytes(maximum)}</text>
</svg><div class="legend"><span><i class="legend-line"></i>reported bytes</span><span><i class="legend-dot"></i>candidate count</span></div>"""


def _protocol_mix(scored: pd.DataFrame) -> str:
    flows = scored["flow_count"].astype(float)
    counts = {
        "TCP": float((flows * scored["tcp_ratio"]).sum()),
        "UDP": float((flows * scored["udp_ratio"]).sum()),
        "ICMP": float((flows * scored["icmp_ratio"]).sum()),
    }
    counts["Other"] = max(0.0, float(flows.sum()) - sum(counts.values()))
    total = sum(counts.values()) or 1
    percentages = {name: 100 * value / total for name, value in counts.items()}
    tcp_end = percentages["TCP"]
    udp_end = tcp_end + percentages["UDP"]
    icmp_end = udp_end + percentages["ICMP"]
    legend = "".join(
        f'<li class="{name.lower()}"><span>{name}</span><strong>{value:.1f}%</strong></li>'
        for name, value in percentages.items()
    )
    return (
        '<div class="donut-wrap"><div class="donut" style="background:conic-gradient('
        f'#3878f2 0 {tcp_end:.3f}%,#16a085 {tcp_end:.3f}% {udp_end:.3f}%,'
        f'#ef9f27 {udp_end:.3f}% {icmp_end:.3f}%,#aab5c5 {icmp_end:.3f}% 100%)">'
        f'<span><strong>{int(total):,}</strong><small>flows</small></span></div>'
        f'<ul class="donut-legend">{legend}</ul></div>'
    )


def _top_talkers(scored: pd.DataFrame) -> str:
    talkers = (
        scored.groupby("src_ip", as_index=False)
        .agg(total_bytes=("total_bytes", "sum"), candidates=("combined_alert", "sum"))
        .sort_values(["total_bytes", "candidates"], ascending=False)
        .head(8)
    )
    maximum = float(talkers["total_bytes"].max()) if not talkers.empty else 0
    return "".join(
        _value_bar_row(
            str(row["src_ip"]),
            float(row["total_bytes"]),
            maximum,
            _format_bytes(row["total_bytes"]),
            "talker",
        )
        for _, row in talkers.iterrows()
    ) or '<p class="empty">No source volume data.</p>'


def _exporter_alerts(scored: pd.DataFrame) -> str:
    names = ["exporter_id", "exporter_name"]
    exporters = (
        scored.groupby(names, as_index=False)
        .agg(windows=("src_ip", "size"), candidates=("combined_alert", "sum"))
        .sort_values("candidates", ascending=False)
    )
    exporters["rate"] = 100 * exporters["candidates"] / exporters["windows"].clip(lower=1)
    maximum = float(exporters["rate"].max()) if not exporters.empty else 0
    return "".join(
        _value_bar_row(
            str(row["exporter_name"]),
            float(row["rate"]),
            maximum,
            f'{int(row["candidates"]):,} · {row["rate"]:.2f}%',
            "exporter",
        )
        for _, row in exporters.head(12).iterrows()
    ) or '<p class="empty">No exporter data.</p>'


def _data_quality(scored: pd.DataFrame) -> str:
    total = max(len(scored), 1)
    unknown_interfaces = float(scored["input_interface"].isin(["unknown", "0", "nan"]).mean())
    zero_duration = float(scored["mean_duration_ms"].eq(0).mean())
    if "inventory_matched" in scored.columns:
        inventory_match = float(scored["inventory_matched"].astype(bool).mean())
        inventory_text = f"{inventory_match:.1%} inventory matched"
    else:
        inventory_text = "inventory not supplied"
    items = (
        ("Exporters", f'{scored["exporter_id"].nunique():,}'),
        ("Unknown ingress", f"{unknown_interfaces:.1%}"),
        ("Zero mean duration", f"{zero_duration:.1%}"),
        ("Inventory", inventory_text),
        ("Scored windows", f"{total:,}"),
    )
    return "".join(
        f'<div class="quality-item"><span>{html.escape(label)}</span><strong>{html.escape(value)}</strong></div>'
        for label, value in items
    )


def _visual_summary(scored: pd.DataFrame) -> str:
    model = scored["model_alert"].astype(bool)
    rules = scored["rule_alert"].astype(bool)
    overlap = {
        "Model only": int((model & ~rules).sum()),
        "Both detectors": int((model & rules).sum()),
        "Rules only": int((~model & rules).sum()),
    }
    overlap_max = max(overlap.values(), default=0)
    overlap_rows = "".join(
        _bar_row(label, value, overlap_max, css_class)
        for (label, value), css_class in zip(
            overlap.items(), ("model", "both", "rules"), strict=True
        )
    )

    timeline = (
        scored.assign(window_start=pd.to_datetime(scored["window_start"], errors="coerce"))
        .dropna(subset=["window_start"])
        .groupby("window_start", as_index=False)
        .agg(candidates=("combined_alert", "sum"))
        .sort_values("window_start")
        .tail(24)
    )
    timeline_max = int(timeline["candidates"].max()) if not timeline.empty else 0
    timeline_rows = "".join(
        _bar_row(
            row["window_start"].strftime("%Y-%m-%d %H:%M"),
            int(row["candidates"]),
            timeline_max,
            "timeline",
        )
        for _, row in timeline.iterrows()
    )

    reasons: Counter[str] = Counter()
    for value in scored.loc[scored["rule_alert"] == 1, "rule_reasons"].fillna(""):
        reasons.update(reason.strip() for reason in str(value).split(",") if reason.strip())
    common_reasons = reasons.most_common(8)
    reason_max = common_reasons[0][1] if common_reasons else 0
    reason_rows = "".join(
        _bar_row(reason.replace("_", " ").title(), count, reason_max, "reason")
        for reason, count in common_reasons
    ) or '<p class="empty">No rule explanations in this period.</p>'

    return (
        '<div class="viz-grid">'
        '<section class="viz"><h3>Detector agreement</h3>'
        '<p>Agreement raises confidence; unique alerts show what each method contributes.</p>'
        f'{overlap_rows}</section>'
        '<section class="viz"><h3>Candidate windows over time</h3>'
        '<p>Combined candidates in the latest displayed five-minute windows.</p>'
        f'{timeline_rows}</section>'
        '<section class="viz"><h3>Most frequent rule explanations</h3>'
        '<p>Interpretable reasons attached by the adaptive baseline.</p>'
        f'{reason_rows}</section>'
        '<section class="viz span-2"><h3>Traffic volume and candidate activity</h3>'
        '<p>Reported bytes are shown independently from candidate-window markers.</p>'
        f'{_traffic_timeline(scored)}</section>'
        '<section class="viz"><h3>Protocol mix</h3>'
        '<p>Estimated from per-window protocol ratios weighted by flow count.</p>'
        f'{_protocol_mix(scored)}</section>'
        '<section class="viz"><h3>Top sources by represented bytes</h3>'
        '<p>Use pseudonymized reports when presenting operational data.</p>'
        f'{_top_talkers(scored)}</section>'
        '<section class="viz"><h3>Candidate rate by exporter</h3>'
        '<p>Useful once several switch exporters are retained by the collector.</p>'
        f'{_exporter_alerts(scored)}</section>'
        '<section class="viz"><h3>Data quality</h3>'
        '<p>Missing telemetry context limits attribution and interpretation.</p>'
        f'<div class="quality-grid">{_data_quality(scored)}</div></section></div>'
    )


def write_report(scored: pd.DataFrame, metrics: dict[str, Any], destination: str | Path) -> None:
    for column in ("site", "device_role", "interface_name", "criticality"):
        if column not in scored.columns:
            scored[column] = "unknown"
        scored[column] = scored[column].fillna("unknown").astype(str)
    severity_order = {"high": 0, "medium": 1, "low": 2}
    alerts = scored[scored["combined_alert"] == 1].copy()
    alerts["_severity_order"] = alerts["severity"].map(severity_order).fillna(3)
    alerts = alerts.sort_values(
        ["_severity_order", "rule_score", "model_score"], ascending=[True, False, False]
    ).head(100)
    switch_keys = [
        "exporter_id",
        "exporter_name",
        "observation_domain_id",
        "site",
        "device_role",
    ]
    switches = (
        scored.groupby(switch_keys, as_index=False)
        .agg(
            device_windows=("src_ip", "size"),
            combined_alerts=("combined_alert", "sum"),
            model_alerts=("model_alert", "sum"),
            rule_alerts=("rule_alert", "sum"),
        )
        .sort_values("combined_alerts", ascending=False)
    )
    if "label" in scored.columns:
        labelled = scored.groupby(switch_keys)["label"].sum()
        switches = switches.merge(
            labelled.rename("labelled_incidents"),
            on=switch_keys,
        )
    else:
        switches["labelled_incidents"] = None
    switch_rows = "".join(
        "<tr>"
        f'<td>{html.escape(str(row["exporter_name"]))}</td>'
        f'<td>{html.escape(str(row["exporter_id"]))}</td>'
        f'<td>{html.escape(str(row["observation_domain_id"]))}</td>'
        f'<td>{html.escape(str(row["site"]))}</td>'
        f'<td>{html.escape(str(row["device_role"]))}</td>'
        f'<td>{int(row["device_windows"])}</td>'
        f'<td>{int(row["model_alerts"])}</td>'
        f'<td>{int(row["rule_alerts"])}</td>'
        f'<td>{int(row["combined_alerts"])}</td>'
        f'<td>{"—" if pd.isna(row["labelled_incidents"]) else int(row["labelled_incidents"])}</td>'
        "</tr>"
        for _, row in switches.iterrows()
    )
    rows = []
    for _, row in alerts.iterrows():
        searchable = " ".join(
            str(row.get(column, ""))
            for column in (
                "window_start",
                "exporter_name",
                "exporter_id",
                "site",
                "interface_name",
                "src_ip",
                "rule_reasons",
                "severity",
            )
        ).lower()
        rows.append(
            f'<tr class="alert-row" data-severity="{html.escape(str(row["severity"]))}" '
            f'data-search="{html.escape(searchable)}">'
            f'<td>{html.escape(str(row["window_start"]))}</td>'
            f'<td>{html.escape(str(row["exporter_name"]))}</td>'
            f'<td>{html.escape(str(row["site"]))}</td>'
            f'<td>{html.escape(str(row["interface_name"]))}<small class="sub">ifIndex {html.escape(str(row["input_interface"]))}</small></td>'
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
    period_start = pd.to_datetime(scored["window_start"], errors="coerce").min()
    period_end = pd.to_datetime(scored["window_start"], errors="coerce").max()
    period = (
        f"{period_start.strftime('%Y-%m-%d %H:%M')} to {period_end.strftime('%Y-%m-%d %H:%M')}"
        if pd.notna(period_start) and pd.notna(period_end)
        else "unknown period"
    )
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    document = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NetGuard AI — Detection Report</title>
<style>
:root{{--ink:#132238;--muted:#65748a;--bg:#eef3f8;--panel:#fff;--blue:#397bf4;--red:#d44646;--amber:#d88416;--green:#16856a;--navy:#091a31}}
*{{box-sizing:border-box}}body{{margin:0;background:linear-gradient(180deg,#eaf1fa 0,#f5f7fa 420px);color:var(--ink);font:15px/1.5 Inter,ui-sans-serif,system-ui,sans-serif}}
header{{padding:44px max(5vw,24px) 76px;background:radial-gradient(circle at 75% -20%,#397bf488,transparent 40%),linear-gradient(135deg,#08192f,#123b66);color:white}}header h1{{font-size:38px;letter-spacing:-1.2px;margin:0}}header p{{color:#c6d5e8;max-width:800px;font-size:16px}}.eyebrow{{color:#84b4ff;text-transform:uppercase;letter-spacing:1.8px;font-size:12px;font-weight:800}}.header-meta{{display:flex;gap:10px;flex-wrap:wrap}}.header-meta span{{background:#ffffff12;border:1px solid #ffffff24;padding:5px 10px;border-radius:18px;color:#d9e5f4;font-size:12px}}
main{{padding:0 max(5vw,24px) 50px;margin-top:-42px}}main>h2{{margin-top:34px}}.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(205px,1fr));gap:14px;margin-bottom:26px}}
.card{{background:var(--panel);padding:20px;border-radius:16px;box-shadow:0 10px 30px #18365514;border:1px solid #fff}}.card.accent{{background:linear-gradient(150deg,#fff,#f1f7ff)}}.card h3{{margin:0 0 12px;font-size:12px;text-transform:uppercase;letter-spacing:.8px;color:var(--muted)}}.card strong{{display:block;font-size:25px;letter-spacing:-.5px}}.card span{{display:block;color:var(--muted);font-size:13px}}
.table-wrap{{overflow:auto;background:white;border-radius:12px;box-shadow:0 2px 10px #243b5a12}}table{{border-collapse:collapse;width:100%;min-width:900px}}th,td{{padding:11px 13px;border-bottom:1px solid #e6ebf1;text-align:left}}th{{font-size:12px;text-transform:uppercase;color:var(--muted)}}
.pill{{padding:3px 8px;border-radius:12px;font-size:12px;font-weight:700}}.high{{background:#fde3e3;color:var(--red)}}.medium{{background:#fff0d8;color:var(--amber)}}.low{{background:#e4efff;color:var(--blue)}}
.viz-grid{{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;margin:18px 0 30px}}.viz{{background:white;padding:20px;border-radius:16px;box-shadow:0 8px 28px #243b5a10;border:1px solid #eaf0f6}}.viz.span-2{{grid-column:span 2}}.viz h3{{margin:0;font-size:16px}}.viz p,.empty{{color:var(--muted);margin:4px 0 16px;font-size:13px}}.bar-row{{display:grid;grid-template-columns:minmax(105px,1fr) 3fr 64px;gap:9px;align-items:center;margin:10px 0;font-size:12px}}.bar-row.wide{{grid-template-columns:minmax(105px,1fr) 2fr 88px}}.bar-row>span{{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}}.bar-row strong{{text-align:right}}.bar-track{{height:10px;background:#edf1f6;border-radius:8px;overflow:hidden}}.bar{{display:block;height:100%;border-radius:8px;background:var(--blue)}}.bar.both{{background:var(--green)}}.bar.rules,.bar.reason{{background:var(--amber)}}.bar.timeline{{background:#516f9c}}.bar.talker{{background:linear-gradient(90deg,#397bf4,#7d5cf4)}}.bar.exporter{{background:linear-gradient(90deg,#16856a,#35b996)}}
.traffic-chart{{width:100%;height:auto;min-height:210px}}.axis{{stroke:#cad4e1;stroke-width:1}}.traffic-line{{fill:none;stroke:#397bf4;stroke-width:3;stroke-linejoin:round;stroke-linecap:round}}.candidate-points circle{{fill:#ef9f27;stroke:white;stroke-width:2}}.chart-label{{fill:#718096;font-size:11px}}.legend{{display:flex;gap:18px;color:var(--muted);font-size:12px}}.legend i{{display:inline-block;margin-right:6px;vertical-align:middle}}.legend-line{{width:20px;height:3px;background:#397bf4}}.legend-dot{{width:9px;height:9px;border-radius:50%;background:#ef9f27}}
.donut-wrap{{display:flex;align-items:center;gap:26px;justify-content:center;padding:10px}}.donut{{width:150px;height:150px;border-radius:50%;display:grid;place-items:center;position:relative}}.donut:after{{content:"";position:absolute;width:94px;height:94px;border-radius:50%;background:white}}.donut span{{z-index:1;text-align:center}}.donut strong,.donut small{{display:block}}.donut strong{{font-size:20px}}.donut small{{color:var(--muted)}}.donut-legend{{list-style:none;padding:0;margin:0;min-width:100px}}.donut-legend li{{display:flex;justify-content:space-between;gap:20px;padding:5px 0}}.donut-legend li:before{{content:"";width:8px;height:8px;border-radius:50%;margin-top:7px;background:#aab5c5}}.donut-legend .tcp:before{{background:#3878f2}}.donut-legend .udp:before{{background:#16a085}}.donut-legend .icmp:before{{background:#ef9f27}}.donut-legend li span{{flex:1}}.quality-grid{{display:grid;grid-template-columns:1fr 1fr;gap:9px}}.quality-item{{padding:12px;background:#f5f8fc;border-radius:10px}}.quality-item span,.quality-item strong{{display:block}}.quality-item span{{font-size:11px;text-transform:uppercase;color:var(--muted)}}
.toolbar{{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin:12px 0}}.toolbar input{{min-width:280px;flex:1;padding:10px 13px;border:1px solid #cfdae7;border-radius:10px;font:inherit}}.filter{{border:1px solid #cfdae7;background:white;padding:8px 12px;border-radius:18px;cursor:pointer}}.filter.active{{background:var(--navy);color:white;border-color:var(--navy)}}.sub{{display:block;color:var(--muted)}}
details{{margin-top:22px}}pre{{background:#10233f;color:#d7e2f2;padding:18px;border-radius:10px;overflow:auto}}
@media(max-width:980px){{.viz-grid{{grid-template-columns:1fr 1fr}}.viz.span-2{{grid-column:span 2}}}}@media(max-width:650px){{.viz-grid{{grid-template-columns:1fr}}.viz.span-2{{grid-column:span 1}}.donut-wrap{{flex-direction:column}}}}
</style></head><body>
<header><span class="eyebrow">Network behavior analytics</span><h1>NetGuard AI</h1><p>Explainable anomaly detection over flow metadata. Machine-learning alerts are reported alongside a conventional adaptive-rule baseline; alerts require operator investigation and are not proof of compromise.</p><div class="header-meta"><span>{html.escape(period)}</span><span>generated {generated}</span><span>offline self-contained report</span></div></header>
<main><div class="cards">{_metric_cards(metrics, scored)}</div>
<h2>Detection overview</h2>{_visual_summary(scored)}
<h2>Exporter / switch summary</h2><p>Each exporter and observation domain is analyzed independently.</p>
<div class="table-wrap"><table><thead><tr><th>Switch</th><th>Exporter</th><th>Domain</th><th>Site</th><th>Role</th><th>Device windows</th><th>ML alerts</th><th>Rule alerts</th><th>Combined</th><th>Labelled incidents</th></tr></thead><tbody>{switch_rows}</tbody></table></div>
<h2>Prioritized device windows</h2><p>{len(alerts)} alert windows shown from {len(scored)} evaluated windows.</p>
<div class="toolbar"><input id="alert-search" type="search" placeholder="Search source, switch, site, interface, or reason"><button class="filter active" data-filter="all">All</button><button class="filter" data-filter="high">High</button><button class="filter" data-filter="medium">Medium</button><button class="filter" data-filter="low">Low</button><span id="visible-count"></span></div>
<div class="table-wrap"><table><thead><tr><th>Window</th><th>Switch</th><th>Site</th><th>Ingress interface</th><th>Source</th><th>Severity</th><th>ML score</th><th>Rule ratio</th><th>Rule reason</th><th>Flows</th><th>Dst ports</th></tr></thead><tbody>{''.join(rows) or '<tr><td colspan="11">No alerts</td></tr>'}</tbody></table></div>
<details><summary>Evaluation JSON</summary><pre>{payload}</pre></details></main>
<script>(()=>{{const rows=[...document.querySelectorAll('.alert-row')],search=document.querySelector('#alert-search'),count=document.querySelector('#visible-count');let severity='all';function apply(){{const query=search.value.trim().toLowerCase();let visible=0;rows.forEach(row=>{{const show=(severity==='all'||row.dataset.severity===severity)&&(!query||row.dataset.search.includes(query));row.hidden=!show;if(show)visible++;}});count.textContent=visible+' shown';}}document.querySelectorAll('.filter').forEach(button=>button.addEventListener('click',()=>{{document.querySelectorAll('.filter').forEach(item=>item.classList.remove('active'));button.classList.add('active');severity=button.dataset.filter;apply();}}));search.addEventListener('input',apply);apply();}})();</script></body></html>"""
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(document, encoding="utf-8")
