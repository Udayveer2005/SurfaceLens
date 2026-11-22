"""
Executive HTML report generator for SurfaceLens.

Produces a self-contained, printable HTML report with:
- Executive summary (target, scan date, risk distribution)
- Risk breakdown with visual bars
- Findings table with risk badges, categories, and evidence
- Per-finding evidence detail
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from surfacelens.risk.models import RiskLevel


# CSS color palette
RISK_COLORS = {
    "critical": {"bg": "#DC2626", "text": "#FFF", "light": "#FEE2E2"},
    "high": {"bg": "#EA580C", "text": "#FFF", "light": "#FFEDD5"},
    "medium": {"bg": "#CA8A04", "text": "#FFF", "light": "#FEF9C3"},
    "low": {"bg": "#2563EB", "text": "#FFF", "light": "#DBEAFE"},
    "info": {"bg": "#6B7280", "text": "#FFF", "light": "#F3F4F6"},
}

CATEGORY_LABELS = {
    "shadow": "Shadow API",
    "legacy": "Legacy API",
    "drift": "Specification Drift",
    "aligned": "Aligned",
    "documented_not_observed": "Spec Gap",
    "unknown": "Unknown",
}


def _risk_badge_html(level: str, score: int | None = None) -> str:
    colors = RISK_COLORS.get(level, RISK_COLORS["info"])
    label = level.upper()
    score_text = f" ({score})" if score is not None else ""
    return (
        f'<span style="display:inline-block;padding:2px 8px;border-radius:4px;'
        f'font-size:11px;font-weight:700;letter-spacing:0.5px;'
        f'background:{colors["bg"]};color:{colors["text"]}">'
        f'{label}{score_text}</span>'
    )


def _category_badge_html(category: str) -> str:
    cat_colors = {
        "shadow": "#DC2626",
        "legacy": "#EA580C",
        "drift": "#CA8A04",
        "aligned": "#059669",
        "documented_not_observed": "#6B7280",
        "unknown": "#6B7280",
    }
    color = cat_colors.get(category, "#6B7280")
    label = CATEGORY_LABELS.get(category, category.replace("_", " ").title())
    return (
        f'<span style="display:inline-block;padding:2px 8px;border-radius:4px;'
        f'font-size:11px;font-weight:600;letter-spacing:0.3px;'
        f'background:{color}22;color:{color};border:1px solid {color}44">'
        f'{label}</span>'
    )


def _escape(text: str) -> str:
    return (text or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _risk_bar_html(label: str, count: int, total: int, color: str) -> str:
    pct = (count / total * 100) if total > 0 else 0
    return f"""
    <div style="display:flex;align-items:center;gap:10px;margin-bottom:6px">
      <span style="width:70px;font-size:12px;font-weight:600;color:{color};text-transform:uppercase">{label}</span>
      <div style="flex:1;height:20px;background:#F3F4F6;border-radius:4px;overflow:hidden">
        <div style="width:{pct:.1f}%;height:100%;background:{color};border-radius:4px;transition:width 0.3s"></div>
      </div>
      <span style="width:40px;text-align:right;font-size:13px;font-weight:700;color:#374151">{count}</span>
    </div>"""


def generate_html_report(
    scan: dict,
    findings: list[dict],
    summary: dict,
) -> str:
    """Generate a self-contained HTML report string.

    Args:
        scan: Scan metadata dict (from ScanResponse-like structure).
        findings: List of FindingResponse-like dicts.
        summary: Summary dict with by_category and by_risk breakdowns.

    Returns:
        A complete HTML document as a string.
    """
    target = _escape(scan.get("target_url", ""))
    scan_id = _escape(scan.get("scan_id", ""))
    status = scan.get("status", "unknown")
    if hasattr(status, "value"):
        status = status.value
    created = scan.get("created_at", "")
    if isinstance(created, datetime):
        created = created.strftime("%Y-%m-%d %H:%M:%S UTC")
    elif isinstance(created, str):
        created = created.replace("T", " ").split("+")[0].split(".")[0] + " UTC"
    completed = scan.get("completed_at", "")
    if isinstance(completed, datetime):
        completed = completed.strftime("%Y-%m-%d %H:%M:%S UTC")
    elif isinstance(completed, str) and completed:
        completed = completed.replace("T", " ").split("+")[0].split(".")[0] + " UTC"

    total = summary.get("total", len(findings))
    by_risk = summary.get("by_risk", {})
    by_category = summary.get("by_category", {})
    high_risk_count = summary.get("high_risk_count", 0)

    # Build risk distribution bars
    risk_bars = ""
    for level, color_key in [("critical", "#DC2626"), ("high", "#EA580C"), ("medium", "#CA8A04"), ("low", "#2563EB"), ("info", "#6B7280")]:
        count = by_risk.get(level, 0)
        risk_bars += _risk_bar_html(level, count, total, color_key)

    # Build category distribution bars
    cat_bars = ""
    cat_colors = {"shadow": "#DC2626", "legacy": "#EA580C", "drift": "#CA8A04", "aligned": "#059669", "documented_not_observed": "#6B7280"}
    for cat, color in cat_colors.items():
        count = by_category.get(cat, 0)
        label = CATEGORY_LABELS.get(cat, cat)
        cat_bars += _risk_bar_html(label, count, total, color)

    # Determine overall risk level
    if by_risk.get("critical", 0) > 0:
        overall_level = "critical"
    elif by_risk.get("high", 0) > 0:
        overall_level = "high"
    elif by_risk.get("medium", 0) > 0:
        overall_level = "medium"
    elif by_risk.get("low", 0) > 0:
        overall_level = "low"
    else:
        overall_level = "info"

    overall_badge = _risk_badge_html(overall_level)

    # Sort findings by risk score descending
    sorted_findings = sorted(
        findings,
        key=lambda f: (f.get("risk", {}) or {}).get("score", 0) if f.get("risk") else 0,
        reverse=True,
    )

    # Build findings table rows
    finding_rows = ""
    for i, f in enumerate(sorted_findings, 1):
        risk = f.get("risk") or {}
        risk_level = risk.get("level", "info")
        risk_score = risk.get("score", 0)
        category = f.get("category", "unknown")
        method = _escape(f.get("method", "GET"))
        path = _escape(f.get("path", ""))
        host = _escape(f.get("host", ""))
        status_codes = ", ".join(str(s) for s in (f.get("status_codes") or []))
        confidence = f.get("confidence", 0)
        confidence_pct = f"{confidence * 100:.0f}%" if confidence <= 1 else f"{confidence:.0f}%"
        sources = ", ".join(f.get("sources", []))
        documented = f.get("documented")
        doc_icon = "✅" if documented is True else ("❌" if documented is False else "—")

        finding_rows += f"""
        <tr style="border-bottom:1px solid #E5E7EB">
          <td style="padding:8px 10px;font-size:12px;color:#6B7280">{i}</td>
          <td style="padding:8px 10px">{_risk_badge_html(risk_level, risk_score)}</td>
          <td style="padding:8px 10px">{_category_badge_html(category)}</td>
          <td style="padding:8px 10px;font-family:'Courier New',monospace;font-size:12px;font-weight:600;color:#1F2937">
            <span style="color:#6366F1">{method}</span> {path}
          </td>
          <td style="padding:8px 10px;font-size:12px;color:#374151">{host}</td>
          <td style="padding:8px 10px;font-size:12px;color:#374151;text-align:center">{status_codes}</td>
          <td style="padding:8px 10px;font-size:12px;text-align:center">{doc_icon}</td>
          <td style="padding:8px 10px;font-size:12px;color:#374151;text-align:center">{confidence_pct}</td>
          <td style="padding:8px 10px;font-size:11px;color:#6B7280">{sources}</td>
        </tr>"""

    # Build evidence details
    evidence_details = ""
    for i, f in enumerate(sorted_findings, 1):
        risk = f.get("risk") or {}
        reasons = risk.get("reasons", [])
        evidence = f.get("evidence", [])
        if not reasons and not evidence:
            continue

        method = _escape(f.get("method", "GET"))
        path = _escape(f.get("path", ""))
        risk_level = risk.get("level", "info")
        risk_score = risk.get("score", 0)

        reasons_html = ""
        if reasons:
            reasons_items = "".join(f"<li style='margin-bottom:4px;font-size:12px;color:#374151'>{_escape(r)}</li>" for r in reasons)
            reasons_html = f"""
            <div style="margin-bottom:8px">
              <h4 style="font-size:12px;font-weight:600;color:#6B7280;margin:0 0 4px">Risk Factors</h4>
              <ul style="margin:0;padding-left:18px">{reasons_items}</ul>
            </div>"""

        evidence_html = ""
        if evidence:
            evidence_items = ""
            for ev in evidence:
                src = _escape(str(ev.get("source", "")))
                detail = _escape(str(ev.get("detail", "")))
                evidence_items += f"""
                <div style="padding:6px 10px;background:#F9FAFB;border-radius:4px;margin-bottom:4px;font-size:12px">
                  <span style="font-weight:600;color:#4F46E5">[{src}]</span>
                  <span style="color:#374151">{detail}</span>
                </div>"""
            evidence_html = f"""
            <div>
              <h4 style="font-size:12px;font-weight:600;color:#6B7280;margin:0 0 4px">Evidence</h4>
              {evidence_items}
            </div>"""

        evidence_details += f"""
        <div style="border:1px solid #E5E7EB;border-radius:8px;padding:12px 16px;margin-bottom:12px">
          <div style="display:flex;align-items:center;gap:8px;margin-bottom:8px">
            <span style="font-size:13px;font-weight:700;color:#1F2937">#{i}</span>
            {_risk_badge_html(risk_level, risk_score)}
            <span style="font-family:'Courier New',monospace;font-size:13px;font-weight:600;color:#1F2937">
              <span style="color:#6366F1">{method}</span> {path}
            </span>
          </div>
          {reasons_html}
          {evidence_html}
        </div>"""

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>SurfaceLens Report — {target}</title>
  <style>
    * {{ margin:0; padding:0; box-sizing:border-box; }}
    body {{ font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'Helvetica Neue',sans-serif; color:#1F2937; background:#FFF; line-height:1.6; }}
    .container {{ max-width:1100px; margin:0 auto; padding:30px 40px; }}
    h1 {{ font-size:24px; font-weight:800; color:#111827; }}
    h2 {{ font-size:18px; font-weight:700; color:#111827; margin:30px 0 14px; padding-bottom:8px; border-bottom:2px solid #E5E7EB; }}
    h3 {{ font-size:14px; font-weight:700; color:#374151; margin:16px 0 8px; }}
    table {{ width:100%; border-collapse:collapse; }}
    th {{ padding:10px; text-align:left; font-size:11px; font-weight:700; color:#6B7280; text-transform:uppercase; letter-spacing:0.5px; background:#F9FAFB; border-bottom:2px solid #E5E7EB; }}
    @media print {{
      body {{ font-size:11px; }}
      .container {{ padding:10px 20px; }}
      .no-print {{ display:none !important; }}
      table {{ page-break-inside:auto; }}
      tr {{ page-break-inside:avoid; }}
    }}
  </style>
</head>
<body>
<div class="container">

  <!-- Header -->
  <div style="display:flex;align-items:center;justify-content:space-between;padding-bottom:20px;border-bottom:3px solid #6366F1">
    <div>
      <h1>🔍 SurfaceLens Security Report</h1>
      <p style="font-size:13px;color:#6B7280;margin-top:4px">API Surface Discovery & Exposure Analysis</p>
    </div>
    <div style="text-align:right">
      <div style="font-size:12px;color:#6B7280">Overall Risk</div>
      <div style="margin-top:4px">{overall_badge}</div>
    </div>
  </div>

  <!-- Executive Summary -->
  <h2>Executive Summary</h2>
  <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:20px">
    <div style="background:#F9FAFB;border-radius:8px;padding:16px">
      <table>
        <tr><td style="padding:4px 8px;font-size:12px;color:#6B7280;width:120px">Target</td><td style="padding:4px 8px;font-size:13px;font-weight:600;color:#1F2937">{target}</td></tr>
        <tr><td style="padding:4px 8px;font-size:12px;color:#6B7280">Scan ID</td><td style="padding:4px 8px;font-size:12px;font-family:monospace;color:#374151">{scan_id[:8]}…</td></tr>
        <tr><td style="padding:4px 8px;font-size:12px;color:#6B7280">Status</td><td style="padding:4px 8px;font-size:12px;font-weight:600;color:#374151">{status.upper()}</td></tr>
        <tr><td style="padding:4px 8px;font-size:12px;color:#6B7280">Started</td><td style="padding:4px 8px;font-size:12px;color:#374151">{created}</td></tr>
        <tr><td style="padding:4px 8px;font-size:12px;color:#6B7280">Completed</td><td style="padding:4px 8px;font-size:12px;color:#374151">{completed or '—'}</td></tr>
      </table>
    </div>
    <div style="background:#F9FAFB;border-radius:8px;padding:16px">
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;text-align:center">
        <div>
          <div style="font-size:36px;font-weight:800;color:#111827">{total}</div>
          <div style="font-size:11px;color:#6B7280;text-transform:uppercase">Total Endpoints</div>
        </div>
        <div>
          <div style="font-size:36px;font-weight:800;color:#DC2626">{high_risk_count}</div>
          <div style="font-size:11px;color:#6B7280;text-transform:uppercase">High Risk+</div>
        </div>
        <div>
          <div style="font-size:36px;font-weight:800;color:#EA580C">{by_category.get('shadow', 0)}</div>
          <div style="font-size:11px;color:#6B7280;text-transform:uppercase">Shadow APIs</div>
        </div>
        <div>
          <div style="font-size:36px;font-weight:800;color:#CA8A04">{by_category.get('legacy', 0)}</div>
          <div style="font-size:11px;color:#6B7280;text-transform:uppercase">Legacy APIs</div>
        </div>
      </div>
    </div>
  </div>

  <!-- Risk Distribution -->
  <h2>Exposure Risk Distribution</h2>
  <div style="background:#F9FAFB;border-radius:8px;padding:16px;margin-bottom:20px">
    {risk_bars}
  </div>

  <!-- Category Distribution -->
  <h2>Endpoint Classification</h2>
  <div style="background:#F9FAFB;border-radius:8px;padding:16px;margin-bottom:20px">
    {cat_bars}
  </div>

  <!-- Findings Table -->
  <h2>All Findings ({total})</h2>
  <div style="overflow-x:auto">
    <table>
      <thead>
        <tr>
          <th style="width:40px">#</th>
          <th style="width:90px">Risk</th>
          <th style="width:120px">Category</th>
          <th>Endpoint</th>
          <th style="width:140px">Host</th>
          <th style="width:70px;text-align:center">Status</th>
          <th style="width:50px;text-align:center">Doc</th>
          <th style="width:70px;text-align:center">Conf.</th>
          <th style="width:140px">Sources</th>
        </tr>
      </thead>
      <tbody>
        {finding_rows}
      </tbody>
    </table>
  </div>

  <!-- Evidence Details -->
  <h2>Evidence & Risk Factor Details</h2>
  {evidence_details if evidence_details else '<p style="color:#6B7280;font-size:13px">No detailed evidence available.</p>'}

  <!-- Footer -->
  <div style="margin-top:40px;padding-top:16px;border-top:2px solid #E5E7EB;display:flex;justify-content:space-between;align-items:center">
    <div style="font-size:11px;color:#9CA3AF">
      Generated by <strong>SurfaceLens</strong> — API Surface Discovery & Exposure Analysis
    </div>
    <div style="font-size:11px;color:#9CA3AF">
      {generated_at}
    </div>
  </div>

</div>
</body>
</html>"""

    return html
