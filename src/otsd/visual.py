"""Standalone HTML visual report.

Renders the analysis as a self-contained HTML document: an IEC 62443
zone-and-conduit topology with the sanctioned conduits and the detected
drift edges drawn on it, an evidence-score chart, and the findings table
with enforcement verdicts.

No third-party libraries. The SVG and CSS are generated here, so the
report opens in any browser and prints cleanly to PDF.
"""

from __future__ import annotations

import html

NAVY = "#1A2E44"
STEEL = "#2D6A9F"
COBALT = "#1F4E79"
ICE = "#E8F0F7"
STRIPE = "#F5F8FB"
RULE = "#CCCCCC"

SEV_COLOR = {
    "CRITICAL": "#9B2226",
    "HIGH": "#C2680A",
    "MEDIUM": "#A08A2C",
    "LOW": "#4F6B7A",
}
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _e(value) -> str:
    return html.escape(str(value))


def _zone_rows(intent, findings):
    """Ordered zone boxes, plus an External row when drift leaves the map."""
    zones = sorted(intent.zones.values(), key=lambda z: z.level)
    rows = [(z.id, f"{z.name}", f"SL{z.level}", z.description or "") for z in zones]
    if any(f.src_zone_id == "UNKNOWN" or f.dst_zone_id == "UNKNOWN" for f in findings):
        rows.append(("UNKNOWN", "External / unmapped", "--", "outside all defined zones"))
    return rows


def _topology_svg(intent, findings) -> str:
    rows = _zone_rows(intent, findings)
    if not rows:
        return ""
    n = len(rows)
    box_x, box_w, box_h, gap = 250, 440, 62, 54
    top = 48
    width = 980
    height = top + (n - 1) * (box_h + gap) + box_h + 26
    index = {rid: i for i, (rid, _, _, _) in enumerate(rows)}

    def cy(i):
        return top + i * (box_h + gap) + box_h / 2

    parts = [
        f'<svg viewBox="0 0 {width} {height}" width="100%" '
        f'xmlns="http://www.w3.org/2000/svg" font-family="Segoe UI, Arial, sans-serif">',
        '<defs>',
        f'<marker id="aS" markerWidth="9" markerHeight="9" refX="8" refY="3" orient="auto">'
        f'<path d="M0,0 L0,6 L8,3 z" fill="{STEEL}"/></marker>',
    ]
    for sev, col in SEV_COLOR.items():
        parts.append(
            f'<marker id="a{sev}" markerWidth="9" markerHeight="9" refX="8" refY="3" '
            f'orient="auto"><path d="M0,0 L0,6 L8,3 z" fill="{col}"/></marker>'
        )
    parts.append('</defs>')
    parts.append(
        f'<text x="20" y="26" font-size="13" fill="{COBALT}" font-weight="600">'
        f'Sanctioned conduits</text>'
    )
    parts.append(
        f'<text x="{width - 20}" y="26" font-size="13" fill="{SEV_COLOR["CRITICAL"]}" '
        f'font-weight="600" text-anchor="end">Detected drift</text>'
    )

    # zone boxes
    for i, (rid, name, sl, desc) in enumerate(rows):
        y = top + i * (box_h + gap)
        fill = "#FFFFFF" if rid != "UNKNOWN" else STRIPE
        dash = ' stroke-dasharray="6 4"' if rid == "UNKNOWN" else ""
        parts.append(
            f'<rect x="{box_x}" y="{y}" width="{box_w}" height="{box_h}" rx="6" '
            f'fill="{fill}" stroke="{NAVY}" stroke-width="1.5"{dash}/>'
        )
        parts.append(
            f'<text x="{box_x + 16}" y="{y + 26}" font-size="15" fill="{NAVY}" '
            f'font-weight="600">{_e(name)}</text>'
        )
        parts.append(
            f'<text x="{box_x + 16}" y="{y + 46}" font-size="11.5" fill="#5A6B7B">'
            f'{_e(desc)}</text>'
        )
        parts.append(
            f'<rect x="{box_x + box_w - 52}" y="{y + 12}" width="40" height="20" rx="3" '
            f'fill="{ICE}" stroke="{RULE}"/>'
        )
        parts.append(
            f'<text x="{box_x + box_w - 32}" y="{y + 26}" font-size="11" fill="{COBALT}" '
            f'text-anchor="middle" font-weight="600">{_e(sl)}</text>'
        )

    labels = []

    # sanctioned conduits on the left
    for k, c in enumerate(intent.conduits):
        if c.src_zone not in index or c.dst_zone not in index:
            continue
        y1, y2 = cy(index[c.src_zone]), cy(index[c.dst_zone])
        rail = box_x - 40 - (k % 3) * 26
        svc = ", ".join(s.name or f"{s.proto}/{s.port}" for s in c.services)
        arrows = "both" if c.bidirectional else "one"
        parts.append(
            f'<path d="M{box_x},{y1} L{rail},{y1} L{rail},{y2} L{box_x},{y2}" '
            f'fill="none" stroke="{STEEL}" stroke-width="1.8" marker-end="url(#aS)"/>'
        )
        if arrows == "both":
            parts.append(
                f'<path d="M{rail},{y1} L{box_x},{y1}" fill="none" stroke="{STEEL}" '
                f'stroke-width="1.8" marker-end="url(#aS)"/>'
            )
        labels.append(
            f'<text x="{rail - 6}" y="{(y1 + y2) / 2 - 4}" font-size="11" fill="{STEEL}" '
            f'text-anchor="end" paint-order="stroke" stroke="#FFFFFF" stroke-width="3.5" stroke-linejoin="round">{_e(c.id)} {_e(svc)}</text>'
        )

    # drift edges on the right
    right = box_x + box_w
    for k, f in enumerate(findings):
        if f.src_zone_id not in index or f.dst_zone_id not in index:
            continue
        y1, y2 = cy(index[f.src_zone_id]), cy(index[f.dst_zone_id])
        rail = right + 40 + (k % 4) * 30
        col = SEV_COLOR.get(f.severity, SEV_COLOR["LOW"])
        svc = f.edge.service or f"{f.edge.proto}/{f.edge.resp_p}"
        parts.append(
            f'<path d="M{right},{y1} L{rail},{y1} L{rail},{y2} L{right},{y2}" '
            f'fill="none" stroke="{col}" stroke-width="2" stroke-dasharray="7 4" '
            f'marker-end="url(#a{f.severity})"/>'
        )
        labels.append(
            f'<text x="{rail + 6}" y="{(y1 + y2) / 2 - 4}" font-size="11" fill="{col}" '
            f'font-weight="600" paint-order="stroke" stroke="#FFFFFF" stroke-width="3.5" stroke-linejoin="round">{_e(svc)} {_e(f.severity)} {f.evidence_score:.2f}</text>'
        )

    parts.extend(labels)
    parts.append('</svg>')
    return "".join(parts)


def _score_chart_svg(findings) -> str:
    if not findings:
        return ""
    row_h, pad_top, label_w, bar_max = 30, 26, 330, 440
    height = pad_top + len(findings) * row_h + 14
    width = label_w + bar_max + 90
    parts = [
        f'<svg viewBox="0 0 {width} {height}" width="100%" '
        f'xmlns="http://www.w3.org/2000/svg" font-family="Segoe UI, Arial, sans-serif">',
        f'<text x="0" y="14" font-size="12" fill="#5A6B7B">Evidence score, 0 to 1. '
        f'Higher means stronger evidence that the crossing is a real channel.</text>',
    ]
    for i, f in enumerate(findings):
        y = pad_top + i * row_h
        col = SEV_COLOR.get(f.severity, SEV_COLOR["LOW"])
        svc = f.edge.service or f"{f.edge.proto}/{f.edge.resp_p}"
        label = f"{f.edge.orig_h} to {f.edge.resp_h} ({svc})"
        parts.append(
            f'<text x="0" y="{y + 15}" font-size="11.5" fill="{NAVY}">{_e(label)}</text>'
        )
        parts.append(
            f'<rect x="{label_w}" y="{y + 3}" width="{bar_max}" height="16" rx="2" '
            f'fill="{STRIPE}" stroke="{RULE}" stroke-width="0.6"/>'
        )
        parts.append(
            f'<rect x="{label_w}" y="{y + 3}" width="{max(2, bar_max * f.evidence_score):.0f}" '
            f'height="16" rx="2" fill="{col}"/>'
        )
        parts.append(
            f'<text x="{label_w + bar_max + 8}" y="{y + 15}" font-size="11.5" '
            f'fill="{col}" font-weight="600">{f.evidence_score:.2f} {_e(f.severity)}</text>'
        )
    parts.append('</svg>')
    return "".join(parts)


def _findings_table(findings) -> str:
    if not findings:
        return "<p>No segmentation drift detected.</p>"
    head = (
        "<tr>"
        "<th>Severity</th><th>Score</th><th>Source</th><th>Destination</th>"
        "<th>Service</th><th>Observed</th><th>Enforcement verdict</th><th>Rule</th>"
        "</tr>"
    )
    body = []
    for i, f in enumerate(findings):
        col = SEV_COLOR.get(f.severity, SEV_COLOR["LOW"])
        svc = f.edge.service or f"{f.edge.proto}/{f.edge.resp_p}"
        obs = (
            f"{f.edge.conn_count} conns, {f.edge.established_count} established, "
            f"{f.edge.total_bytes:,} bytes"
        )
        bg = f' style="background:{STRIPE}"' if i % 2 else ""
        body.append(
            f"<tr{bg}>"
            f'<td><span class="sev" style="background:{col}">{_e(f.severity)}</span></td>'
            f"<td>{f.evidence_score:.2f}</td>"
            f"<td>{_e(f.edge.orig_h)}<br><span class='z'>{_e(f.src_zone_id)}</span></td>"
            f"<td>{_e(f.edge.resp_h)}<br><span class='z'>{_e(f.dst_zone_id)}</span></td>"
            f"<td>{_e(svc)}</td>"
            f"<td>{_e(obs)}</td>"
            f"<td><b>{_e(f.enforcement.status)}</b><br>"
            f"<span class='z'>{_e(f.enforcement.explanation)}</span></td>"
            f"<td>{_e(f.enforcement.matched_rule)}</td>"
            "</tr>"
        )
    return f"<table>{head}{''.join(body)}</table>"


def build_html(findings, intent, meta: dict) -> str:
    counts: dict = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    tiles = "".join(
        f'<div class="tile"><div class="n">{v}</div><div class="l">{_e(k)}</div></div>'
        for k, v in sorted(counts.items(), key=lambda kv: SEV_ORDER.get(kv[0], 9))
    )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>OT Segmentation Drift Report</title>
<style>
 body {{ font-family: "Segoe UI", Arial, sans-serif; color:{NAVY}; margin:0;
        padding:34px 40px; background:#FFFFFF; }}
 h1 {{ color:{NAVY}; font-size:23px; margin:0 0 4px 0; }}
 h2 {{ color:{STEEL}; font-size:16px; margin:30px 0 10px 0;
       border-bottom:1px solid {RULE}; padding-bottom:5px; }}
 .sub {{ color:#5A6B7B; font-size:12.5px; margin:0 0 4px 0; }}
 .meta {{ background:{ICE}; border:1px solid {RULE}; border-radius:4px;
          padding:10px 14px; font-size:12px; margin:16px 0 4px 0; }}
 .meta b {{ color:{COBALT}; }}
 .tiles {{ display:flex; gap:10px; margin:14px 0 4px 0; flex-wrap:wrap; }}
 .tile {{ border:1px solid {RULE}; border-radius:4px; padding:8px 16px;
          background:{STRIPE}; min-width:74px; text-align:center; }}
 .tile .n {{ font-size:21px; font-weight:700; color:{NAVY}; }}
 .tile .l {{ font-size:10.5px; color:#5A6B7B; letter-spacing:.4px; }}
 table {{ border-collapse:collapse; width:100%; font-size:11.5px; margin-top:6px; }}
 th {{ background:{ICE}; color:{COBALT}; text-align:left; font-weight:600;
       padding:7px 9px; border:1px solid {RULE}; }}
 td {{ padding:7px 9px; border:1px solid {RULE}; vertical-align:top; }}
 .z {{ color:#5A6B7B; font-size:10.5px; }}
 .sev {{ color:#fff; padding:2px 7px; border-radius:3px; font-size:10.5px;
         font-weight:700; letter-spacing:.3px; }}
 .note {{ background:{ICE}; border-left:3px solid {STEEL}; padding:10px 14px;
          font-size:12px; margin:14px 0; }}
 footer {{ margin-top:34px; border-top:1px solid {RULE}; padding-top:12px;
           font-size:11px; color:#5A6B7B; }}
 @media print {{ body {{ padding:0; }} h2 {{ page-break-after:avoid; }}
                 table {{ page-break-inside:auto; }} tr {{ page-break-inside:avoid; }} }}
</style></head><body>

<h1>OT Segmentation Drift Report</h1>
<p class="sub">Evidence-weighted detection using a document-derived IEC 62443 intent
graph and enforcement-path proofs.</p>

<div class="meta">
<b>Method priority date:</b> 31 August 2026 (US provisional 64/144,746)<br>
<b>Policy document:</b> {_e(meta.get('policy',''))} &nbsp;
<b>Enforcement rules:</b> {_e(meta.get('enforcement',''))} &nbsp;
<b>Observations:</b> {_e(meta.get('conn',''))}<br>
<b>Zones:</b> {len(intent.zones)} &nbsp; <b>Conduits:</b> {len(intent.conduits)} &nbsp;
<b>Drift findings:</b> {len(findings)}
</div>

<div class="tiles">{tiles}</div>

<h2>Zone and conduit topology</h2>
<p class="sub">Solid lines on the left are conduits the policy document sanctions.
Dashed lines on the right are observed traffic that crosses a zone boundary with no
conduit permitting it.</p>
{_topology_svg(intent, findings)}

<h2>Evidence weighting</h2>
{_score_chart_svg(findings)}

<div class="note">Evidence score combines persistence, volume, breadth, recurrence and
connection success, scaled by the criticality of the destination zone. This is what
separates a single blocked stray packet from a sustained channel into the control zone,
rather than flagging both identically.</div>

<h2>Findings and enforcement-path proofs</h2>
{_findings_table(findings)}

<div class="note"><b>Reading the enforcement verdicts.</b>
PROVEN, a sanctioned conduit is backed by a permit rule.
UNENFORCED_CONDUIT, the conduit is in policy but no rule enforces it.
ENABLED_BY_RULE, unsanctioned traffic that an over-broad or stale permit rule allowed.
UNENFORCED_PATH, traffic established despite a deny, so the enforcement point is not on
the path. ENFORCED_BLOCK, the attempt failed and the control is working.</div>

<footer>
Patent pending. The method is the subject of US provisional patent application
64/144,746, filed 31 August 2026, sole inventor Mayokun Adegbite.
Copyright (c) 2026 Mayokun Adegbite. Licensed under the PolyForm Noncommercial
License 1.0.0; commercial use requires a separate license.<br>
Generated by otsd, a reference implementation of that method. Analysis run on the
input files named above.
</footer>
</body></html>"""


def to_html(findings, intent, meta=None) -> str:
    meta = dict(meta or {})
    return build_html(findings, intent, meta)
