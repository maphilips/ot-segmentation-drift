"""Render findings as a human-readable report or machine-readable JSON."""

from __future__ import annotations

import json

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def to_dict(findings: list, intent) -> dict:
    counts: dict = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return {
        "summary": {
            "zones": len(intent.zones),
            "conduits": len(intent.conduits),
            "drift_findings": len(findings),
            "by_severity": counts,
        },
        "findings": [
            {
                "severity": f.severity,
                "evidence_score": f.evidence_score,
                "src": {"host": f.edge.orig_h, "zone": f.src_zone_id},
                "dst": {"host": f.edge.resp_h, "zone": f.dst_zone_id},
                "service": f.edge.service or f"{f.edge.proto}/{f.edge.resp_p}",
                "proto": f.edge.proto,
                "port": f.edge.resp_p,
                "observed": {
                    "connections": f.edge.conn_count,
                    "established": f.edge.established_count,
                    "bytes": f.edge.total_bytes,
                    "span_seconds": round(f.edge.span_seconds, 1),
                },
                "signals": f.signals,
                "enforcement": {
                    "status": f.enforcement.status,
                    "matched_rule": f.enforcement.matched_rule,
                    "explanation": f.enforcement.explanation,
                },
                "explanation": f.explanation,
            }
            for f in findings
        ],
    }


def to_json(findings: list, intent) -> str:
    return json.dumps(to_dict(findings, intent), indent=2)


def to_text(findings: list, intent) -> str:
    lines = []
    lines.append("OT Segmentation Drift Report")
    lines.append("=" * 60)
    lines.append(
        f"zones: {len(intent.zones)}   conduits: {len(intent.conduits)}   "
        f"drift findings: {len(findings)}"
    )
    counts: dict = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    if counts:
        parts = [
            f"{sev}: {counts[sev]}"
            for sev in sorted(counts, key=lambda s: SEVERITY_ORDER.get(s, 9))
        ]
        lines.append("severity   " + "   ".join(parts))
    lines.append("")

    for i, f in enumerate(findings, 1):
        lines.append(
            f"[{i}] {f.severity}  score={f.evidence_score:.2f}  "
            f"enforcement={f.enforcement.status}"
        )
        lines.append(f"    {f.explanation}")
        lines.append(
            f"    observed: {f.edge.conn_count} conns "
            f"({f.edge.established_count} established), "
            f"{f.edge.total_bytes} bytes, span {f.edge.span_seconds:.0f}s"
        )
        sig = f.signals
        lines.append(
            "    signals: "
            f"persistence={sig['persistence']:.2f} "
            f"volume={sig['volume']:.2f} "
            f"breadth={sig['breadth']:.2f} "
            f"recurrence={sig['recurrence']:.2f} "
            f"established={sig['established']:.2f}"
        )
        lines.append(f"    enforcement: {f.enforcement.explanation} [{f.enforcement.matched_rule}]")
        lines.append("")

    return "\n".join(lines)
