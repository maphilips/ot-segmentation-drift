"""Evidence-weighted drift detection.

For every observed cross-zone edge that no conduit sanctions, this
computes a continuous evidence score from the aggregated signals and
maps it to a severity. The score is what separates this method from a
binary rule linter: a single rejected stray packet and a persistent,
high-volume channel into the control zone produce very different numbers
even though both are technically unsanctioned crossings.

Signals, each normalised to 0..1:
  persistence   how sustained the activity is (connection count + span)
  volume        bytes moved
  breadth       distinct source ports (fan-out / scanning behaviour)
  recurrence    repeated vs one-off
  established    fraction of attempts that actually connected

Base evidence is a weighted sum of those. It is then scaled by the
criticality of the destination zone (its IEC 62443 security level), so
the same behaviour aimed at a higher-trust zone scores higher. An
established, unsanctioned flow into the most critical zone is floored at
HIGH regardless of volume, because a working channel into the control
zone is serious on its own.

Weights and saturation points are deliberately explicit and tunable;
this is a reference implementation, not a tuned production detector.
"""

from __future__ import annotations

from .enforce import prove
from .model import DriftFinding, EnforcementProof, IntentGraph, ObservedEdge

# Saturation points: the value of a signal at which it is considered maxed.
CONN_SATURATION = 20.0
VOLUME_SATURATION = 1_000_000.0  # bytes
SPAN_SATURATION = 3600.0  # seconds
BREADTH_SATURATION = 10.0  # distinct source ports

WEIGHTS = {
    "persistence": 0.30,
    "volume": 0.20,
    "breadth": 0.15,
    "recurrence": 0.15,
    "established": 0.20,
}

SEVERITY_THRESHOLDS = [
    (0.75, "CRITICAL"),
    (0.50, "HIGH"),
    (0.30, "MEDIUM"),
    (0.0, "LOW"),
]


def _clamp(x: float) -> float:
    return max(0.0, min(1.0, x))


def signals_for(edge: ObservedEdge) -> dict:
    persistence = _clamp(
        0.6 * (edge.conn_count / CONN_SATURATION)
        + 0.4 * (edge.span_seconds / SPAN_SATURATION)
    )
    volume = _clamp(edge.total_bytes / VOLUME_SATURATION)
    breadth = _clamp(len(edge.distinct_orig_ports) / BREADTH_SATURATION)
    recurrence = 1.0 if edge.conn_count > 1 else 0.0
    established = edge.established_ratio
    return {
        "persistence": round(persistence, 4),
        "volume": round(volume, 4),
        "breadth": round(breadth, 4),
        "recurrence": round(recurrence, 4),
        "established": round(established, 4),
    }


def zone_weight(level: int) -> float:
    """Map an IEC 62443 security level (0..4) to a 0.5..1.0 multiplier."""
    return 0.5 + 0.5 * _clamp(level / 4.0)


def severity_for(score: float) -> str:
    for threshold, label in SEVERITY_THRESHOLDS:
        if score >= threshold:
            return label
    return "LOW"


def score_edge(edge: ObservedEdge, dst_level: int) -> tuple:
    sig = signals_for(edge)
    base = sum(WEIGHTS[k] * sig[k] for k in WEIGHTS)
    score = _clamp(base * zone_weight(dst_level))
    severity = severity_for(score)
    # Floor: a working channel into the most critical zone is at least HIGH.
    if dst_level >= 4 and edge.established_count > 0 and severity in ("LOW", "MEDIUM"):
        severity = "HIGH"
    return round(score, 4), severity, sig


def analyze(intent: IntentGraph, edges: list, rules: list) -> list:
    """Return DriftFinding objects for every unsanctioned cross-zone edge.

    Intra-zone traffic and sanctioned conduit traffic are not reported as
    drift. Sanctioned traffic is still enforcement-checked internally, but
    only unsanctioned crossings surface as findings in this pass.
    """
    findings = []
    for edge in edges:
        src_zone = intent.zone_of(edge.orig_h)
        dst_zone = intent.zone_of(edge.resp_h)
        src_id = src_zone.id if src_zone else "UNKNOWN"
        dst_id = dst_zone.id if dst_zone else "UNKNOWN"

        # Same known zone: not a cross-zone concern.
        if src_zone and dst_zone and src_id == dst_id:
            continue

        sanctioned = False
        if src_zone and dst_zone:
            conduit = intent.conduit_for(src_id, dst_id, edge.proto, edge.resp_p)
            sanctioned = conduit is not None

        if sanctioned:
            continue  # conforming cross-zone traffic is not drift

        dst_level = dst_zone.level if dst_zone else 0
        established = edge.established_count > 0
        proof = prove(
            rules,
            edge.orig_h,
            edge.resp_h,
            edge.proto,
            edge.resp_p,
            established=established,
            sanctioned=False,
        )

        # Egress to an undefined (external) zone is scored against the
        # criticality of where it originates, since the risk is data
        # leaving a controlled zone.
        if dst_zone is None and src_zone is not None:
            dst_level = src_zone.level

        score, severity, sig = score_edge(edge, dst_level)
        explanation = _explain(edge, src_id, dst_id, dst_zone is None)
        findings.append(
            DriftFinding(
                edge=edge,
                src_zone_id=src_id,
                dst_zone_id=dst_id,
                evidence_score=score,
                severity=severity,
                signals=sig,
                enforcement=proof,
                explanation=explanation,
            )
        )

    findings.sort(key=lambda f: f.evidence_score, reverse=True)
    return findings


def _explain(edge: ObservedEdge, src_id: str, dst_id: str, egress: bool) -> str:
    svc = edge.service or f"{edge.proto}/{edge.resp_p}"
    if egress:
        return (
            f"{edge.orig_h} in zone {src_id} reached external host {edge.resp_h} "
            f"on {svc}; no conduit sanctions egress from this zone"
        )
    return (
        f"{edge.orig_h} ({src_id}) to {edge.resp_h} ({dst_id}) on {svc}: "
        f"no conduit sanctions this zone crossing"
    )
