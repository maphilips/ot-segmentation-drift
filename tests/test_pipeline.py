"""End-to-end and unit tests for the drift checker."""

from __future__ import annotations

import os

from otsd.drift import analyze, score_edge, severity_for, signals_for
from otsd.enforce import load_rules, prove
from otsd.intent import load_policy
from otsd.model import ObservedEdge
from otsd.observe import observed_edges

EX = os.path.join(os.path.dirname(__file__), "..", "examples")


def _load():
    intent = load_policy(os.path.join(EX, "policy.yaml"))
    rules = load_rules(os.path.join(EX, "enforcement.yaml"))
    edges = observed_edges(os.path.join(EX, "conn.log"))
    return intent, rules, edges


def test_zone_mapping_longest_prefix():
    intent, _, _ = _load()
    assert intent.zone_of("10.40.0.11").id == "control"
    assert intent.zone_of("10.10.5.20").id == "enterprise"
    assert intent.zone_of("8.8.8.8") is None


def test_sanctioned_traffic_is_not_drift():
    intent, rules, edges = _load()
    findings = analyze(intent, edges, rules)
    pairs = {(f.edge.orig_h, f.edge.resp_h) for f in findings}
    # Operations -> Control Modbus is a sanctioned conduit (C3).
    assert ("10.30.0.11", "10.40.0.10") not in pairs
    # Intra-zone DNS inside enterprise is ignored.
    assert ("10.10.5.20", "10.10.1.10") not in pairs


def test_four_drift_findings_present():
    intent, rules, edges = _load()
    findings = analyze(intent, edges, rules)
    pairs = {(f.edge.orig_h, f.edge.resp_h): f for f in findings}
    assert ("10.10.5.21", "10.40.0.11") in pairs  # D1
    assert ("10.20.0.11", "10.40.0.12") in pairs  # D2
    assert ("10.30.0.12", "185.23.44.10") in pairs  # D3
    assert ("10.10.5.20", "10.30.0.10") in pairs  # D4


def test_severity_ordering_matches_intent():
    intent, rules, edges = _load()
    f = {(x.edge.orig_h, x.edge.resp_h): x for x in analyze(intent, edges, rules)}
    d1 = f[("10.10.5.21", "10.40.0.11")]
    d4 = f[("10.10.5.20", "10.30.0.10")]
    assert d1.severity == "CRITICAL"
    assert d4.severity == "LOW"
    assert d1.evidence_score > d4.evidence_score


def test_enforcement_verdicts():
    intent, rules, edges = _load()
    f = {(x.edge.orig_h, x.edge.resp_h): x for x in analyze(intent, edges, rules)}
    # D1 is permitted by the stale broad rule R90.
    assert f[("10.10.5.21", "10.40.0.11")].enforcement.status == "ENABLED_BY_RULE"
    assert f[("10.10.5.21", "10.40.0.11")].enforcement.matched_rule == "R90"
    # D2 established despite default deny: the control is not on the path.
    assert f[("10.20.0.11", "10.40.0.12")].enforcement.status == "UNENFORCED_PATH"
    # D4 was rejected and is denied: the control worked.
    assert f[("10.10.5.20", "10.30.0.10")].enforcement.status == "ENFORCED_BLOCK"


def test_evidence_weighting_separates_stray_from_channel():
    # Same unsanctioned crossing, very different evidence.
    stray = ObservedEdge("a", "b", "tcp", 502, conn_count=1, established_count=0)
    channel = ObservedEdge(
        "a", "b", "tcp", 502, conn_count=25, established_count=25,
        total_bytes=2_000_000, total_duration=1800, first_ts=0, last_ts=3400,
        distinct_orig_ports=set(range(40000, 40025)),
    )
    stray_score, stray_sev, _ = score_edge(stray, dst_level=4)
    chan_score, chan_sev, _ = score_edge(channel, dst_level=4)
    assert chan_score > stray_score
    assert chan_sev == "CRITICAL"


def test_control_zone_floor():
    # An established channel into the control zone is never below HIGH,
    # even when raw signals are modest.
    edge = ObservedEdge("a", "b", "tcp", 502, conn_count=2, established_count=1)
    _, sev, _ = score_edge(edge, dst_level=4)
    assert sev in ("HIGH", "CRITICAL")


def test_prove_unenforced_conduit():
    # A sanctioned conduit with no backing permit rule is a paper control.
    proof = prove([], "10.30.0.11", "10.40.0.10", "tcp", 502,
                  established=True, sanctioned=True)
    assert proof.status == "UNENFORCED_CONDUIT"
