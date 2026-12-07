"""Enforcement model and path proofs.

Two jobs:

  1. Load the control-plane rule set (firewall / ACL) from a document.
  2. Given a flow and whether it was observed to establish, decide what
     the control plane actually did, and express that as an
     EnforcementProof.

The distinction the proof draws is the point of the whole pillar. A
sanctioned conduit is only real if a rule enforces it. Unsanctioned
traffic is far worse if a rule permitted it or if it was seen despite a
deny, because that means the enforcement point is misconfigured or is
not on the path at all.
"""

from __future__ import annotations

import yaml

from .model import EnforcementProof, EnforcementRule


def load_rules(path: str) -> list:
    with open(path, "r", encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
    return build_rules(doc)


def build_rules(doc: dict) -> list:
    rules = []
    for r in doc.get("rules", []):
        ports = tuple(int(p) for p in r.get("ports", []))
        rules.append(
            EnforcementRule(
                id=r["id"],
                action=r["action"],
                src=r.get("src", "any"),
                dst=r.get("dst", "any"),
                proto=r.get("proto", "any"),
                ports=ports,
                description=r.get("description", ""),
            )
        )
    return rules


def first_match(rules: list, src_ip: str, dst_ip: str, proto: str, port: int):
    """First-match evaluation, mirroring real firewall behaviour."""
    for rule in rules:
        if rule.matches(src_ip, dst_ip, proto, port):
            return rule
    return None


def prove(
    rules: list,
    src_ip: str,
    dst_ip: str,
    proto: str,
    port: int,
    established: bool,
    sanctioned: bool,
) -> EnforcementProof:
    """Return the enforcement proof for a single flow.

    ``sanctioned`` says whether the intent graph has a conduit for this
    flow. ``established`` says whether the flow was actually observed to
    connect. The combination is what yields a meaningful verdict.
    """
    rule = first_match(rules, src_ip, dst_ip, proto, port)
    permitted = rule is not None and rule.action == "permit"
    rid = rule.id if rule else "default-deny"

    if sanctioned:
        if permitted:
            return EnforcementProof(
                status="PROVEN",
                matched_rule=rid,
                explanation=f"sanctioned conduit enforced by permit rule {rid}",
            )
        return EnforcementProof(
            status="UNENFORCED_CONDUIT",
            matched_rule=rid,
            explanation=(
                f"conduit is defined in policy but no permit rule enforces it "
                f"(first match: {rid}); the control is a paper control"
            ),
        )

    # Unsanctioned traffic from here down.
    if established and permitted:
        return EnforcementProof(
            status="ENABLED_BY_RULE",
            matched_rule=rid,
            explanation=(
                f"no conduit sanctions this, yet permit rule {rid} allows it; "
                f"the drift is created by an over-broad or stale rule"
            ),
        )
    if established and not permitted:
        return EnforcementProof(
            status="UNENFORCED_PATH",
            matched_rule=rid,
            explanation=(
                f"traffic established despite {rid} denying it; the enforcement "
                f"point is not on the path (flat segment or bypass)"
            ),
        )
    if not established and not permitted:
        return EnforcementProof(
            status="ENFORCED_BLOCK",
            matched_rule=rid,
            explanation=f"attempt did not establish and {rid} denies it; control is working",
        )
    return EnforcementProof(
        status="ENABLED_BY_RULE",
        matched_rule=rid,
        explanation=(
            f"permit rule {rid} would allow this unsanctioned flow; "
            f"attempt did not establish but the path is open"
        ),
    )
