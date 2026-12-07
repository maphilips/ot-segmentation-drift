"""Build the intent graph from a policy document.

The policy is a structured document describing the IEC 62443 zones,
their security levels, the asset networks mapped into each zone, and the
conduits that sanction cross-zone communication. Deriving the intended
topology from this document, rather than from a flat allowlist, is the
"document-derived intent graph" pillar of the method: the same document
an operator maintains for audit becomes the machine-readable intent.
"""

from __future__ import annotations

from ipaddress import ip_network

import yaml

from .model import Conduit, IntentGraph, Service, Zone


def load_policy(path: str) -> IntentGraph:
    with open(path, "r", encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
    return build_intent(doc)


def build_intent(doc: dict) -> IntentGraph:
    zones: dict = {}
    asset_networks: list = []

    for z in doc.get("zones", []):
        nets = tuple(ip_network(n, strict=False) for n in z.get("networks", []))
        zone = Zone(
            id=z["id"],
            name=z.get("name", z["id"]),
            level=int(z.get("level", 0)),
            networks=nets,
            description=z.get("description", ""),
        )
        zones[zone.id] = zone
        for net in nets:
            asset_networks.append((net, zone.id))

    conduits: list = []
    for c in doc.get("conduits", []):
        services = tuple(
            Service(proto=s["proto"], port=int(s["port"]), name=s.get("name", ""))
            for s in c.get("services", [])
        )
        conduits.append(
            Conduit(
                id=c["id"],
                src_zone=c["src_zone"],
                dst_zone=c["dst_zone"],
                services=services,
                bidirectional=bool(c.get("bidirectional", False)),
                description=c.get("description", ""),
            )
        )

    return IntentGraph(zones=zones, conduits=conduits, asset_networks=asset_networks)
