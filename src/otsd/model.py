"""Core data model for OT segmentation drift detection.

The objects here mirror the three pillars of the method:

  - the *intent graph* (zones, conduits, assets) derived from a policy
    document, describing what is permitted to talk to what;
  - the *observed graph* (flows aggregated into edges) built from real
    network records;
  - the *enforcement model* (rules) used to prove whether a control
    actually sits on the path of a given flow.

Nothing here is tied to a specific vendor. Zones and security levels
follow the IEC 62443 zone-and-conduit model.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import ip_address, ip_network


@dataclass(frozen=True)
class Zone:
    """A grouping of assets with a common security requirement.

    ``level`` is the IEC 62443 target security level (SL-T), 0 through 4.
    Higher means more critical. It is used as a criticality weight in
    evidence scoring, not just a label.
    """

    id: str
    name: str
    level: int = 0
    networks: tuple = field(default_factory=tuple)
    description: str = ""


@dataclass(frozen=True)
class Service:
    """An allowed protocol/port on a conduit."""

    proto: str
    port: int
    name: str = ""


@dataclass(frozen=True)
class Conduit:
    """A permitted communication channel between two zones.

    A conduit is itself an IEC 62443 construct: the only sanctioned path
    between zones, carrying a defined set of services. Absence of a
    conduit between two zones means no cross-zone traffic is intended.
    """

    id: str
    src_zone: str
    dst_zone: str
    services: tuple
    bidirectional: bool = False
    description: str = ""

    def allows(self, src_zone: str, dst_zone: str, proto: str, port: int) -> bool:
        forward = self.src_zone == src_zone and self.dst_zone == dst_zone
        reverse = self.bidirectional and self.src_zone == dst_zone and self.dst_zone == src_zone
        if not (forward or reverse):
            return False
        for svc in self.services:
            if svc.proto == proto and svc.port == port:
                return True
        return False


@dataclass(frozen=True)
class EnforcementRule:
    """A control-plane rule (firewall/ACL) as written, not as intended.

    ``src`` and ``dst`` are CIDR strings or the literal ``any``. The rule
    set is evaluated first-match, which is how most firewalls behave, so
    an overly broad legacy permit can shadow a later deny.
    """

    id: str
    action: str  # "permit" or "deny"
    src: str
    dst: str
    proto: str  # "tcp", "udp", or "any"
    ports: tuple  # ints, or empty tuple meaning any
    description: str = ""

    def matches(self, src_ip: str, dst_ip: str, proto: str, port: int) -> bool:
        if not _ip_in(src_ip, self.src) or not _ip_in(dst_ip, self.dst):
            return False
        if self.proto != "any" and self.proto != proto:
            return False
        if self.ports and port not in self.ports:
            return False
        return True


@dataclass
class IntentGraph:
    """The sanctioned topology derived from the policy document."""

    zones: dict = field(default_factory=dict)
    conduits: list = field(default_factory=list)
    asset_networks: list = field(default_factory=list)  # (network, zone_id) pairs

    def zone_of(self, ip: str):
        """Return the Zone an IP belongs to, or None if outside all zones.

        Most specific (longest prefix) network wins, so a host carved out
        into a tighter subnet maps correctly.
        """
        best = None
        best_len = -1
        for net, zone_id in self.asset_networks:
            try:
                if ip_address(ip) in net and net.prefixlen > best_len:
                    best = self.zones.get(zone_id)
                    best_len = net.prefixlen
            except ValueError:
                return None
        return best

    def conduit_for(self, src_zone: str, dst_zone: str, proto: str, port: int):
        for c in self.conduits:
            if c.allows(src_zone, dst_zone, proto, port):
                return c
        return None


@dataclass
class Flow:
    """A single connection record as read from the observation source."""

    ts: float
    orig_h: str
    orig_p: int
    resp_h: str
    resp_p: int
    proto: str
    service: str = ""
    duration: float = 0.0
    orig_bytes: int = 0
    resp_bytes: int = 0
    conn_state: str = ""


# Zeek conn_state values that indicate a connection actually established.
ESTABLISHED_STATES = {"SF", "S1", "S2", "S3", "RSTR", "RSTO", "OTH"}
# States that indicate an attempt that did not establish.
FAILED_STATES = {"S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR"}


@dataclass
class ObservedEdge:
    """Flows aggregated by (orig_h, resp_h, proto, resp_p).

    Aggregation is what makes evidence weighting possible: one edge
    carries the count, volume, duration spread and success ratio of every
    connection that matched it.
    """

    orig_h: str
    resp_h: str
    proto: str
    resp_p: int
    service: str = ""
    conn_count: int = 0
    established_count: int = 0
    total_bytes: int = 0
    total_duration: float = 0.0
    distinct_orig_ports: set = field(default_factory=set)
    first_ts: float = 0.0
    last_ts: float = 0.0

    @property
    def established_ratio(self) -> float:
        if self.conn_count == 0:
            return 0.0
        return self.established_count / self.conn_count

    @property
    def span_seconds(self) -> float:
        return max(0.0, self.last_ts - self.first_ts)


@dataclass
class EnforcementProof:
    """The outcome of testing a flow against the control-plane rules.

    ``status`` is the heart of the enforcement-path pillar:
      - PROVEN            a permit rule backs a sanctioned conduit
      - UNENFORCED_CONDUIT a conduit exists but no rule enforces it
      - ENABLED_BY_RULE   unsanctioned traffic a permit rule allowed (misconfig)
      - UNENFORCED_PATH   established traffic seen despite a deny (control not in path)
      - ENFORCED_BLOCK    the attempt was blocked and failed to establish
    """

    status: str
    matched_rule: str = ""
    explanation: str = ""


@dataclass
class DriftFinding:
    edge: ObservedEdge
    src_zone_id: str
    dst_zone_id: str
    evidence_score: float
    severity: str
    signals: dict
    enforcement: EnforcementProof
    explanation: str


def _ip_in(ip: str, spec: str) -> bool:
    if spec == "any":
        return True
    try:
        return ip_address(ip) in ip_network(spec, strict=False)
    except ValueError:
        return False
