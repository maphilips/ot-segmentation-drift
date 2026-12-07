# Method

This reference implementation realises the method titled *System and
Method for Evidence-Weighted Detection of Operational-Technology
Segmentation Drift Using Document-Derived Intent Graphs and
Enforcement-Path Proofs*. The three named pillars map to code as
follows.

## 1. Document-derived intent graph

Source: `src/otsd/intent.py`, example `examples/policy.yaml`.

The intended topology is not a hand-maintained allowlist of IP pairs. It
is derived from a policy document that an operator already keeps for IEC
62443 compliance: zones (each with a target security level, SL-T, 0 to
4), the asset networks mapped into each zone, and the conduits that are
the only sanctioned cross-zone channels, each carrying a defined set of
services. The graph is the parsed form of that document. Any cross-zone
communication without a conduit is, by construction, outside intent.

## 2. Evidence-weighted detection

Source: `src/otsd/drift.py`.

A binary "crossed a boundary without a conduit" flag treats a single
rejected stray packet and a sustained high-volume channel identically.
This method instead computes a continuous evidence score per
unsanctioned edge from five normalised signals:

| signal | meaning | weight |
| --- | --- | --- |
| persistence | connection count and time span | 0.30 |
| volume | bytes transferred | 0.20 |
| breadth | distinct source ports (fan-out) | 0.15 |
| recurrence | repeated vs one-off | 0.15 |
| established | fraction of attempts that connected | 0.20 |

The weighted base is then scaled by the criticality of the destination
zone, mapped from its security level to a 0.5 to 1.0 multiplier, so the
same behaviour aimed at a higher-trust zone scores higher. An
established unsanctioned channel into the most critical zone is floored
at HIGH regardless of volume, because a working path into basic control
is serious on its own merits.

Weights, saturation points and thresholds are explicit constants in
`drift.py`. They are defensible defaults for demonstration, not a tuned
production detector; tuning them to a site is expected work.

## 3. Enforcement-path proofs

Source: `src/otsd/enforce.py`.

Finding drift is not enough; the method proves what the control plane
actually did by testing each flow against the firewall or ACL rule set
(first-match, as real devices behave) and combining the result with
whether the flow was observed to establish. The verdicts:

| status | condition | meaning |
| --- | --- | --- |
| PROVEN | sanctioned, permit rule matches | conduit is actually enforced |
| UNENFORCED_CONDUIT | sanctioned, no permit rule | a paper control |
| ENABLED_BY_RULE | unsanctioned, established, permit matches | a stale or over-broad rule created the drift |
| UNENFORCED_PATH | unsanctioned, established, no permit | traffic seen despite a deny; the control is not on the path |
| ENFORCED_BLOCK | unsanctioned, not established, denied | the control worked |

This is what turns a finding into something an auditor can act on: it
distinguishes a misconfigured rule from a missing enforcement point from
a control that is working as designed.

## Pipeline

`observe.py` reads records (Zeek `conn.log` natively, by parsing the
`#fields` header) and aggregates them into edges so the evidence signals
have something to measure. `cli.py` wires intent, observation and
enforcement together and renders a text or JSON report via `report.py`.
The observation layer is the only source-specific part; a reader that
yields `Flow` objects from another dataset drops into the same pipeline.
