# OT Segmentation Drift Checker

Evidence-weighted detection of operational-technology segmentation
drift, using a document-derived IEC 62443 intent graph and
enforcement-path proofs.

Most tools that check network segmentation answer a yes/no question: did
traffic cross a boundary it should not have. That is necessary but not
sufficient in an OT environment, where the real questions are *how
serious is this crossing* and *why did the control plane allow it*. This
tool answers all three. It derives the intended zone-and-conduit
topology from a policy document, scores each unsanctioned flow on a
continuous evidence scale rather than a flag, and proves what the
firewall actually did on the path of that flow.

It is a reference implementation of the method in US provisional patent
application 64/144,746, *System and Method for Evidence-Weighted
Detection of Operational-Technology Segmentation Drift Using
Document-Derived Intent Graphs and Enforcement-Path Proofs*. See
[`docs/METHOD.md`](docs/METHOD.md) for how the code maps to the method.

> Patent pending. Copyright (c) 2026 Mayokun Adegbite. The method is
> the subject of US provisional patent application 64/144,746 (filed
> 31 August 2026). Licensed for noncommercial use only (see `LICENSE`
> and `NOTICE`); commercial use requires a separate license from the
> author.

## How it works

Three pillars, described in full in [`docs/METHOD.md`](docs/METHOD.md):

1. **Document-derived intent graph.** Zones (with IEC 62443 security
   levels), asset networks, and the conduits that sanction cross-zone
   traffic are parsed from a policy document, not a flat allowlist.
2. **Evidence-weighted detection.** Each unsanctioned crossing is scored
   from persistence, volume, breadth, recurrence and connection success,
   then scaled by the criticality of the destination zone. A stray
   blocked packet and a sustained channel into the control zone get very
   different scores.
3. **Enforcement-path proofs.** Each flow is tested against the firewall
   rule set and combined with whether it established, to classify the
   control-plane reality: a stale rule enabling the drift, a deny that
   was bypassed because the control is not on the path, a paper conduit
   with no backing rule, or a control working as designed.

## Quickstart

```bash
pip install -e .
# or: pip install pyyaml  and run with PYTHONPATH=src

# regenerate the synthetic sample (optional, it is already in examples/)
python examples/make_sample.py

otsd --policy examples/policy.yaml \
     --enforcement examples/enforcement.yaml \
     --conn examples/conn.log
```

JSON output for pipelines, and a CI-style gate:

```bash
otsd --policy examples/policy.yaml --enforcement examples/enforcement.yaml \
     --conn examples/conn.log --format json --out report.json

otsd ... --fail-on HIGH   # exit code 2 if any HIGH or CRITICAL finding
```

A visual report you can open in a browser and print to PDF:

```bash
otsd --policy examples/policy.yaml --enforcement examples/enforcement.yaml \
     --conn examples/conn.log --format html --out otsd-report.html
```

On Windows you can skip the command line entirely: double-click
`run-demo.bat`, which locates Python, installs the one dependency, runs
the analysis and opens the visual report.

## Example output

```
[1] CRITICAL  score=1.00  enforcement=ENABLED_BY_RULE
    10.10.5.21 (enterprise) to 10.40.0.11 (control) on modbus: no conduit sanctions this zone crossing
    observed: 25 conns (25 established), 2314573 bytes, span 3265s
    signals: persistence=1.00 volume=1.00 breadth=1.00 recurrence=1.00 established=1.00
    enforcement: no conduit sanctions this, yet permit rule R90 allows it; the drift is created by an over-broad or stale rule [R90]
```

## Inputs

- **Policy** (`examples/policy.yaml`): zones, security levels, asset
  networks, conduits and their allowed services.
- **Enforcement** (`examples/enforcement.yaml`): the firewall/ACL rule
  set as actually written, evaluated first-match.
- **Observation** (`examples/conn.log`): Zeek `conn.log`, read natively
  by parsing its `#fields` header. Generate one from any public OT
  capture with `zeek -r capture.pcap`. See
  [`examples/README.md`](examples/README.md).

## Tests

```bash
pip install pytest
pytest
```

## Status and scope

A working reference implementation, version 0.1. It demonstrates the
method end to end on realistic data. It is not a tuned production
detector: the scoring weights and thresholds are explicit, documented
defaults meant to be tuned per site. It uses only synthetic or public
data and no employer data.

Built by Mayokun Adegbite. Licensed under the PolyForm Noncommercial
License 1.0.0 (see `LICENSE`); commercial use by separate license.
Contributions and issues are welcome.

## Intellectual property

The method implemented here is the subject of US provisional patent
application 64/144,746, filed 31 August 2026, sole inventor Mayokun
Adegbite. The source code is copyright (c) 2026 Mayokun Adegbite and is
licensed under the PolyForm Noncommercial License 1.0.0. Noncommercial
use, including research and evaluation, is permitted with the required
notices preserved. Commercial use requires a separate license from the
author. Nothing here grants any patent license for commercial use.

This repository implements only subject matter already disclosed in that
provisional filing. It is deliberately not a complete productization: it
omits tuning, deployment specifics and any later improvements, which are
held separately.
