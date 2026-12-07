"""Command-line entry point for the drift checker."""

from __future__ import annotations

import argparse
import sys

from .drift import analyze
from .enforce import load_rules
from .intent import load_policy
from .observe import observed_edges
from .report import to_json, to_text


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="otsd",
        description=(
            "Detect operational-technology segmentation drift by comparing "
            "observed network flows against a document-derived IEC 62443 "
            "zone/conduit intent graph, with evidence-weighted scoring and "
            "enforcement-path proofs."
        ),
    )
    p.add_argument("--policy", required=True, help="zone/conduit policy document (YAML)")
    p.add_argument("--enforcement", required=True, help="control-plane rule set (YAML)")
    p.add_argument("--conn", required=True, help="Zeek conn.log to analyse")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.add_argument("--out", help="write the report to this file instead of stdout")
    p.add_argument(
        "--fail-on",
        choices=("none", "LOW", "MEDIUM", "HIGH", "CRITICAL"),
        default="none",
        help="exit non-zero if any finding meets or exceeds this severity",
    )
    return p


_SEV_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    intent = load_policy(args.policy)
    rules = load_rules(args.enforcement)
    edges = observed_edges(args.conn)
    findings = analyze(intent, edges, rules)

    rendered = to_json(findings, intent) if args.format == "json" else to_text(findings, intent)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(rendered + "\n")
    else:
        print(rendered)

    if args.fail_on != "none":
        threshold = _SEV_RANK[args.fail_on]
        if any(_SEV_RANK.get(f.severity, 0) >= threshold for f in findings):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
