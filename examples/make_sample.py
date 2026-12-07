"""Generate a small, realistic OT conn.log for the reference network.

Writes ``conn.log`` next to this script. The traffic mixes sanctioned
conduit flows with four drift scenarios chosen to exercise every
enforcement verdict and the full spread of the evidence score. Run with:

    python examples/make_sample.py

This is synthetic so the repository runs out of the box with no external
download. See README for pointing the tool at public OT datasets.
"""

from __future__ import annotations

import os
import random

random.seed(62443)
BASE = 1733000000  # fixed base ts for reproducibility

HEADER = [
    "#separator \\x09",
    "#set_separator\t,",
    "#empty_field\t(empty)",
    "#unset_field\t-",
    "#path\tconn",
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\t"
    "proto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state",
]

_uid = 0


def uid() -> str:
    global _uid
    _uid += 1
    return f"C{_uid:08d}"


def rows(orig, resp, resp_p, proto, service, n, state, span, obytes, rbytes, start=0):
    out = []
    for i in range(n):
        ts = BASE + start + (span * i / max(1, n)) + random.uniform(0, 2)
        dur = round(random.uniform(0.05, 3.0), 3)
        out.append(
            "\t".join(
                [
                    f"{ts:.6f}",
                    uid(),
                    orig,
                    str(random.randint(32768, 60999)),
                    resp,
                    str(resp_p),
                    proto,
                    service,
                    f"{dur:.3f}",
                    str(int(obytes * random.uniform(0.6, 1.4))),
                    str(int(rbytes * random.uniform(0.6, 1.4))),
                    state,
                ]
            )
        )
    return out


def main():
    lines = list(HEADER)

    # --- Sanctioned conduit traffic (should never surface as drift) ---
    lines += rows("10.10.5.20", "10.20.0.10", 443, "tcp", "ssl", 12, "SF", 3000, 4000, 9000)
    lines += rows("10.20.0.10", "10.30.0.11", 4840, "tcp", "opcua", 20, "SF", 3000, 1500, 3000)
    lines += rows("10.30.0.11", "10.40.0.10", 502, "tcp", "modbus", 40, "SF", 3500, 300, 300)

    # --- Intra-zone traffic (ignored, proves zone mapping) ---
    lines += rows("10.10.5.20", "10.10.1.10", 53, "udp", "dns", 8, "SF", 2000, 90, 200)
    lines += rows("10.30.0.10", "10.30.0.11", 443, "tcp", "ssl", 6, "SF", 2000, 2000, 5000)

    # --- D1 CRITICAL: Enterprise straight into Control on Modbus, sustained,
    #     high volume. No conduit. Permitted by stale rule R90. ---
    lines += rows("10.10.5.21", "10.40.0.11", 502, "tcp", "modbus", 25, "SF", 3400, 40000, 55000)

    # --- D2 HIGH: DMZ into Control on SSH, established despite default deny
    #     (R90 does not cover a DMZ source), so the control is not on path. ---
    lines += rows("10.20.0.11", "10.40.0.12", 22, "tcp", "ssh", 8, "SF", 2500, 6000, 9000)

    # --- D3 MEDIUM: Operations egress to the public internet on 443. ---
    lines += rows("10.30.0.12", "185.23.44.10", 443, "tcp", "ssl", 6, "SF", 1800, 2500, 40000)

    # --- D4 LOW: one rejected RDP attempt IT -> Operations. Correctly
    #     blocked, one-off, never established. ---
    lines += rows("10.10.5.20", "10.30.0.10", 3389, "tcp", "-", 1, "REJ", 0, 0, 0)

    out_path = os.path.join(os.path.dirname(__file__), "conn.log")
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"wrote {out_path} ({len(lines) - len(HEADER)} flow records)")


if __name__ == "__main__":
    main()
