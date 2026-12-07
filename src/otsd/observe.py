"""Observation layer: turn network records into an observed graph.

Reads Zeek ``conn.log`` in its native tab-separated form (parsing the
``#fields`` header so column order is taken from the file, not assumed)
and aggregates connections into edges keyed by
``(orig_h, resp_h, proto, resp_p)``.

Pointing this at a different public dataset is a matter of writing
another reader that yields :class:`Flow` objects; the rest of the
pipeline is source-agnostic.
"""

from __future__ import annotations

from .model import ESTABLISHED_STATES, Flow, ObservedEdge


def _clean_service(value: str) -> str:
    if value in ("", "-", "(empty)", None):
        return ""
    return value


def _num(value: str, cast, default):
    if value in ("", "-", "(empty)", None):
        return default
    try:
        return cast(value)
    except (ValueError, TypeError):
        return default


def read_zeek_conn(path: str) -> list:
    """Yield Flow objects from a Zeek conn.log (TSV with a #fields header)."""
    flows = []
    fields = None
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                continue
            if line.startswith("#") or not line.strip():
                continue
            if fields is None:
                continue
            cols = line.split("\t")
            if len(cols) < len(fields):
                continue
            row = dict(zip(fields, cols))
            flows.append(
                Flow(
                    ts=_num(row.get("ts", "0"), float, 0.0),
                    orig_h=row.get("id.orig_h", ""),
                    orig_p=_num(row.get("id.orig_p", "0"), int, 0),
                    resp_h=row.get("id.resp_h", ""),
                    resp_p=_num(row.get("id.resp_p", "0"), int, 0),
                    proto=row.get("proto", ""),
                    service=_clean_service(row.get("service", "")),
                    duration=_num(row.get("duration", "0"), float, 0.0),
                    orig_bytes=_num(row.get("orig_bytes", "0"), int, 0),
                    resp_bytes=_num(row.get("resp_bytes", "0"), int, 0),
                    conn_state=row.get("conn_state", ""),
                )
            )
    return flows


def aggregate(flows: list) -> list:
    """Collapse flows into ObservedEdge objects."""
    edges: dict = {}
    for f in flows:
        key = (f.orig_h, f.resp_h, f.proto, f.resp_p)
        edge = edges.get(key)
        if edge is None:
            edge = ObservedEdge(
                orig_h=f.orig_h,
                resp_h=f.resp_h,
                proto=f.proto,
                resp_p=f.resp_p,
                service=f.service,
                first_ts=f.ts,
                last_ts=f.ts,
            )
            edges[key] = edge
        edge.conn_count += 1
        if f.conn_state in ESTABLISHED_STATES:
            edge.established_count += 1
        edge.total_bytes += f.orig_bytes + f.resp_bytes
        edge.total_duration += f.duration
        edge.distinct_orig_ports.add(f.orig_p)
        if f.service and not edge.service:
            edge.service = f.service
        if f.ts:
            edge.first_ts = min(edge.first_ts or f.ts, f.ts)
            edge.last_ts = max(edge.last_ts, f.ts)
    return list(edges.values())


def observed_edges(path: str) -> list:
    return aggregate(read_zeek_conn(path))
