"""Turn real flow datasets into TrustFed flows.

CIC-IDS2017 "TrafficLabelling" CSVs (with Source IP / Destination IP / Timestamp) are supported.
Column names in those files have stray spaces; they are normalised here. Check the mapping against
your copy of the dataset before running experiments.

Output format used by the agent's CsvFlowSource and the bootstrap model:
    ts, src, dst, pkts, bytes, duration_ms, syn_pkts, distinct_ports, label
"""
from __future__ import annotations

import csv
from collections import defaultdict
from datetime import datetime

import numpy as np

from .behavior import Flow

FIELDS = ["ts", "src", "dst", "pkts", "bytes", "duration_ms", "syn_pkts", "distinct_ports", "label"]


def _norm(row: dict) -> dict:
    return {k.strip().lower(): (v.strip() if isinstance(v, str) else v) for k, v in row.items() if k}


def _ts(s: str) -> float:
    for fmt in ("%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(s, fmt).timestamp()
        except ValueError:
            pass
    raise ValueError(f"unknown timestamp format: {s}")


def cicids_rows(path: str, window_s: float = 60.0, limit: int | None = None) -> list[dict]:
    """Read a CIC-IDS2017 TrafficLabelling CSV into TrustFed rows.
    distinct_ports = distinct destination ports the source touched on that destination in the window."""
    raw = []
    with open(path, newline="", encoding="latin-1") as fh:
        for i, r in enumerate(csv.DictReader(fh)):
            if limit and i >= limit:
                break
            r = _norm(r)
            try:
                raw.append({
                    "ts": _ts(r["timestamp"]), "src": r["source ip"], "dst": r["destination ip"],
                    "dport": int(float(r["destination port"])),
                    "pkts": int(float(r["total fwd packets"])) + int(float(r["total backward packets"])),
                    "bytes": int(float(r["total length of fwd packets"])) + int(float(r["total length of bwd packets"])),
                    "duration_ms": max(float(r["flow duration"]), 0.0) / 1000.0,   # microseconds -> ms
                    "syn_pkts": int(float(r.get("syn flag count", 0) or 0)),
                    "label": r["label"],
                })
            except (KeyError, ValueError):
                continue
    ports = defaultdict(set)
    for r in raw:
        ports[(r["src"], r["dst"], int(r["ts"] // window_s))].add(r["dport"])
    for r in raw:
        r["distinct_ports"] = len(ports[(r["src"], r["dst"], int(r["ts"] // window_s))])
        r.pop("dport")
    return raw


def write_rows(rows: list[dict], path: str) -> None:
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def load_flow_csv(path: str, benign_only: bool = True) -> list[Flow]:
    out = []
    with open(path, newline="") as fh:
        for r in csv.DictReader(fh):
            if benign_only and r.get("label", "BENIGN").upper() != "BENIGN":
                continue
            out.append(Flow(r["src"], int(r["pkts"]), int(r["bytes"]), float(r["duration_ms"]),
                            int(r["syn_pkts"]), int(r["distinct_ports"])))
    return out


def map_to_hosts(rows: list[dict], hosts: list[str], alpha: float = 0.5, seed: int = 0) -> list[dict]:
    """Re-address dataset flows onto emulated hosts. Each original source IP becomes one host; the
    destinations are spread non-IID (Dirichlet(alpha) per source) so hosts see different traffic mixes."""
    rng = np.random.default_rng(seed)
    srcs = sorted({r["src"] for r in rows})
    src_map = {s: hosts[i % len(hosts)] for i, s in enumerate(srcs)}
    pref = {s: rng.dirichlet([alpha] * len(hosts)) for s in srcs}
    out = []
    for r in rows:
        src = src_map[r["src"]]
        dst = hosts[int(rng.choice(len(hosts), p=pref[r["src"]]))]
        if dst == src:
            continue
        out.append({**r, "src": src, "dst": dst})
    return out


def split_by_receiver(rows: list[dict], out_dir: str) -> None:
    """One CSV per receiving host, as read by the agent's CsvFlowSource."""
    import os
    os.makedirs(out_dir, exist_ok=True)
    by = defaultdict(list)
    for r in rows:
        by[r["dst"]].append(r)
    for h, rs in by.items():
        write_rows(sorted(rs, key=lambda r: r["ts"]), os.path.join(out_dir, f"{h}.csv"))
