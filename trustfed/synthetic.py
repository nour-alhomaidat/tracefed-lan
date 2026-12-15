"""Synthetic flows and posture profiles for testing the pipeline.

THESE ARE NOT RESEARCH DATA. They exist so the code can be run and tested end to end.
For the paper, replace them with CIC-IDS2017 / UNSW-NB15 flows (see trustfed/datasets.py).
"""
from __future__ import annotations

import numpy as np

from .behavior import Flow
from . import metrics as M

PROFILES = ("workstation", "web", "file")


def benign_flow(src: str, profile: str, rng: np.random.Generator) -> Flow:
    scale = {"workstation": 1.0, "web": 3.0, "file": 8.0}[profile]   # non-IID: hosts differ in typical volume
    pkts = max(3, int(rng.lognormal(3.0, 0.8)))
    return Flow(src=src, pkts=pkts, bytes=int(pkts * rng.uniform(300, 1200) * scale ** 0.3),
                duration_ms=float(rng.lognormal(5.5, 1.0)), syn_pkts=1,
                distinct_ports=int(rng.integers(1, 3)))


def scan_flow(src: str, rng: np.random.Generator) -> Flow:
    pkts = int(rng.integers(1, 3))
    return Flow(src=src, pkts=pkts, bytes=pkts * int(rng.integers(40, 80)), duration_ms=float(rng.uniform(0.1, 3)),
                syn_pkts=pkts, distinct_ports=int(rng.integers(40, 400)))


def bruteforce_flow(src: str, rng: np.random.Generator) -> Flow:
    pkts = int(rng.integers(8, 20))
    return Flow(src=src, pkts=pkts, bytes=pkts * int(rng.integers(60, 120)), duration_ms=float(rng.uniform(5, 60)),
                syn_pkts=1, distinct_ports=1)


def attack_flow(src: str, rng: np.random.Generator) -> Flow:
    return scan_flow(src, rng) if rng.random() < 0.6 else bruteforce_flow(src, rng)


def posture_profile(rng: np.random.Generator, risky: bool = False) -> tuple[dict[str, float], set[int]]:
    """Return (findings for self-reported metrics, truly open ports)."""
    host_metrics = [m for m in M.DEFAULT_METRICS if m.port is None and m.priority < M.P_MAX]
    findings = {}
    for m in host_metrics:
        p_present = 0.6 if risky else 0.15
        if rng.random() < p_present:
            findings[m.name] = m.default_prob if m.default_prob > 0 else float(rng.uniform(0.05, 0.4))
    ports = {p for p in M.PROBED_PORTS if rng.random() < (0.6 if risky else 0.12)}
    return findings, ports
