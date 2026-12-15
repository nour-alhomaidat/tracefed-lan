"""Where an agent gets the flows it received in the last window.

- CsvFlowSource: reads flows exported by a capture tool (columns: ts, src, pkts, bytes, duration_ms,
  syn_pkts, distinct_ports). Use this on Mininet or real hosts (see trustfed/datasets.py to convert
  CICFlowMeter output).
- SyntheticFlowSource: demo only; invents flows from peers according to a roles map.
"""
from __future__ import annotations

import csv
import time

import numpy as np

from . import synthetic as S
from .behavior import Flow


class FlowSource:
    def window(self, start: float, end: float) -> list[Flow]:
        raise NotImplementedError


class CsvFlowSource(FlowSource):
    def __init__(self, path: str):
        self.path = path

    def window(self, start: float, end: float) -> list[Flow]:
        out = []
        with open(self.path, newline="") as fh:
            for r in csv.DictReader(fh):
                ts = float(r["ts"])
                if start <= ts < end:
                    out.append(Flow(r["src"], int(r["pkts"]), int(r["bytes"]), float(r["duration_ms"]),
                                    int(r["syn_pkts"]), int(r["distinct_ports"])))
        return out


class SyntheticFlowSource(FlowSource):
    """DEMO ONLY: pretends `fanout` random peers sent us flows; infected peers mix in attacks."""

    def __init__(self, me: str, peers: list[str], roles: dict[str, str], profile: str = "workstation",
                 fanout: int = 4, flows: int = 15, attack_after: float = 0.0, seed: int | None = None):
        self.me, self.peers, self.roles = me, [p for p in peers if p != me], roles
        self.profile, self.fanout, self.flows, self.attack_after = profile, fanout, flows, attack_after
        self.rng = np.random.default_rng(seed)

    def window(self, start: float, end: float) -> list[Flow]:
        out = []
        senders = self.rng.choice(self.peers, size=min(self.fanout, len(self.peers)), replace=False)
        for s in senders:
            for _ in range(self.flows):
                attack = self.roles.get(s) == "infected" and time.time() >= self.attack_after and self.rng.random() < 0.4
                out.append(S.attack_flow(s, self.rng) if attack else S.benign_flow(s, self.profile, self.rng))
        return out
