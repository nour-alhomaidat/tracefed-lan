"""Flow features, the shared autoencoder and peer-observed behavioural trust (paper Section 4.2)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

import numpy as np

FEATURES = ("log_pkts", "log_bytes", "log_duration_ms", "bytes_per_pkt", "syn_ratio", "log_distinct_ports")
N_FEATURES = len(FEATURES)
# Fixed scaling so every host feeds the shared model the same way (no data-dependent scaler).
_SCALE = np.array([6.0, 12.0, 10.0, 1500.0, 1.0, 6.0])


@dataclass
class Flow:
    """One flow as seen by the receiving host. distinct_ports = distinct destination ports
    the sender touched on this receiver within the observation window."""
    src: str
    pkts: int
    bytes: int
    duration_ms: float
    syn_pkts: int
    distinct_ports: int


def featurize(flows: list[Flow]) -> np.ndarray:
    if not flows:
        return np.zeros((0, N_FEATURES))
    a = np.array([[np.log1p(f.pkts), np.log1p(f.bytes), np.log1p(f.duration_ms),
                   f.bytes / max(f.pkts, 1), f.syn_pkts / max(f.pkts, 1), np.log1p(f.distinct_ports)]
                  for f in flows], dtype=float)
    return a / _SCALE


class Autoencoder:
    """Tiny d -> h -> d autoencoder in NumPy. Parameters travel as one flat float32 vector."""

    def __init__(self, d: int = N_FEATURES, h: int = 3, seed: int = 0):
        rng = np.random.default_rng(seed)
        self.d, self.h = d, h
        self.W1 = rng.normal(0, 0.5, (d, h))
        self.b1 = np.zeros(h)
        self.W2 = rng.normal(0, 0.5, (h, d))
        self.b2 = np.zeros(d)

    # -- parameters as a flat vector
    def get(self) -> np.ndarray:
        return np.concatenate([self.W1.ravel(), self.b1, self.W2.ravel(), self.b2]).astype(np.float32)

    def set(self, v: np.ndarray) -> "Autoencoder":
        v = np.asarray(v, dtype=float)
        d, h = self.d, self.h
        i = 0
        self.W1 = v[i:i + d * h].reshape(d, h); i += d * h
        self.b1 = v[i:i + h]; i += h
        self.W2 = v[i:i + h * d].reshape(h, d); i += h * d
        self.b2 = v[i:i + d]
        return self

    def copy(self) -> "Autoencoder":
        return Autoencoder(self.d, self.h).set(self.get())

    @property
    def n_params(self) -> int:
        return self.d * self.h * 2 + self.h + self.d

    # -- forward / training
    def reconstruct(self, X: np.ndarray) -> np.ndarray:
        return np.tanh(X @ self.W1 + self.b1) @ self.W2 + self.b2

    def errors(self, X: np.ndarray) -> np.ndarray:
        if len(X) == 0:
            return np.zeros(0)
        return np.sum((X - self.reconstruct(X)) ** 2, axis=1)

    def train(self, X: np.ndarray, epochs: int = 3, lr: float = 0.05, batch: int = 32, seed: int = 0,
              steps: int | None = None, clip: float | None = None) -> None:
        """Mini-batch SGD. With `steps`, run exactly that many mini-batches (sampled with replacement)
        so every host's update has a comparable size regardless of how much traffic it saw. With `clip`,
        each step's gradient is scaled down to at most that L2 norm (keeps SGD stable on heavy-tailed
        features, e.g. CIC-IDS2017)."""
        rng = np.random.default_rng(seed)
        n = len(X)
        if n == 0:
            return
        if steps is not None:
            batches = [rng.integers(0, n, size=min(batch, n)) for _ in range(steps)]
        else:
            batches = []
            for _ in range(epochs):
                idx = rng.permutation(n)
                batches += [idx[s:s + batch] for s in range(0, n, batch)]
        for bidx in batches:
            xb = X[bidx]
            z = xb @ self.W1 + self.b1
            hdn = np.tanh(z)
            out = hdn @ self.W2 + self.b2
            g_out = 2 * (out - xb) / len(xb)
            gW2 = hdn.T @ g_out
            gb2 = g_out.sum(0)
            g_h = (g_out @ self.W2.T) * (1 - hdn ** 2)
            gW1 = xb.T @ g_h
            gb1 = g_h.sum(0)
            if clip:
                gn = float(np.sqrt((gW1 ** 2).sum() + (gb1 ** 2).sum() + (gW2 ** 2).sum() + (gb2 ** 2).sum()))
                if gn > clip:
                    f = clip / gn
                    gW1, gb1, gW2, gb2 = gW1 * f, gb1 * f, gW2 * f, gb2 * f
            self.W1 -= lr * gW1; self.b1 -= lr * gb1
            self.W2 -= lr * gW2; self.b2 -= lr * gb2


def alarm_threshold(model: Autoencoder, X_recent: np.ndarray, k: float = 8.0) -> float:
    """theta_i = median + k * MAD of reconstruction errors on recent flows from trusted peers.
    Median/MAD stay valid even if a minority of those flows are attacks (unlike a percentile)."""
    if len(X_recent) == 0:
        return float("inf")
    e = model.errors(X_recent)
    med = float(np.median(e))
    mad = float(np.median(np.abs(e - med))) * 1.4826
    return med + k * mad


def observe_peers(model: Autoencoder, flows: list[Flow], theta: float) -> dict[str, float]:
    """a_ij for every sender j: share of its flows to this host that exceed the alarm threshold."""
    by_src: dict[str, list[Flow]] = {}
    for f in flows:
        by_src.setdefault(f.src, []).append(f)
    out = {}
    for src, fl in by_src.items():
        err = model.errors(featurize(fl))
        out[src] = float(np.mean(err > theta))
    return out


def network_baseline(reports: Mapping[str, Mapping[str, float]], eligible_observers: set[str]) -> float:
    """a_0: median anomalous share over every report of eligible observers - the network's false-alarm floor."""
    vals = [a for obs, r in reports.items() if obs in eligible_observers for a in r.values()]
    return float(np.median(vals)) if vals else 0.0


def behaviour_trust(host: str, reports: Mapping[str, Mapping[str, float]], eligible_observers: set[str],
                    m: int, a_crit: float = 0.25, baseline: float = 0.0) -> float | None:
    """b_j = 1 - min(1, max(0, median_i a_ij - a_0) / a_crit) over eligible observers i != j.
    None if fewer than m observers. a_0 = network baseline (false-alarm floor), a_crit = excess
    anomalous share at which behaviour trust reaches 0."""
    vals = [r[host] for obs, r in reports.items() if obs != host and obs in eligible_observers and host in r]
    if len(vals) < m:
        return None
    return 1.0 - min(1.0, max(0.0, float(np.median(vals)) - baseline) / a_crit)
