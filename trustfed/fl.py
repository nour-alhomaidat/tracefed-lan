"""Trust-aware federated aggregation run by the leader committee (paper Section 4.5)."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Mapping

import numpy as np

from .behavior import Autoencoder


def local_update(global_params: np.ndarray, X: np.ndarray, hidden: int, steps: int, lr: float,
                 seed: int = 0, d: int | None = None, clip: float | None = None) -> np.ndarray:
    """Train the shared model for a fixed number of mini-batch steps on local benign flows and
    return the update (new - old). Fixed steps keep honest updates comparable in size."""
    model = Autoencoder(d=d or (X.shape[1] if len(X) else 6), h=hidden).set(global_params)
    if len(X):
        model.train(X, lr=lr, seed=seed, steps=steps, clip=clip)
    return (model.get() - np.asarray(global_params, dtype=np.float32)).astype(np.float32)


@dataclass
class AggregationResult:
    update: np.ndarray
    accepted: list[str]
    rejected: list[str]
    clip_norm: float
    cosines: dict[str, float] = field(default_factory=dict)


def clip_updates(updates: Mapping[str, np.ndarray]) -> tuple[dict[str, np.ndarray], float]:
    """Scale each update to at most the median update norm C."""
    norms = {h: float(np.linalg.norm(u)) for h, u in updates.items()}
    C = float(np.median(list(norms.values()))) if norms else 0.0
    out = {h: (u * min(1.0, C / norms[h]) if norms[h] > 0 else u) for h, u in updates.items()}
    return out, C


def screen_updates(updates: Mapping[str, np.ndarray], kappa: float, rho: float = 3.0
                   ) -> tuple[list[str], list[str], dict[str, float]]:
    """Reject an update if its cosine similarity with the coordinate-wise median is below kappa,
    or if its norm exceeds rho times the median norm. Run on the raw (unclipped) updates."""
    hosts = sorted(updates)
    if len(hosts) < 3:
        return hosts, [], {}
    U = np.stack([updates[h] for h in hosts])
    med = np.median(U, axis=0)
    mn = np.linalg.norm(med)
    norms = np.linalg.norm(U, axis=1)
    med_norm = float(np.median(norms))
    cos, rej = {}, []
    for i, h in enumerate(hosts):
        cos[h] = float(U[i] @ med / (norms[i] * mn)) if norms[i] > 0 and mn > 0 else 1.0
        if cos[h] < kappa or (med_norm > 0 and norms[i] > rho * med_norm):
            rej.append(h)
    return [h for h in hosts if h not in rej], rej, cos


def trust_weighted_trimmed_mean(updates: Mapping[str, np.ndarray], trust: Mapping[str, float],
                                beta: float) -> np.ndarray:
    """Per coordinate: drop floor(beta*n) lowest and highest values, trust-weighted mean of the rest."""
    hosts = sorted(updates)
    U = np.stack([updates[h] for h in hosts]).astype(float)       # n x p
    w = np.array([max(trust.get(h, 0.0), 1e-9) for h in hosts])    # n
    n = len(hosts)
    k = int(np.floor(beta * n))
    if n - 2 * k <= 0:
        k = (n - 1) // 2
    order = np.argsort(U, axis=0, kind="stable")                    # n x p
    keep = order[k:n - k]                                            # (n-2k) x p
    vals = np.take_along_axis(U, keep, axis=0)
    ws = w[keep]
    return (np.sum(vals * ws, axis=0) / np.sum(ws, axis=0)).astype(np.float32)


def aggregate(updates: Mapping[str, np.ndarray], trust: Mapping[str, float], beta: float,
              kappa: float, rho: float = 3.0) -> AggregationResult:
    """Screen -> clip -> trust-weighted trimmed mean. Deterministic for identical inputs."""
    if not updates:
        return AggregationResult(np.zeros(0, dtype=np.float32), [], [], 0.0)
    acc, rej, cos = screen_updates(updates, kappa, rho)
    if not acc:
        return AggregationResult(np.zeros(0, dtype=np.float32), [], rej, 0.0, cos)
    clipped, C = clip_updates({h: updates[h] for h in acc})
    agg = trust_weighted_trimmed_mean(clipped, trust, beta)
    return AggregationResult(agg, acc, rej, C, cos)


def krum(updates: Mapping[str, np.ndarray], f: int) -> np.ndarray:
    """Krum (Blanchard et al., 2017): the update whose summed squared distance to its n - f - 2
    nearest neighbours is smallest. Used after trust filtering by the "trust-krum" rule (paper default)."""
    hosts = sorted(updates)
    U = np.stack([updates[h] for h in hosts]).astype(float)
    n = len(hosts)
    k = max(1, n - f - 2)
    D = ((U[:, None, :] - U[None, :, :]) ** 2).sum(-1)
    scores = [np.sort(np.delete(D[i], i))[:k].sum() if n > 1 else 0.0 for i in range(n)]
    return U[int(np.argmin(scores))].astype(np.float32)


def fedavg(updates: Mapping[str, np.ndarray]) -> np.ndarray:
    """Plain FedAvg baseline (equal weights)."""
    return np.mean(np.stack([updates[h] for h in sorted(updates)]), axis=0).astype(np.float32)


def model_hash(params: np.ndarray) -> str:
    return hashlib.sha256(np.asarray(params, dtype=np.float32).tobytes()).hexdigest()
