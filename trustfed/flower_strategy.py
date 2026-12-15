"""TrustFed aggregation as a Flower strategy, for experiments run with Flower's simulation engine.

Clients must return metrics={"host_id": "<their id>"} from fit(). The strategy asks
`trust_provider()` for the current trust table each round (in the full system it comes from
the leader committee). Requires: pip install flwr
"""
from __future__ import annotations

from typing import Callable

import numpy as np
from flwr.common import FitRes, Parameters, ndarrays_to_parameters, parameters_to_ndarrays
from flwr.server.client_proxy import ClientProxy
from flwr.server.strategy import FedAvg

from .config import Params
from .fl import aggregate


def _flat(arrays: list[np.ndarray]) -> np.ndarray:
    return np.concatenate([a.ravel() for a in arrays]).astype(np.float32)


def _unflat(v: np.ndarray, like: list[np.ndarray]) -> list[np.ndarray]:
    out, i = [], 0
    for a in like:
        out.append(v[i:i + a.size].reshape(a.shape).astype(a.dtype))
        i += a.size
    return out


class TrustFedStrategy(FedAvg):
    def __init__(self, trust_provider: Callable[[], dict[str, float]], params: Params | None = None,
                 on_round: Callable[[int, list[str], list[str]], None] | None = None, **kwargs):
        super().__init__(**kwargs)
        self.trust_provider = trust_provider
        self.P = params or Params()
        self.on_round = on_round           # callback(round, accepted, rejected) -> feed rejections into trust
        self._global: list[np.ndarray] | None = None

    def configure_fit(self, server_round, parameters: Parameters, client_manager):
        self._global = parameters_to_ndarrays(parameters)
        return super().configure_fit(server_round, parameters, client_manager)

    def aggregate_fit(self, server_round: int, results: list[tuple[ClientProxy, FitRes]], failures):
        if not results or self._global is None:
            return None, {}
        trust = self.trust_provider()
        trusted = {h for h, t in trust.items() if t >= self.P.tau}
        bootstrap = len(trusted) < self.P.m + 1
        g = _flat(self._global)
        updates = {}
        for _, res in results:
            host = str(res.metrics.get("host_id"))
            if bootstrap or host in trusted:
                updates[host] = _flat(parameters_to_ndarrays(res.parameters)) - g
        agg = aggregate(updates, {h: max(trust.get(h, 0.0), self.P.initial_trust) for h in updates},
                        self.P.beta, self.P.kappa, self.P.rho)
        if self.on_round:
            self.on_round(server_round, agg.accepted, agg.rejected)
        if not agg.accepted:
            return ndarrays_to_parameters(self._global), {"accepted": 0, "rejected": len(agg.rejected)}
        new = g + self.P.server_lr * agg.update
        return ndarrays_to_parameters(_unflat(new, self._global)), {"accepted": len(agg.accepted),
                                                                    "rejected": len(agg.rejected)}
