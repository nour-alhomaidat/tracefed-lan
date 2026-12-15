"""Enrolment: create keys and one config file per host (run once, by the administrator).

Each config holds the host's private identity, every peer's address and public keys, the shared
parameters, and a bootstrap model trained on a small benign sample.

Local demo (all agents on this machine):
    python -m trustfed.enroll --hosts 6 --local --demo-roles infected:10.0.0.6,liar:10.0.0.5 --out configs/demo
Mininet (hosts 10.0.0.1 ... 10.0.0.N):
    python -m trustfed.enroll --hosts 20 --out configs/mn
"""
from __future__ import annotations

import argparse
import json
import os

import numpy as np

from . import metrics as M
from . import synthetic as S
from .behavior import Autoencoder, alarm_threshold, featurize
from .config import Params
from .crypto import Identity


def bootstrap_model(P: Params, seed: int = 0, benign_csv: str | None = None) -> tuple[list[float], float]:
    """Initial model + alarm threshold. Use real benign flows (benign_csv) for experiments."""
    rng = np.random.default_rng(seed)
    if benign_csv:
        from .datasets import load_flow_csv
        X = featurize(load_flow_csv(benign_csv))
    else:
        X = featurize([S.benign_flow("x", S.PROFILES[i % 3], rng) for i in range(600)])
    m = Autoencoder(h=P.hidden, seed=seed)
    m.train(X, epochs=20, lr=0.05, seed=seed)
    return m.get().tolist(), alarm_threshold(m, X, P.alarm_k)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hosts", type=int, default=6)
    ap.add_argument("--subnet", default="10.0.0.")
    ap.add_argument("--port", type=int, default=9500)
    ap.add_argument("--local", action="store_true", help="all agents on 127.0.0.1 with ports port+i")
    ap.add_argument("--round-seconds", type=float, default=10)
    ap.add_argument("--demo-roles", default="", help="role:host,... e.g. infected:10.0.0.6,poisoner:10.0.0.4")
    ap.add_argument("--flows-dir", default=None, help="per-host flow CSVs <dir>/<id>.csv instead of synthetic")
    ap.add_argument("--benign-csv", default=None, help="benign flows to train the bootstrap model")
    ap.add_argument("--no-probe", action="store_true")
    ap.add_argument("--enforce", action="store_true", help="apply nftables rules for the untrusted zone (root)")
    ap.add_argument("--no-input-agreement", action="store_true", help="leaders compute on what they received")
    ap.add_argument("--drop-rate", type=float, default=0.0, help="test only: drop this share of datagrams")
    ap.add_argument("--out", default="configs/demo")
    a = ap.parse_args()

    P = Params(input_agreement=not a.no_input_agreement)
    ids = [f"{a.subnet}{i + 1}" for i in range(a.hosts)]
    addr = {h: (["127.0.0.1", a.port + i] if a.local else [h, a.port]) for i, h in enumerate(ids)}
    idents = {h: Identity() for h in ids}
    roles = {}
    for item in filter(None, a.demo_roles.split(",")):
        role, host = item.split(":")
        roles[host] = role
    theta, alarm = bootstrap_model(P, benign_csv=a.benign_csv)
    rng = np.random.default_rng(1)

    os.makedirs(a.out, exist_ok=True)
    for h in ids:
        findings, ports = S.posture_profile(rng, risky=roles.get(h) == "liar")
        findings.pop("firewall_off", None)
        cfg = {
            "id": h,
            "listen": ["0.0.0.0" if not a.local else "127.0.0.1", addr[h][1]],
            "identity": idents[h].to_dict(),
            "peers": {p: {"addr": addr[p], "sign_pub": idents[p].sign_pub, "dh_pub": idents[p].dh_pub}
                      for p in ids if p != h},
            "params": P.to_dict(),
            "round_seconds": a.round_seconds,
            "initial_model": theta,
            "initial_alarm": alarm,
            "flows": (a.flows_dir.rstrip("/\\") + "/" + h + ".csv") if a.flows_dir else "synthetic",
            "probe": not (a.no_probe or a.local),
            "enforce": a.enforce,
            "findings": findings,
            "open_ports": sorted(ports),
            "demo_role": roles.get(h, "honest"),
            "demo_roles": roles,
            "drop_rate": a.drop_rate,
        }
        with open(os.path.join(a.out, f"{h}.json"), "w") as fh:
            json.dump(cfg, fh, indent=1)
    print(f"wrote {len(ids)} configs to {a.out}")


if __name__ == "__main__":
    main()
