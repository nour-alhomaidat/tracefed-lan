"""Worm-outbreak experiment: does exposure tracing contain an infection before it spreads?

A worm starts on one host. An active host sends attack flows to the peers it talks to; a vulnerable
peer that ACCEPTS those flows is infected with probability p_inf and stays dormant (behaves
normally) for `latency` rounds before it starts spreading. Policies:

  none      zones are computed but nothing is blocked (no containment)
  trustfed  untrusted hosts are blocked (detection only, no exposure tracing)
  tracefed  untrusted AND quarantined (exposed) hosts are blocked; exposed hosts cannot train

Default traffic is SYNTHETIC: pipeline check only, not paper results.

    python -m sim.outbreak --hosts 30 --rounds 25 --seeds 5
"""
from __future__ import annotations

import argparse
import csv
import os

import numpy as np

from trustfed import synthetic as S
from trustfed.behavior import Autoencoder, alarm_threshold, featurize, observe_peers
from trustfed.committee import PostureReport, RoundInputs, new_memory, run_round
from trustfed.config import Params
from trustfed.fl import local_update
from trustfed.trust import majority

SUSCEPTIBLE, IMMUNE, LATENT, ACTIVE = "S", "R", "L", "A"


def simulate(args, policy: str, seed: int) -> list[dict]:
    rng = np.random.default_rng(seed)
    P = Params(exposure=(policy == "tracefed"), rollback=(policy == "tracefed"))
    n = args.hosts
    ids = [f"10.0.0.{i + 1}" for i in range(n)]
    profile = {h: S.PROFILES[i % 3] for i, h in enumerate(ids)}
    state = {h: (SUSCEPTIBLE if rng.random() < args.vulnerable else IMMUNE) for h in ids}
    zero = ids[int(rng.integers(n))]
    countdown: dict[str, int] = {}
    ever_infected: set[str] = set()
    posture = {}
    for h in ids:
        findings, ports = S.posture_profile(rng)
        findings.pop("firewall_off", None)
        from trustfed import metrics as M
        posture[h] = PostureReport(M.posture_score({**findings, **M.findings_from_ports(ports)}), sorted(ports))
    probes_truth = {h: posture[h].open_ports for h in ids}

    boot = featurize([S.benign_flow("x", S.PROFILES[i % 3], rng) for i in range(600)])
    model = Autoencoder(h=P.hidden, seed=seed)
    model.train(boot, epochs=20, lr=0.05, seed=seed)
    theta = model.get()
    alarm = {h: alarm_threshold(model, boot, P.alarm_k) for h in ids}
    trust = {h: P.initial_trust for h in ids}
    strikes: dict[str, float] = {}
    memory = new_memory()
    leaders = sorted(ids)[:P.n_leaders]
    blocked: set[str] = set()
    log = []

    for r in range(1, args.rounds + 1):
        if r == args.start:
            state[zero] = ACTIVE
            ever_infected.add(zero)
        model = Autoencoder(h=P.hidden).set(theta)

        # traffic; a receiver drops flows from blocked senders (still logged, so still observed)
        inbox = {h: [] for h in ids}
        accepted = {h: {} for h in ids}
        new_inf = []
        for h in ids:
            peers = rng.choice([x for x in ids if x != h], size=min(args.fanout, n - 1), replace=False)
            for dst in peers:
                attack_contact = False
                for _ in range(args.flows):
                    bad = state[h] == ACTIVE and rng.random() < 0.4
                    inbox[dst].append(S.attack_flow(h, rng) if bad else S.benign_flow(h, profile[h], rng))
                    attack_contact |= bad
                if h in blocked and policy != "none":
                    continue
                accepted[dst][h] = accepted[dst].get(h, 0) + args.flows   # turned into [n, anomalous] below
                if attack_contact and state[dst] == SUSCEPTIBLE and rng.random() < args.p_inf:
                    new_inf.append(dst)
        for h in new_inf:
            if state[h] == SUSCEPTIBLE:
                state[h], countdown[h] = LATENT, args.latency
                ever_infected.add(h)

        # observations and updates
        trusted_now = {h for h in ids if trust[h] >= P.tau}
        boot_mode = len(trusted_now) < P.m + 1
        observations, updates = {}, {}
        for h in ids:
            flows = inbox[h]
            observations[h] = observe_peers(model, flows, alarm[h])
            accepted[h] = {k: [n_acc, round(observations[h].get(k, 0.0) * n_acc, 3)]
                           for k, n_acc in accepted[h].items()}
            Xall = featurize([f for f in flows if boot_mode or f.src in trusted_now])
            X = Xall[model.errors(Xall) <= alarm[h]] if len(Xall) else Xall
            if len(Xall) >= 20:
                alarm[h] = alarm_threshold(model, Xall, P.alarm_k)
            updates[h] = local_update(theta, X, P.hidden, P.local_steps, P.local_lr, seed=seed * 1000 + r)

        inp = RoundInputs(r, ids, dict(trust), posture, {l: probes_truth for l in leaders}, observations,
                          updates, theta, set(), dict(strikes), accepted, memory)
        results = {l: run_round(inp, P) for l in leaders}
        win, _ = majority({l: res.digest for l, res in results.items()}, P.f + 1)
        res = next(x for x in results.values() if x.digest == win)
        trust, theta, strikes, memory, leaders = res.trust, res.theta, res.strikes, res.memory, res.leaders
        blocked = set(res.untrusted) | set(res.quarantined)

        # dormant hosts wake up
        for h in list(countdown):
            countdown[h] -= 1
            if countdown[h] <= 0:
                state[h] = ACTIVE
                del countdown[h]

        infected_now = {h for h in ids if state[h] in (LATENT, ACTIVE)}
        healthy = set(ids) - infected_now
        log.append({"policy": policy, "seed": seed, "round": r,
                    "ever_infected": len(ever_infected), "active": sum(state[h] == ACTIVE for h in ids),
                    "latent": sum(state[h] == LATENT for h in ids),
                    "quarantined": len(res.quarantined), "untrusted": len(res.untrusted),
                    "latent_caught": len({h for h in ids if state[h] == LATENT} & blocked),
                    "healthy_blocked": len(healthy & blocked), "rollback": res.rolled_back_to or ""})
    return log


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--hosts", type=int, default=30)
    ap.add_argument("--rounds", type=int, default=25)
    ap.add_argument("--fanout", type=int, default=6)
    ap.add_argument("--flows", type=int, default=15)
    ap.add_argument("--vulnerable", type=float, default=0.7, help="share of hosts the worm can infect")
    ap.add_argument("--p-inf", type=float, default=0.5, help="infection probability per accepted attack contact")
    ap.add_argument("--latency", type=int, default=3, help="rounds an infected host stays dormant")
    ap.add_argument("--start", type=int, default=4)
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--out", default="results/outbreak.csv")
    a = ap.parse_args()

    policies = ["none", "trustfed", "tracefed"]
    rows = [row for p in policies for s in range(a.seeds) for row in simulate(a, p, s)]
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    with open(a.out, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader(); w.writerows(rows)

    print("SYNTHETIC DATA - pipeline check only, not paper results\n")
    print(f"{'policy':9} {'infected (final)':>17} {'peak active':>12} {'healthy blocked/round':>22} {'latent caught/round':>20}")
    for p in policies:
        fin = [r["ever_infected"] for r in rows if r["policy"] == p and r["round"] == a.rounds]
        peak = [max(r["active"] for r in rows if r["policy"] == p and r["seed"] == s) for s in range(a.seeds)]
        after = [r for r in rows if r["policy"] == p and r["round"] >= a.start]
        print(f"{p:9} {np.mean(fin):11.1f} ± {np.std(fin):4.1f} {np.mean(peak):12.1f} "
              f"{np.mean([r['healthy_blocked'] for r in after]):22.2f} "
              f"{np.mean([r['latent_caught'] for r in after]):20.2f}")
    print(f"\nper-round log: {a.out}")


if __name__ == "__main__":
    main()
