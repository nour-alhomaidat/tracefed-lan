"""Round-level simulator of TrustFed-LAN with infected, lying, poisoning and bad-mouthing hosts
and an optional faulty leader. No real network: it calls the same `run_round` the agents use.

Default traffic is SYNTHETIC (trustfed/synthetic.py) and only checks that the pipeline works.
Numbers it prints are NOT paper results. Plug in real flows via trustfed/datasets.py.

Example:
    python -m sim.run_sim --hosts 20 --rounds 15 --policy all
"""
from __future__ import annotations

import argparse
import csv
import json
import os
from dataclasses import dataclass, field

import numpy as np

from trustfed import metrics as M
from trustfed import synthetic as S
from trustfed.behavior import Autoencoder, Flow, alarm_threshold, featurize, observe_peers
from trustfed.committee import PostureReport, RoundInputs, run_round
from trustfed.config import Params
from trustfed.fl import local_update
from trustfed.trust import majority


@dataclass
class SimHost:
    id: str
    profile: str
    role: str                       # honest | infected | liar | poisoner | badmouth
    findings: dict
    open_ports: set
    theta_alarm: float = float("inf")
    benign_buffer: np.ndarray = field(default_factory=lambda: np.zeros((0, 6)))

    def true_score(self) -> float:
        return M.posture_score({**self.findings, **M.findings_from_ports(self.open_ports)})

    def report(self) -> PostureReport:
        if self.role == "liar":                         # claims a clean machine
            return PostureReport(0.0, [], False)
        return PostureReport(self.true_score(), sorted(self.open_ports), M.fails_closed(self.findings))


def auc(neg: np.ndarray, pos: np.ndarray) -> float:
    """Probability that an attack flow has a higher reconstruction error than a benign one."""
    allv = np.concatenate([neg, pos])
    ranks = allv.argsort().argsort() + 1
    rp = ranks[len(neg):].sum()
    return float((rp - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg)))


def make_hosts(args, rng) -> list[SimHost]:
    n = args.hosts
    ids = [f"10.0.0.{i + 1}" for i in range(n)]
    roles = ["honest"] * n
    order = rng.permutation(n)
    k = 0
    for role, cnt in (("infected", args.infected), ("liar", args.liars), ("poisoner", args.poisoners),
                      ("badmouth", args.badmouth)):
        for _ in range(cnt):
            roles[order[k]] = role
            k += 1
    hosts = []
    for i, h in enumerate(ids):
        findings, ports = S.posture_profile(rng, risky=roles[i] == "liar")
        findings.pop("firewall_off", None)
        hosts.append(SimHost(h, S.PROFILES[i % 3], roles[i], findings, ports))
    return hosts


def simulate(args, policy: str, seed: int) -> list[dict]:
    rng = np.random.default_rng(seed)
    P = Params()
    hosts = make_hosts(args, rng)
    ids = [h.id for h in hosts]
    by_id = {h.id: h for h in hosts}

    # Bootstrap model from a small public benign sample, and a fixed test set for AUC
    boot = featurize([S.benign_flow("x", S.PROFILES[i % 3], rng) for i in range(600)])
    model = Autoencoder(h=P.hidden, seed=seed)
    model.train(boot, epochs=20, lr=0.05, seed=seed)
    theta = model.get()
    test_benign = featurize([S.benign_flow("x", S.PROFILES[i % 3], rng) for i in range(1000)])
    test_attack = featurize([S.attack_flow("x", rng) for _ in range(1000)])
    for h in hosts:
        h.theta_alarm = alarm_threshold(model, boot, P.alarm_k)

    trust = {h: P.initial_trust for h in ids}
    leaders = sorted(ids)[:P.n_leaders]
    penalized: set[str] = set()
    strikes: dict[str, float] = {}
    log = []

    for r in range(1, args.rounds + 1):
        attacking = r >= args.attack_start
        model = Autoencoder(h=P.hidden).set(theta)

        # 1. traffic: each host sends flows to `fanout` random peers
        inbox: dict[str, list[Flow]] = {h: [] for h in ids}
        for h in hosts:
            peers = rng.choice([x for x in ids if x != h.id], size=min(args.fanout, len(ids) - 1), replace=False)
            for dst in peers:
                for _ in range(args.flows):
                    bad = h.role == "infected" and attacking and rng.random() < 0.4
                    inbox[dst].append(S.attack_flow(h.id, rng) if bad else S.benign_flow(h.id, h.profile, rng))

        # 2. observations, local benign buffers and updates
        trusted_now = {h for h in ids if trust[h] >= P.tau}
        bootstrap = len(trusted_now) < P.m + 1
        observations, updates = {}, {}
        for h in hosts:
            flows = inbox[h.id]
            obs = observe_peers(model, flows, h.theta_alarm)
            if h.role == "badmouth" and attacking:
                obs = {k: 1.0 for k in obs}              # slanders every peer
            observations[h.id] = obs
            ok = [f for f in flows if (bootstrap or f.src in trusted_now)]
            Xall = featurize(ok)
            X = Xall[model.errors(Xall) <= h.theta_alarm] if len(Xall) else Xall   # train on flows not flagged
            h.benign_buffer = X
            if len(Xall) >= 20:
                h.theta_alarm = alarm_threshold(model, Xall, P.alarm_k)          # robust to a few attack flows
            u = local_update(theta, X, P.hidden, P.local_steps, P.local_lr, seed=seed * 1000 + r)
            if h.role == "poisoner" and attacking:
                u = (-8.0 * u + rng.normal(0, 0.05, u.shape)).astype(np.float32)
            updates[h.id] = u

        # 3. leaders probe ports and each computes the round
        probes = {l: {h.id: sorted(h.open_ports) for h in hosts} for l in leaders}
        inp = RoundInputs(r, ids, dict(trust), {h.id: h.report() for h in hosts}, probes, observations,
                          updates, theta, set(penalized), dict(strikes))
        results = {}
        for l in leaders:
            res = run_round(inp, P, aggregator=policy)
            if args.faulty_leader_round and r == args.faulty_leader_round and l == leaders[0]:
                if by_id[l].role == "honest":
                    by_id[l].role = "faulty-leader"
                for h in hosts:                       # faulty leader whitewashes attackers
                    if h.role != "honest":
                        res.trust[h.id] = 1.0
                res.digest = "tampered-" + res.digest
            results[l] = res

        # 4. hosts adopt the f+1 majority and flag dissenting leaders
        win, faulty = majority({l: res.digest for l, res in results.items()}, P.f + 1)
        adopted = next(res for res in results.values() if res.digest == win)
        trust, theta, strikes = adopted.trust, adopted.theta, adopted.strikes
        penalized = set(faulty)
        leaders = adopted.leaders if not faulty else [l for l in adopted.leaders if l not in faulty][:P.n_leaders]

        # 5. metrics
        bad = {h.id for h in hosts if h.role in ("liar", "faulty-leader")
               or (attacking and h.role in ("infected", "poisoner"))}
        untrusted = set(adopted.untrusted)
        honest = {h.id for h in hosts if h.role == "honest"}
        tp = len(bad & untrusted); fp = len(untrusted & honest); fn = len(bad - untrusted)
        prec = tp / (tp + fp) if tp + fp else 1.0
        rec = tp / (tp + fn) if tp + fn else 1.0
        model = Autoencoder(h=P.hidden).set(theta)
        row = {"policy": policy, "seed": seed, "round": r, "attacking": attacking,
               "zone_precision": round(prec, 3), "zone_recall": round(rec, 3),
               "zone_f1": round(2 * prec * rec / (prec + rec), 3) if prec + rec else 0.0,
               "honest_blocked": fp, "detector_auc": round(auc(model.errors(test_benign), model.errors(test_attack)), 4),
               "rejected_updates": len(adopted.rejected), "faulty_leaders": ";".join(faulty),
               "leaders": ";".join(adopted.leaders),
               "roles_untrusted": json.dumps(sorted(by_id[h].role for h in untrusted))}
        log.append(row)
    return log


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--hosts", type=int, default=20)
    ap.add_argument("--rounds", type=int, default=15)
    ap.add_argument("--fanout", type=int, default=8, help="peers each host sends traffic to per round")
    ap.add_argument("--flows", type=int, default=15, help="flows per sender-receiver pair per round")
    ap.add_argument("--infected", type=int, default=2)
    ap.add_argument("--liars", type=int, default=1)
    ap.add_argument("--poisoners", type=int, default=3)
    ap.add_argument("--badmouth", type=int, default=1)
    ap.add_argument("--attack-start", type=int, default=4)
    ap.add_argument("--faulty-leader-round", type=int, default=7)
    ap.add_argument("--policy", default="all", choices=["trustfed", "fedavg", "trimmed", "all"])
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--out", default="results/sim_rounds.csv")
    args = ap.parse_args()

    policies = ["trustfed", "fedavg", "trimmed"] if args.policy == "all" else [args.policy]
    rows = [row for p in policies for s in range(args.seeds) for row in simulate(args, p, s)]
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader(); w.writerows(rows)

    print("SYNTHETIC DATA - pipeline check only, not paper results\n")
    print(f"{'policy':10} {'zone F1 (last)':>15} {'honest blocked':>15} {'AUC (last)':>11} {'AUC (min)':>10}")
    for p in policies:
        last = [r for r in rows if r["policy"] == p and r["round"] == args.rounds]
        allp = [r for r in rows if r["policy"] == p and r["attacking"]]
        print(f"{p:10} {np.mean([r['zone_f1'] for r in last]):15.3f} "
              f"{np.mean([r['honest_blocked'] for r in last]):15.2f} "
              f"{np.mean([r['detector_auc'] for r in last]):11.3f} "
              f"{min(r['detector_auc'] for r in allp):10.3f}")
    print(f"\nper-round log: {args.out}")


if __name__ == "__main__":
    main()
