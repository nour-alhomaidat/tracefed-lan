"""Trace-driven experiments on UNSW-NB15: real flow CONTENT, simulated network.

Every flow a host sends is a real UNSW-NB15 flow vector: benign hosts send benign flows sampled from
the training split; an active (infected) host sends attack flows with probability `attack_share`.
Who talks to whom, infection and dormancy are simulated as in sim/outbreak.py. The detector is
always evaluated on the TESTING split, which no host ever trains on.

Get the data (no account needed):
    git clone --depth 1 https://github.com/InitRoot/UNSW_NB15 && unzip UNSW_NB15/UNSW_NB15.zip -d unsw

Run (E0 outbreak + E3 poisoning + E6 sweep):
    python -m sim.unsw_outbreak --data unsw --seeds 5
E7, baselines and ablations (PWC-style containment, unweighted contacts, no second-order exposure,
no rollback), with 95% confidence intervals and paired permutation tests against TraceFed-LAN:
    python -m sim.unsw_outbreak --data unsw --seeds 20 --experiments E7 --out results/unsw_e7

The "pwc" policy keeps this detector and trust, and replaces exposure tracing by the containment rule
of PWC (Jhi et al., SecureComm 2007): when a host raises a new alarm (turns untrusted), every host
that accepted any inbound flow in the last --pwc-window rounds is contained (its outbound traffic is
dropped) for one round, and released when it raises no alarm itself.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import time

import numpy as np

from trustfed.behavior import Autoencoder, alarm_threshold
from trustfed.committee import PostureReport, RoundInputs, new_memory, run_round
from trustfed.config import Params
from trustfed.fl import local_update
from trustfed.realdata import FlowPool, load_unsw
from trustfed.trust import majority

SUSCEPTIBLE, IMMUNE, LATENT, ACTIVE = "S", "R", "L", "A"


def auc(neg: np.ndarray, pos: np.ndarray) -> float:
    """Mann-Whitney AUC with average ranks for ties."""
    a = np.concatenate([neg, pos])
    order = a.argsort()
    r = np.empty(len(a)); r[order] = np.arange(1, len(a) + 1)
    _, inv, cnt = np.unique(a, return_inverse=True, return_counts=True)
    r = (np.bincount(inv, weights=r) / cnt)[inv]
    return float((r[len(neg):].sum() - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg)))


def make_params(policy: str, args, **over) -> Params:
    P = Params(hidden=args.hidden, n_features=0, alarm_k=args.alarm_k, a_crit=args.a_crit, n0=args.n0,
               exposure=(policy == "tracefed"), rollback=(policy == "tracefed"),
               aggregator=getattr(args, "aggregator", "trust-krum"))
    for k, v in over.items():
        setattr(P, k, v)
    return P


def simulate(args, pool: FlowPool, policy: str, seed: int, aggregator: str | None = None,
             variant: str | None = None, **over) -> list[dict]:
    rng = np.random.default_rng(seed)
    pool.rng = np.random.default_rng(seed + 100)
    P = make_params(policy, args, **over)
    aggregator = aggregator or P.aggregator
    n = args.hosts
    ids = [f"10.0.0.{i + 1}" for i in range(n)]
    order = rng.permutation(n)
    poisoners = {ids[i] for i in order[:args.poisoners]}
    n_coll = int(round(getattr(args, "colluders", 0.0) * n))
    colluders = {ids[i] for i in order[args.poisoners:args.poisoners + n_coll]}
    insiders = poisoners | colluders           # malicious hosts: never infected, never counted as healthy
    state = {h: (SUSCEPTIBLE if (rng.random() < args.vulnerable and h not in insiders) else IMMUNE) for h in ids}
    topology = getattr(args, "topology", "random")
    hubs = [ids[i] for i in order[-4:-1]] if topology == "star" else []
    zero = ids[int(order[-1])]
    countdown, ever = {}, set()
    posture = {h: PostureReport(float(rng.uniform(1, 6)), []) for h in ids}

    model = Autoencoder(d=pool.d, h=P.hidden, seed=seed)
    boot = pool.benign(args.boot)
    model.train(boot, epochs=args.boot_epochs, lr=0.05, batch=64, seed=seed)
    theta = model.get()
    alarm = {h: alarm_threshold(model, boot, P.alarm_k) for h in ids}
    test_b, test_a = pool.benign(4000, "test"), pool.attack(4000, "test")
    trust = {h: P.initial_trust for h in ids}
    strikes, memory, blocked = {}, new_memory(), set()
    leaders = sorted(ids)[:P.n_leaders]
    log = []
    inbound_hist, prev_untrusted, contained = [], set(), set()

    for r in range(1, args.rounds + 1):
        if r == args.start:
            state[zero] = ACTIVE
            ever.add(zero)
        model = Autoencoder(d=pool.d, h=P.hidden).set(theta)

        # traffic: each host sends `flows` real flow vectors to each of `fanout` random peers
        recv = {h: {"src": [], "X": []} for h in ids}
        accepted = {h: {} for h in ids}
        new_inf = []
        for h in ids:
            if topology == "star" and h not in hubs:
                # hub-and-spoke: a client talks to one hub and, now and then, to one other client
                peers = [hubs[int(rng.integers(len(hubs)))]]
                if rng.random() < 0.3:
                    peers.append(rng.choice([x for x in ids if x != h and x not in hubs]))
            else:
                peers = rng.choice([x for x in ids if x != h], size=min(args.fanout, n - 1), replace=False)
            for dst in peers:
                is_att = (rng.random(args.flows) < args.attack_share) if state[h] == ACTIVE else np.zeros(args.flows, bool)
                X = np.where(is_att[:, None], pool.attack(args.flows), pool.benign(args.flows))
                recv[dst]["src"] += [h] * args.flows
                recv[dst]["X"].append(X)
                if h in blocked and policy != "none":
                    continue                     # dropped by the receiver's firewall (still logged)
                accepted[dst][h] = args.flows
                if is_att.any() and state[dst] == SUSCEPTIBLE and rng.random() < args.p_inf:
                    new_inf.append(dst)
        inbound_hist.append({h for h in ids if accepted[h]})
        for h in new_inf:
            if state[h] == SUSCEPTIBLE:
                state[h], countdown[h] = LATENT, args.latency
                ever.add(h)

        # each host scores what it received, reports a_ij and contacts, and trains locally
        trusted_now = {h for h in ids if trust[h] >= P.tau}
        boot_mode = len(trusted_now) < P.m + 1
        observations, updates = {}, {}
        for h in ids:
            if not recv[h]["X"]:
                observations[h] = {}
                continue
            X = np.vstack(recv[h]["X"]); src = np.array(recv[h]["src"])
            err = model.errors(X)
            flag = err > alarm[h]
            obs = {}
            for k in set(src):
                m_ = src == k
                obs[k] = float(flag[m_].mean())
                if h in colluders:            # collusion: frame healthy hosts, cover for infected ones
                    obs[k] = 0.0 if (state[k] in (LATENT, ACTIVE) or k in insiders) else 1.0
                if k in accepted[h]:
                    accepted[h][k] = [int(m_.sum()), round(float(flag[m_].sum()), 3)]
            observations[h] = obs
            ok = np.array([boot_mode or s in trusted_now for s in src])
            if ok.sum() >= 20:
                alarm[h] = alarm_threshold(model, X[ok], P.alarm_k)
            Xt = X[ok & ~flag]
            u = local_update(theta, Xt, P.hidden, P.local_steps, P.local_lr, seed=seed * 1000 + r, d=pool.d)
            if h in poisoners and r >= args.start:
                if getattr(args, "poison_mode", "scale") == "backdoor":
                    # backdoor: train on attack flows as if they were benign, so attacks reconstruct well
                    u = getattr(args, "poison_scale", 1.0) * local_update(
                        theta, pool.attack(max(len(Xt), 64)), P.hidden, P.local_steps, P.local_lr,
                        seed=seed * 1000 + r, d=pool.d)
                    u = u.astype(np.float32)
                else:
                    u = (-8.0 * u).astype(np.float32)
            updates[h] = u

        inp = RoundInputs(r, ids, dict(trust), posture, {}, observations, updates, theta, set(),
                          dict(strikes), accepted, memory)
        results = {l: run_round(inp, P, aggregator=aggregator) for l in leaders}
        win, _ = majority({l: x.digest for l, x in results.items()}, P.f + 1)
        res = next(x for x in results.values() if x.digest == win)
        trust, theta, strikes, memory, leaders = res.trust, res.theta, res.strikes, res.memory, res.leaders
        blocked = set(res.untrusted) | set(res.quarantined)
        if policy == "pwc":
            # PWC containment rule: a new alarm contains every host that received inbound traffic in
            # the vulnerability window; containment lasts one round unless renewed by a new alarm
            signs = set(res.untrusted) - prev_untrusted
            window = inbound_hist[-getattr(args, "pwc_window", 1):]
            contained = (set().union(*window) - set(res.untrusted)) if signs else set()
            blocked |= contained
            prev_untrusted = set(res.untrusted)

        for h in list(countdown):
            countdown[h] -= 1
            if countdown[h] <= 0:
                state[h] = ACTIVE
                del countdown[h]
        infected = {h for h in ids if state[h] in (LATENT, ACTIVE)}
        healthy = set(ids) - infected - insiders
        mdl = Autoencoder(d=pool.d, h=P.hidden).set(theta)
        log.append({"policy": policy, "aggregator": aggregator, "seed": seed, "round": r,
                    "ever_infected": len(ever), "active": sum(state[h] == ACTIVE for h in ids),
                    "variant": variant or policy,
                    "quarantined": len(res.quarantined) + len(contained), "untrusted": len(res.untrusted),
                    "latent_blocked": len({h for h in ids if state[h] == LATENT} & blocked),
                    "healthy_blocked": len(healthy & blocked),
                    "tp": len(infected & blocked), "fn": len(infected - blocked),
                    "fp": len(healthy & blocked), "tn": len(healthy - blocked),
                    "colluders_untrusted": len(colluders & set(res.untrusted)),
                    "poisoners_blocked": len(poisoners & blocked),
                    "rejected": len(res.rejected), "rollback": res.rolled_back_to or "",
                    "detector_auc": round(auc(mdl.errors(test_b), mdl.errors(test_a)), 4),
                    **{k: v for k, v in over.items()}})
    return log


def _t95(n: int) -> float:
    """Two-sided 95% Student t quantile for n-1 degrees of freedom (n >= 2)."""
    table = {1: 12.71, 2: 4.30, 3: 3.18, 4: 2.78, 5: 2.57, 6: 2.45, 7: 2.36, 8: 2.31, 9: 2.26, 10: 2.23,
             12: 2.18, 15: 2.13, 19: 2.09, 20: 2.09, 25: 2.06, 30: 2.04, 40: 2.02, 60: 2.00}
    df = n - 1
    return table.get(df, table[max(k for k in table if k <= df)] if df < 60 else 1.98)


def final_infected(rows, key_field, key):
    rs = [r for r in rows if r[key_field] == key]
    return {s: max(x["ever_infected"] for x in rs if x["seed"] == s) for s in sorted({r["seed"] for r in rs})}


def paired_permutation_p(a: dict, b: dict, n_perm: int = 20000, seed: int = 0) -> float:
    """Two-sided paired permutation (sign-flip) test on the mean difference over common seeds."""
    seeds = sorted(set(a) & set(b))
    d = np.array([a[s] - b[s] for s in seeds], dtype=float)
    if not len(d) or not np.any(d):
        return 1.0
    rng = np.random.default_rng(seed)
    flips = rng.choice([-1.0, 1.0], size=(n_perm, len(d)))
    null = np.abs((flips * d).mean(1))
    return max(round(float((np.sum(null >= abs(d.mean()) - 1e-12) + 1) / (n_perm + 1)), 4), 0.0001)


def paired_effect_size(a: dict, b: dict) -> float | None:
    """Cohen's d_z for paired seeds: mean difference / standard deviation of the differences."""
    seeds = sorted(set(a) & set(b))
    d = np.array([a[s] - b[s] for s in seeds], dtype=float)
    if len(d) < 2:
        return None
    sd = float(np.std(d, ddof=1))
    return round(float(d.mean() / sd), 2) if sd > 0 else (0.0 if d.mean() == 0 else None)


def _confusion(rows) -> dict:
    """Blocking as a classifier of infected hosts, pooled over rounds after the outbreak starts:
    positive = infected (latent or active), predicted positive = blocked (untrusted or quarantined)."""
    if not rows or "tp" not in rows[0]:
        return {}
    tp, fp, fn, tn = (sum(x[k] for x in rows) for k in ("tp", "fp", "fn", "tn"))
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    return {"precision": round(prec, 3), "recall": round(rec, 3),
            "f1": round(2 * prec * rec / (prec + rec), 3) if prec + rec else 0.0,
            "fpr": round(fp / (fp + tn), 3) if fp + tn else 0.0}


def summarise(rows, key_fields, rounds, start):
    groups = {}
    for r in rows:
        groups.setdefault(tuple(r[k] for k in key_fields), []).append(r)
    out = []
    for key, rs in groups.items():
        seeds = sorted({r["seed"] for r in rs})
        final = [max(x["ever_infected"] for x in rs if x["seed"] == s) for s in seeds]
        after = [x for x in rs if x["round"] >= start]
        out.append({**dict(zip(key_fields, key)),
                    "infected_final_mean": round(float(np.mean(final)), 2),
                    "infected_final_std": round(float(np.std(final)), 2),
                    "infected_final_ci95": round(float(_t95(len(final)) * np.std(final, ddof=1) / np.sqrt(len(final))), 2)
                    if len(final) > 1 else None,
                    "healthy_blocked_per_round": round(float(np.mean([x["healthy_blocked"] for x in after])), 2),
                    "latent_blocked_per_round": round(float(np.mean([x["latent_blocked"] for x in after])), 2),
                    **_confusion(after),
                    "auc_last_mean": round(float(np.mean([x["detector_auc"] for x in rs if x["round"] == rounds])), 3),
                    "auc_min": round(float(min(x["detector_auc"] for x in after)), 3)})
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", required=True, help="folder with UNSW_NB15_training-set.csv and _testing-set.csv")
    ap.add_argument("--hosts", type=int, default=30)
    ap.add_argument("--rounds", type=int, default=25)
    ap.add_argument("--fanout", type=int, default=6)
    ap.add_argument("--flows", type=int, default=20)
    ap.add_argument("--attack-share", type=float, default=0.4, help="share of an active host's flows that are attacks")
    ap.add_argument("--vulnerable", type=float, default=0.7)
    ap.add_argument("--p-inf", type=float, default=0.5)
    ap.add_argument("--latency", type=int, default=3)
    ap.add_argument("--start", type=int, default=4)
    ap.add_argument("--poisoners", type=int, default=0)
    ap.add_argument("--hidden", type=int, default=24)
    ap.add_argument("--alarm-k", type=float, default=5.0, help="tuned on validation seeds 100-119 (TUNE)")
    ap.add_argument("--n0", type=float, default=3.0, help="tuned on validation seeds 100-119 (TUNE)")
    ap.add_argument("--a-crit", type=float, default=0.25, help="tuned on validation seeds 100-119 (TUNE)")
    ap.add_argument("--boot", type=int, default=20000)
    ap.add_argument("--boot-epochs", type=int, default=20)
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--experiments", default="E0,E3,E6", help="any of E0,E2,E3,E3b,E3c,E6,E7,E8,E10,E11,TUNE,SENS,EXPM,PARETO")
    ap.add_argument("--pwc-window", type=int, default=1, help="PWC vulnerability window, in rounds")
    ap.add_argument("--colluders", type=float, default=0.0, help="share of hosts that collude (E2)")
    ap.add_argument("--topology", default="random", choices=("random", "star"))
    ap.add_argument("--poison-mode", default="scale", choices=("scale", "backdoor"))
    ap.add_argument("--poison-scale", type=float, default=1.0)
    ap.add_argument("--aggregator", default="trust-krum",
                    help="trust-krum (paper), trustfed (earlier: screening + trust-weighted trimmed mean), ...")
    ap.add_argument("--val-seeds", default="100,101", help="validation seeds for TUNE")
    ap.add_argument("--out", default="results/unsw")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    t0 = time.time()
    pool = load_unsw(a.data)
    print(f"UNSW-NB15 loaded: {pool.d} features, {len(pool.bt)} benign / {len(pool.at)} attack training flows, "
          f"{len(pool.bv)} / {len(pool.av)} test flows")
    exps = set(a.experiments.split(","))
    summary = {}

    if "E0" in exps:
        rows = [x for p in ("none", "trustfed", "tracefed") for s in range(a.seeds) for x in simulate(a, pool, p, s)]
        summary["E0"] = summarise(rows, ["policy"], a.rounds, a.start)
        _write(os.path.join(a.out, "E0_rounds.csv"), rows)
        curve = {}
        for p in ("none", "trustfed", "tracefed"):
            curve[p] = [round(float(np.mean([x["ever_infected"] for x in rows if x["policy"] == p and x["round"] == t])), 2)
                        for t in range(1, a.rounds + 1)]
        summary["E0_curve"] = curve
        _print("E0 outbreak (UNSW-NB15 flows)", summary["E0"])

    if "E3" in exps:
        b = argparse.Namespace(**{**vars(a), "poisoners": max(a.poisoners, 6)})
        rows = [x for agg in ("fedavg", a.aggregator) for s in range(a.seeds)
                for x in simulate(b, pool, "tracefed", s, aggregator=agg)]
        summary["E3"] = summarise(rows, ["aggregator"], a.rounds, a.start)
        _write(os.path.join(a.out, "E3_rounds.csv"), rows)
        _print(f"E3 poisoning, {b.poisoners} of {a.hosts} hosts send -8x updates", summary["E3"])

    if "E6" in exps:
        rows = [x for th in (0.3, 0.5, 0.7, 0.9) for s in range(a.seeds)
                for x in simulate(a, pool, "tracefed", s, theta_e=th)]
        summary["E6"] = summarise(rows, ["theta_e"], a.rounds, a.start)
        _write(os.path.join(a.out, "E6_rounds.csv"), rows)
        _print("E6 sweep of the quarantine threshold theta_E", summary["E6"])

    if "E7" in exps:
        variants = [("none", "none", {}), ("trustfed", "trustfed", {}), ("pwc", "pwc", {}),
                    ("tracefed", "tracefed", {}),
                    ("tracefed-unweighted", "tracefed", {"eps_benign": 1.0}),
                    ("tracefed-no-second-order", "tracefed", {"second_order": 0.0}),
                    ("tracefed-no-rollback", "tracefed", {"rollback": False})]
        rows = [x for name, pol, over in variants for s in range(a.seeds)
                for x in simulate(a, pool, pol, s, variant=name, **over)]
        for x in rows:   # keep one column set for the CSV
            for k in ("eps_benign", "second_order", "rollback"):
                x.setdefault(k, "")
        summary["E7"] = summarise(rows, ["variant"], a.rounds, a.start)
        def healthy(v):   # per seed: mean healthy hosts blocked per round after the outbreak starts
            rs = [x for x in rows if x["variant"] == v and x["round"] >= a.start]
            return {s: float(np.mean([x["healthy_blocked"] for x in rs if x["seed"] == s])) for s in {x["seed"] for x in rs}}
        ref, ref_h = final_infected(rows, "variant", "tracefed"), healthy("tracefed")
        for row in summary["E7"]:
            if row["variant"] != "tracefed":
                row["p_infected_vs_tracefed"] = paired_permutation_p(final_infected(rows, "variant", row["variant"]), ref)
                row["d_infected_vs_tracefed"] = paired_effect_size(final_infected(rows, "variant", row["variant"]), ref)
                row["p_healthy_vs_tracefed"] = paired_permutation_p(healthy(row["variant"]), ref_h)
                row["d_healthy_vs_tracefed"] = paired_effect_size(healthy(row["variant"]), ref_h)
        summary["E7_curve"] = {name: [round(float(np.mean([x["ever_infected"] for x in rows
                                                           if x["variant"] == name and x["round"] == t])), 2)
                                      for t in range(1, a.rounds + 1)] for name, _, _ in variants}
        _write(os.path.join(a.out, "E7_rounds.csv"), rows)
        _print("E7 baselines and ablations (p = paired permutation test vs tracefed; 0.0001 is the smallest reported)",
               summary["E7"])

    if "E8" in exps:
        # sensitivity to the worm model: infection probability per accepted attack contact, latent period
        settings = [(0.2, 3), (0.5, 3), (0.8, 3), (0.5, 1), (0.5, 5)]
        rows = []
        for p_inf, lat in settings:
            b = argparse.Namespace(**{**vars(a), "p_inf": p_inf, "latency": lat})
            for pol in ("none", "trustfed", "tracefed"):
                for s in range(a.seeds):
                    for x in simulate(b, pool, pol, s):
                        x["p_inf"], x["latency"] = p_inf, lat
                        rows.append(x)
        summary["E8"] = summarise(rows, ["p_inf", "latency", "policy"], a.rounds, a.start)
        for row in summary["E8"]:
            if row["policy"] != "tracefed":
                sub = [x for x in rows if x["p_inf"] == row["p_inf"] and x["latency"] == row["latency"]]
                row["d_vs_tracefed"] = paired_effect_size(final_infected(sub, "policy", row["policy"]),
                                                          final_infected(sub, "policy", "tracefed"))
                row["p_vs_tracefed"] = paired_permutation_p(final_infected(sub, "policy", row["policy"]),
                                                            final_infected(sub, "policy", "tracefed"))
        _write(os.path.join(a.out, "E8_rounds.csv"), rows)
        _print("E8 sensitivity to the worm model (p_inf, latent rounds)", summary["E8"])

    def sweep(name, title, settings, policies, keys, label, aggregators=None):
        aggregators = aggregators or (a.aggregator,)
        rows = []
        for setting in settings:
            b = argparse.Namespace(**{**vars(a), **setting["args"]})
            for pol in policies:
                for agg in aggregators:
                    for s in range(a.seeds):
                        for x in simulate(b, pool, pol, s, aggregator=agg, **setting.get("over", {})):
                            x.update({k: setting["tag"].get(k, "") for k in keys})
                            rows.append(x)
        summary[name] = summarise(rows, keys + ["policy", "aggregator"], a.rounds, a.start)
        for row in summary[name]:
            if row["policy"] != "tracefed" or row["aggregator"] != label:
                same = [x for x in rows if all(x[k] == row[k] for k in keys)]
                ref = final_infected([x for x in same if x["aggregator"] == label], "policy", "tracefed")
                if ref:
                    cand = final_infected([x for x in same if x["aggregator"] == row["aggregator"]], "policy", row["policy"])
                    row["p_vs_tracefed"] = paired_permutation_p(cand, ref)
                    row["d_vs_tracefed"] = paired_effect_size(cand, ref)
        for x in rows:
            for k in ("eps_benign", "second_order", "rollback", "max_quarantine_share", "p_inf", "latency"):
                x.setdefault(k, "")
        _write(os.path.join(a.out, f"{name}_rounds.csv"), rows)
        _print(title, summary[name])

    if "E2" in exps:
        sweep("E2", "E2 collusion: a share of hosts frames healthy peers and covers for infected ones",
              [{"args": {"colluders": c}, "tag": {"colluders": c}} for c in (0.0, 0.1, 0.2, 0.3, 0.4)],
              ("trustfed", "tracefed"), ["colluders"], a.aggregator)
    if "E10" in exps:
        sweep("E10", "E10 topology: random peers with fanout 2-10, and hub-and-spoke",
              [{"args": {"fanout": f}, "tag": {"topology": f"random-{f}"}} for f in (2, 4, 6, 10)]
              + [{"args": {"topology": "star"}, "tag": {"topology": "star"}}],
              ("none", "trustfed", "tracefed"), ["topology"], a.aggregator)
    if "E11" in exps:
        sweep("E11", "E11 cap on the share of hosts quarantined at once",
              [{"args": {}, "over": {"max_quarantine_share": c}, "tag": {"cap": c}} for c in (0.0, 0.2, 0.1, 0.05)],
              ("tracefed",), ["cap"], a.aggregator)
    if "E3b" in exps:
        sweep("E3b", "E3b poisoning variants x aggregators (6 poisoners)",
              [{"args": {"poisoners": 6, "poison_mode": "scale"}, "tag": {"poison": "scale-8"}},
               {"args": {"poisoners": 6, "poison_mode": "backdoor", "poison_scale": 1.0}, "tag": {"poison": "backdoor-x1"}},
               {"args": {"poisoners": 6, "poison_mode": "backdoor", "poison_scale": 5.0}, "tag": {"poison": "backdoor-x5"}}],
              ("tracefed",), ["poison"], a.aggregator,
              aggregators=("fedavg", "trimmed", "krum", "trustfed", "trust-krum"))
    if "E3c" in exps:
        sweep("E3c", "E3c trust decides who trains, a robust rule decides how (trust-trimmed, trust-krum)",
              [{"args": {"poisoners": 0}, "tag": {"poison": "none"}},
               {"args": {"poisoners": 6, "poison_mode": "scale"}, "tag": {"poison": "scale-8"}},
               {"args": {"poisoners": 6, "poison_mode": "backdoor", "poison_scale": 5.0}, "tag": {"poison": "backdoor-x5"}}],
              ("tracefed",), ["poison"], a.aggregator,
              aggregators=("trustfed", "trust-trimmed", "trust-krum", "trimmed", "krum"))

    if "PARETO" in exps:
        # operating-point sweep: every policy over the same grid of detector settings (alarm k, a_c), so
        # containment and cost are compared along each policy's whole trade-off curve, not at one point.
        # PWC is run with vulnerability windows of 1 and 3 rounds (its own knob). Resumable per setting.
        variants = [("detection-only", "trustfed", {}, 1), ("pwc-w1", "pwc", {}, 1), ("pwc-w3", "pwc", {}, 3),
                    ("tracefed", "tracefed", {}, 1), ("tracefed-unweighted", "tracefed", {"eps_benign": 1.0}, 1)]
        grid = [(k, ac) for ac in (0.10, 0.25) for k in (2.0, 3.0, 4.0, 5.0, 6.0)]
        part_dir = os.path.join(a.out, "pareto_parts")
        os.makedirs(part_dir, exist_ok=True)
        rows = []
        for k, ac in grid:
            part = os.path.join(part_dir, f"k{k:g}_ac{ac:g}.json")
            if os.path.exists(part):
                with open(part) as fh:
                    rows += json.load(fh)
                continue
            sub = []
            for name, pol, over, win in variants:
                b = argparse.Namespace(**{**vars(a), "alarm_k": k, "a_crit": ac, "pwc_window": win})
                for s in range(a.seeds):
                    for x in simulate(b, pool, pol, s, variant=name, **over):
                        x.update({"alarm_k": k, "a_crit": ac})
                        x.setdefault("eps_benign", "")
                        sub.append(x)
            with open(part, "w") as fh:
                json.dump(sub, fh)
            rows += sub
            print(f"  PARETO k={k:g} a_c={ac:g} done ({time.time() - t0:.0f}s)", flush=True)
        summary["PARETO"] = summarise(rows, ["alarm_k", "a_crit", "variant"], a.rounds, a.start)

        def per_seed(sub, v):
            fin = final_infected(sub, "variant", v)
            rs = [x for x in sub if x["variant"] == v and x["round"] >= a.start]
            hb = {s: float(np.mean([x["healthy_blocked"] for x in rs if x["seed"] == s])) for s in fin}
            return fin, hb
        for row in summary["PARETO"]:          # paired tests against TraceFed-LAN at the SAME detector setting
            if row["variant"] == "tracefed":
                continue
            sub = [x for x in rows if x["alarm_k"] == row["alarm_k"] and x["a_crit"] == row["a_crit"]]
            ref, ref_h = per_seed(sub, "tracefed")
            cand, cand_h = per_seed(sub, row["variant"])
            row["p_infected_vs_tracefed"] = paired_permutation_p(cand, ref)
            row["p_healthy_vs_tracefed"] = paired_permutation_p(cand_h, ref_h)
        pts = {}
        for row in summary["PARETO"]:
            pts.setdefault(row["variant"], []).append((row["infected_final_mean"], row["healthy_blocked_per_round"],
                                                       row["alarm_k"], row["a_crit"]))
        front = {v: sorted([p for p in ps if not any(q[0] <= p[0] and q[1] <= p[1] and q[:2] != p[:2] for q in ps)])
                 for v, ps in pts.items()}
        summary["PARETO_front"] = {v: [{"infected": p[0], "healthy_blocked": p[1], "alarm_k": p[2], "a_crit": p[3]}
                                       for p in ps] for v, ps in front.items()}
        # cost of reaching a containment target: fewest healthy hosts blocked among settings that keep the
        # outbreak at or below the target (None = the policy never reaches it on this grid)
        targets = (2.0, 3.0, 4.0, 6.0, 10.0)
        summary["PARETO_cost_at_target"] = {v: {f"<={t:g}": (min((p[1] for p in ps if p[0] <= t), default=None))
                                                for t in targets} for v, ps in pts.items()}
        # dominance: TraceFed-LAN points that are at least as good on both axes as each baseline point
        dom = {}
        for v, ps in pts.items():
            if v == "tracefed":
                continue
            dom[v] = sum(any(q[0] <= p[0] and q[1] <= p[1] for q in pts["tracefed"]) for p in ps)
        summary["PARETO_dominated_by_tracefed"] = {v: f"{n}/{len(pts[v])}" for v, n in dom.items()}
        _write(os.path.join(a.out, "PARETO_rounds.csv"), rows)
        _print("PARETO every policy over the same detector settings (k, a_c)", summary["PARETO"])
        print("  Pareto fronts:", json.dumps(summary["PARETO_front"]))
        print("  Healthy hosts blocked per round to keep infections at or below a target:",
              json.dumps(summary["PARETO_cost_at_target"]))
        print("  Baseline settings dominated by some TraceFed-LAN setting:", summary["PARETO_dominated_by_tracefed"])

    if "EXPM" in exps:   # exposure-model ablation: A retrospective (paper), B concurrent, C cumulative
        models = (("A-retrospective", "retrospective"), ("B-concurrent", "concurrent"), ("C-cumulative", "cumulative"))
        settings = [(0.5, 3), (0.2, 3), (0.5, 5)]
        rows = []
        for p_inf, lat in settings:
            b = argparse.Namespace(**{**vars(a), "p_inf": p_inf, "latency": lat})
            for s in range(a.seeds):
                for x in simulate(b, pool, "trustfed", s):
                    x.update({"p_inf": p_inf, "latency": lat, "model": "detection-only"}); rows.append(x)
            for name, m in models:
                for s in range(a.seeds):
                    for x in simulate(b, pool, "tracefed", s, exposure_model=m):
                        x.update({"p_inf": p_inf, "latency": lat, "model": name}); rows.append(x)
        summary["EXPM"] = summarise(rows, ["p_inf", "latency", "model"], a.rounds, a.start)
        def healthy(sub, v):
            rs = [x for x in sub if x["model"] == v and x["round"] >= a.start]
            return {s: float(np.mean([x["healthy_blocked"] for x in rs if x["seed"] == s])) for s in {x["seed"] for x in rs}}
        for row in summary["EXPM"]:
            if row["model"] in ("A-retrospective",):
                continue
            sub = [x for x in rows if x["p_inf"] == row["p_inf"] and x["latency"] == row["latency"]]
            ref, ref_h = final_infected(sub, "model", "A-retrospective"), healthy(sub, "A-retrospective")
            cand, cand_h = final_infected(sub, "model", row["model"]), healthy(sub, row["model"])
            row["p_infected_vs_A"] = paired_permutation_p(cand, ref)
            row["d_infected_vs_A"] = paired_effect_size(cand, ref)
            row["p_healthy_vs_A"] = paired_permutation_p(cand_h, ref_h)
            row["d_healthy_vs_A"] = paired_effect_size(cand_h, ref_h)
        _write(os.path.join(a.out, "EXPM_rounds.csv"), rows)
        _print("EXPM exposure-model ablation (A = paper; p = paired permutation test vs A)", summary["EXPM"])

    if "TUNE" in exps:   # the grid used to choose k, a_c and n0, on validation seeds only
        vseeds = [int(x) for x in a.val_seeds.split(",")]
        rows = []
        for k in (3.0, 4.0, 5.0):          # selection rule: fewest infected hosts with TraceFed-LAN; among the
            for ac in (0.10, 0.15, 0.25):  # cells whose 95% CI overlaps the best, fewest healthy hosts blocked
                b = argparse.Namespace(**{**vars(a), "alarm_k": k, "a_crit": ac})
                for s in vseeds:
                    for x in simulate(b, pool, "trustfed", s):
                        x.update({"alarm_k": k, "a_crit": ac, "n0": ""}); rows.append(x)
                for n0 in (3.0, 6.0, 10.0):
                    b.n0 = n0
                    for s in vseeds:
                        for x in simulate(b, pool, "tracefed", s):
                            x.update({"alarm_k": k, "a_crit": ac, "n0": n0}); rows.append(x)
        summary["TUNE"] = summarise(rows, ["alarm_k", "a_crit", "n0", "policy"], a.rounds, a.start)
        _write(os.path.join(a.out, "TUNE_rounds.csv"), rows)
        _print(f"TUNE grid on validation seeds {vseeds}", summary["TUNE"])

    if "SENS" in exps:   # one-at-a-time sensitivity of the remaining parameters, on validation seeds
        vseeds = [int(x) for x in a.val_seeds.split(",")]
        grid = {"alpha": (0.3, 0.7), "lam": (0.5, 0.9), "tau": (0.5, 0.7), "m": (1, 5),
                "window": (2, 5), "b_symptom": (0.3, 0.7), "quarantine_rounds": (2, 8),
                "eps_benign": (0.0, 0.1), "second_order": (0.0, 0.6)}
        both = {"alpha", "lam", "tau", "m"}          # parameters that also change detection alone
        rows = []
        def run(pol, name, val, over):
            for s in vseeds:
                for x in simulate(a, pool, pol, s, **over):
                    x.update({"param": name, "value": val}); rows.append(x)
        for pol in ("trustfed", "tracefed"):
            run(pol, "default", "", {})
        for name, vals in grid.items():
            for v in vals:
                for pol in (("trustfed", "tracefed") if name in both else ("tracefed",)):
                    run(pol, name, v, {name: v})
        summary["SENS"] = summarise(rows, ["param", "value", "policy"], a.rounds, a.start)
        _print(f"SENS one-at-a-time sensitivity on validation seeds {vseeds}", summary["SENS"])
        _write(os.path.join(a.out, "SENS_rounds.csv"), rows)

    summary["config"] = {k: v for k, v in vars(a).items()}
    with open(os.path.join(a.out, "summary.json"), "w") as fh:
        json.dump(summary, fh, indent=1)
    print(f"\ndone in {time.time() - t0:.0f}s; results in {a.out}")


def _write(path, rows):
    with open(path, "w", newline="") as fh:
        fields = list(dict.fromkeys(k for r in rows for k in r))      # union of columns, in order
        w = csv.DictWriter(fh, fieldnames=fields, restval=""); w.writeheader(); w.writerows(rows)


def _print(title, rows):
    print(f"\n{title}")
    for r in rows:
        print("  " + "  ".join(f"{k}={v}" for k, v in r.items()))


if __name__ == "__main__":
    main()
