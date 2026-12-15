"""Replay the FULL UNSW-NB15 capture through TraceFed-LAN: real hosts, real IP addresses, real timing.

Nothing about the network is simulated here: every flow is a real record (source IP, destination IP,
start time, 42 features, label), replayed in time order in windows of `--window` seconds. Each
receiving host scores the flows it received with the shared detector, reports to the leaders, and
from the next window drops flows from untrusted (and, with tracing, quarantined) senders.

  Day 1 (2015-01-22): benign flows bootstrap the detector and fit the feature scaler.
  Day 2 (2015-02-18): replayed and evaluated (no time overlap with day 1).

Data: UNSW-NB15_1.csv ... UNSW-NB15_4.csv and NUSW-NB15_features.csv, from the official site
(https://research.unsw.edu.au/projects/unsw-nb15-dataset) or the GitHub mirror
jamshaid120/UNSW_NB15-Complete-dataset (Git LFS; files verified against their SHA-256).

    python -m sim.unsw_replay --data unsw_full --window 300
"""
from __future__ import annotations

import argparse
import json
import os
import time
from collections import Counter

import numpy as np
import pandas as pd

from trustfed.behavior import Autoencoder, alarm_threshold
from trustfed.committee import PostureReport, RoundInputs, new_memory, run_round
from trustfed.config import Params
from trustfed.fl import local_update
from trustfed.trust import majority

DAY1 = (1421927377, 1421972724)
DAY2 = (1424219008, 1424262068)
NON_FEATURES = {"srcip", "sport", "dstip", "dsport", "stime", "ltime", "attack_cat", "label"}
CATEGORICAL = ("proto", "state", "service")


def load_full(folder: str) -> pd.DataFrame:
    names = [l.split(",")[1].strip().lower().replace(" ", "")
             for l in open(os.path.join(folder, "NUSW-NB15_features.csv"), encoding="latin-1").read().splitlines()[1:]]
    parts = [pd.read_csv(os.path.join(folder, f"UNSW-NB15_{i}.csv"), header=None, names=names,
                         low_memory=False, encoding="latin-1") for i in range(1, 5)]
    df = pd.concat(parts, ignore_index=True)
    for c in ("srcip", "dstip"):
        df[c] = df[c].astype(str).str.replace("﻿", "").str.replace("ï»¿", "").str.strip()
    df["attack_cat"] = df["attack_cat"].fillna("Normal").astype(str).str.strip().replace({"Backdoors": "Backdoor"})
    df["label"] = df["label"].astype(int)
    for c in CATEGORICAL:
        df[c] = df[c].astype(str).str.strip()
    # unicast hosts only (drop broadcast, multicast, loopback)
    bad = lambda s: s.str.startswith("224.") | s.str.endswith(".255") | s.str.startswith("127.")
    return df[~bad(df.srcip) & ~bad(df.dstip)].sort_values("stime", kind="stable").reset_index(drop=True)


class Encoder:
    """log1p + z-score on numeric features, one-hot (x3) of the top categorical values; fitted on day-1 benign."""

    def __init__(self, ref: pd.DataFrame, top_k: int = 8):
        self.num = [c for c in ref.columns if c not in NON_FEATURES and c not in CATEGORICAL]
        self.top = {c: [v for v, _ in Counter(ref[c]).most_common(top_k)] for c in CATEGORICAL}
        X = self._num(ref)
        self.mu, self.sd = X.mean(0), X.std(0) + 1e-6

    def _num(self, df):
        X = df[self.num].apply(pd.to_numeric, errors="coerce").fillna(0).to_numpy(dtype=np.float64)
        return np.log1p(np.clip(X, 0, None))

    def __call__(self, df: pd.DataFrame) -> np.ndarray:
        Z = np.clip((self._num(df) - self.mu) / self.sd, -10, 10)
        O = np.column_stack([(df[c].to_numpy() == v).astype(float) for c in CATEGORICAL for v in self.top[c]])
        return np.hstack([Z, 3 * O]).astype(np.float32)


INFECTIOUS = {"Exploits", "Worms", "Backdoor", "Shellcode"}


def replay(day: pd.DataFrame, X: np.ndarray, theta0: np.ndarray, alarm0: float, policy: str, args,
           worm_seed: int | None = None, agents: set | None = None, return_drop: bool = False,
           worm_pool: np.ndarray | None = None, worm_start: int = 0) -> dict:
    """With worm_seed set, a worm also spreads along the REAL contact graph: a vulnerable host that
    accepts an infectious flow (Exploits, Worms, Backdoor, Shellcode) is infected with probability
    p_inf, stays dormant for `latency` rounds, then a share of its REAL outgoing flows is replaced by
    real infectious attack flows from the capture, sent to the hosts it actually talks to.

    agents: hosts that run the agent (None = every address in the capture). Other addresses are only
    observed: they send and receive flows, but never report, train, enforce or sit on the committee.

    worm_pool: feature vectors of infectious flows taken from another capture (e.g. attack-free traffic
    with a worm injected); the worm then starts on one random vulnerable agent at round `worm_start`.
    policy "pwc": detection-only trust plus PWC's containment rule (every agent that accepted any flow
    in the round of a new alarm is contained for the next round)."""
    P = Params(hidden=args.hidden, alarm_k=args.alarm_k, a_crit=args.a_crit, n0=args.n0, theta_e=args.theta_e,
               grad_clip=getattr(args, "grad_clip", 0.0), m=getattr(args, "min_observers", 3),
               exposure=(policy == "tracefed"), rollback=(policy == "tracefed"))
    hosts = sorted(set(day.srcip) | set(day.dstip))
    attackers = set(day.loc[day.label == 1, "srcip"])
    posture = {h: PostureReport(2.5, []) for h in hosts}          # no posture data in UNSW-NB15: held constant
    theta, alarm = theta0.copy(), {h: alarm0 for h in hosts}
    trust = {h: P.initial_trust for h in hosts}
    strikes, memory, blocked = {}, new_memory(), set()
    agent_hosts = [h for h in hosts if agents is None or h in agents]
    leaders = agent_hosts[:P.n_leaders]
    w = ((day.stime.to_numpy() - day.stime.min()) // args.window).astype(int)
    src, dst = day.srcip.to_numpy(), day.dstip.to_numpy()
    lab = day.label.to_numpy().copy()
    cat = day.attack_cat.to_numpy()
    infectious = np.isin(cat, list(INFECTIOUS)) & (lab == 1)
    rows, first_isolated, benign_ever = [], {}, set()
    enforcing = np.ones(len(day), bool) if agents is None else np.isin(dst, list(agents))
    drop_all = np.zeros(len(day), bool)
    worm = worm_seed is not None
    if worm:
        wr = np.random.default_rng(worm_seed)
        X = X.copy()
        pool = np.flatnonzero(infectious) if worm_pool is None else np.arange(len(worm_pool))
        vulnerable = {h for h in hosts if h not in attackers and wr.random() < args.vulnerable}
        state, countdown, ever = {}, {}, set()
        zero = None
        if worm_pool is not None:
            cands = sorted(v for v in vulnerable if v in agent_hosts)
            zero = cands[int(wr.integers(len(cands)))] if cands else None
    prev_untrusted, contained = set(), set()
    for r in range(w.max() + 1):
        idx = np.flatnonzero(w == r)
        if len(idx) == 0:
            continue
        if worm and zero is not None and r == worm_start:
            state[zero] = "A"; ever.add(zero)
        if worm:   # active infected hosts turn part of their real outgoing flows into real infectious flows
            act = np.array([state.get(s_) == "A" for s_ in src[idx]])
            sel = idx[act & (wr.random(len(idx)) < args.attack_share)]
            if len(sel):
                pick = wr.choice(pool, len(sel))
                X[sel] = X[pick] if worm_pool is None else worm_pool[pick]
                lab[sel] = 1; infectious[sel] = True
        model = Autoencoder(d=X.shape[1], h=P.hidden).set(theta)
        err = model.errors(X[idx])
        drop = np.array([s in blocked for s in src[idx]]) if policy != "none" else np.zeros(len(idx), bool)
        drop &= enforcing[idx]
        drop_all[idx] = drop
        if worm:   # infection through accepted infectious flows, along the real contact graph
            sources = attackers | {h for h, st in state.items() if st == "A"}
            hit = idx[~drop & infectious[idx] & np.isin(src[idx], list(sources))]
            for h in sorted(set(dst[hit])):   # sorted: rng draws must not depend on hash order
                if h in vulnerable and h not in state and wr.random() < args.p_inf:
                    state[h], countdown[h] = "L", args.latency
                    ever.add(h)
        observations, contacts, updates = {}, {}, {}
        trusted_now = {h for h in hosts if trust[h] >= P.tau}
        boot = len(trusted_now) < P.m + 1
        dsts = dst[idx]
        for h in np.unique(dsts):
            if agents is not None and h not in agents:
                continue
            mh = dsts == h
            s_h, e_h, d_h, Xi = src[idx][mh], err[mh], drop[mh], idx[mh]
            flag = e_h > alarm[h]
            obs, con = {}, {}
            for k in np.unique(s_h):
                mk = s_h == k
                obs[k] = float(flag[mk].mean())
                acc = mk & ~d_h
                if acc.any():
                    con[k] = [int(acc.sum()), int((flag & acc).sum())]
            observations[h], contacts[h] = obs, con
            ok = np.array([boot or s in trusted_now for s in s_h]) & ~d_h
            if ok.sum() >= 20:
                alarm[h] = alarm_threshold(model, X[Xi[ok]], P.alarm_k)
                train = Xi[ok & ~flag]
                if len(train) > args.max_train:
                    train = np.random.default_rng(r).choice(train, args.max_train, replace=False)
                updates[h] = local_update(theta, X[train], P.hidden, P.local_steps, P.local_lr, seed=r, d=X.shape[1],
                                          clip=P.grad_clip or None)
        inp = RoundInputs(r, hosts, dict(trust), posture, {}, observations, updates, theta, set(),
                          dict(strikes), contacts, memory)
        results = {l: run_round(inp, P) for l in leaders}
        win, _ = majority({l: x.digest for l, x in results.items()}, P.f + 1)
        res = next(x for x in results.values() if x.digest == win)
        trust, theta, strikes, memory, leaders = res.trust, res.theta, res.strikes, res.memory, res.leaders
        if agents is not None:
            # only agents can lead: keep the elected ones, refill from the remaining agents by trust
            leaders = [l for l in leaders if l in agents]
            leaders += sorted((h for h in agent_hosts if h not in leaders),
                              key=lambda h: -trust[h])[:P.n_leaders - len(leaders)]
        for a in attackers & set(res.untrusted):
            first_isolated.setdefault(a, r)
        benign_ever |= set(res.untrusted) - attackers
        rows.append({"round": r, "flows": len(idx), "attack_flows": int(lab[idx].sum()),
                     "attack_blocked": int((drop & (lab[idx] == 1)).sum()),
                     "benign_flows": int((lab[idx] == 0).sum()),
                     "benign_blocked": int((drop & (lab[idx] == 0)).sum()),
                     "benign_host_flows": int(np.isin(src[idx], list(attackers), invert=True).sum()),
                     "benign_host_flows_blocked": int((drop & np.isin(src[idx], list(attackers), invert=True)).sum()),
                     "attackers_untrusted": len(attackers & set(res.untrusted)),
                     "benign_untrusted": len(set(res.untrusted) - attackers),
                     "quarantined": len(res.quarantined) + len(contained), "quarantined_list": ",".join(res.quarantined),
                     "rejected": len(res.rejected)})
        blocked = set(res.untrusted) | set(res.quarantined)
        if policy == "pwc":
            signs = set(res.untrusted) - prev_untrusted
            got = set(dst[idx[~drop]]) & set(agent_hosts)
            contained = (got - set(res.untrusted)) if signs else set()
            blocked |= contained
            prev_untrusted = set(res.untrusted)
        if worm:
            for h in list(countdown):
                countdown[h] -= 1
                if countdown[h] <= 0:
                    state[h] = "A"; del countdown[h]
            rows[-1]["ever_infected"] = len(ever)
            rows[-1]["latent_blocked"] = len({h for h, st in state.items() if st == "L"} & blocked)
    tot = lambda k: sum(x[k] for x in rows)
    first_attack = {a: int(w[(src == a) & (lab == 1)].min()) for a in attackers}
    return {"policy": policy, "rounds": len(rows), "hosts": len(hosts), "attackers": sorted(attackers),
            "attack_flows": tot("attack_flows"), "attack_blocked": tot("attack_blocked"),
            "attack_blocked_pct": round(100 * tot("attack_blocked") / max(tot("attack_flows"), 1), 2),
            "benign_flows": tot("benign_flows"), "benign_blocked": tot("benign_blocked"),
            "benign_blocked_pct": round(100 * tot("benign_blocked") / max(tot("benign_flows"), 1), 3),
            "healthy_host_flows": tot("benign_host_flows"),
            "healthy_host_flows_blocked": tot("benign_host_flows_blocked"),
            "healthy_host_flows_blocked_pct": round(100 * tot("benign_host_flows_blocked") / max(tot("benign_host_flows"), 1), 3),
            "minutes_to_isolate": {a: (round((first_isolated[a] - first_attack[a] + 1) * args.window / 60, 1)
                                       if a in first_isolated else None) for a in sorted(attackers)},
            "benign_hosts_ever_untrusted": sorted(benign_ever),
            "mean_benign_untrusted_per_round": round(float(np.mean([x["benign_untrusted"] for x in rows])), 2),
            "mean_quarantined_per_round": round(float(np.mean([x["quarantined"] for x in rows])), 2),
            **({"worm_seed": worm_seed, "vulnerable": len(vulnerable), "ever_infected": len(ever),
                "ever_infected_hosts": sorted(ever), "patient_zero": zero,
                "infected_curve": [x.get("ever_infected", 0) for x in rows]} if worm else {}),
            "per_round": rows, **({"drop_mask": drop_all} if return_drop else {})}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", required=True)
    ap.add_argument("--window", type=int, default=300, help="round length in seconds")
    ap.add_argument("--hidden", type=int, default=24)
    ap.add_argument("--alarm-k", type=float, default=5.0, help="tuned on UNSW-NB15 validation seeds 100-119 (TUNE)")
    ap.add_argument("--a-crit", type=float, default=0.25)
    ap.add_argument("--n0", type=float, default=3.0)
    ap.add_argument("--theta-e", type=float, default=0.5)
    ap.add_argument("--boot", type=int, default=50000)
    ap.add_argument("--max-train", type=int, default=2000, help="cap on local training flows per host per round")
    ap.add_argument("--grad-clip", type=float, default=0.0, help="max L2 norm of each local SGD step (0 = off)")
    ap.add_argument("--policies", default="none,trustfed,tracefed")
    ap.add_argument("--worm-seeds", type=int, default=0,
                    help="worm over the real contact graph; degenerate on UNSW-NB15 (victims only talk "
                         "back to the attackers, so no lateral spread is possible)")
    ap.add_argument("--vulnerable", type=float, default=0.7)
    ap.add_argument("--p-inf", type=float, default=0.3)
    ap.add_argument("--latency", type=int, default=3, help="rounds a new infection stays dormant")
    ap.add_argument("--attack-share", type=float, default=0.4)
    ap.add_argument("--out", default="results/unsw_replay")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    t0 = time.time()
    df = load_full(a.data)
    d1 = df[(df.stime >= DAY1[0]) & (df.stime <= DAY1[1])]
    d2 = df[(df.stime >= DAY2[0]) & (df.stime <= DAY2[1])].reset_index(drop=True)
    ref = d1[d1.label == 0]
    enc = Encoder(ref)
    boot = enc(ref.sample(min(a.boot, len(ref)), random_state=0))
    model = Autoencoder(d=boot.shape[1], h=a.hidden, seed=0)
    model.train(boot, epochs=20, lr=0.05, batch=64, seed=0)
    alarm0 = alarm_threshold(model, boot, a.alarm_k)
    X2 = enc(d2)
    print(f"loaded {len(df):,} flows in {time.time() - t0:.0f}s; day 2: {len(d2):,} flows, "
          f"{int(d2.label.sum()):,} attacks, {d2.srcip.nunique()} sources; features {X2.shape[1]}")
    lab = d2.label.to_numpy()
    def auc(m):
        """Mann-Whitney AUC of reconstruction error, attack vs benign, average ranks for ties."""
        e = m.errors(X2)
        allv = np.concatenate([e[lab == 0], e[lab == 1]]); n0_, n1_ = int((lab == 0).sum()), int((lab == 1).sum())
        o = allv.argsort(); rk = np.empty(len(allv)); rk[o] = np.arange(1, len(allv) + 1)
        _, inv, cnt = np.unique(allv, return_inverse=True, return_counts=True)
        rk = (np.bincount(inv, weights=rk) / cnt)[inv]
        return float((rk[n0_:].sum() - n1_ * (n1_ + 1) / 2) / (n1_ * n0_))
    summary = {"bootstrap_detector_auc_day2": round(auc(model), 4), "config": vars(a)}
    print("bootstrap detector AUC on day 2:", summary["bootstrap_detector_auc_day2"])
    for pol in a.policies.split(","):
        t1 = time.time()
        res = replay(d2, X2, model.get(), alarm0, pol, a)
        pd.DataFrame(res.pop("per_round")).to_csv(os.path.join(a.out, f"{pol}_rounds.csv"), index=False)
        summary[pol] = res
        print(f"\n[{pol}] {time.time() - t1:.0f}s")
        for k, v in res.items():
            print(f"  {k}: {v}")
    if a.worm_seeds:
        summary["worm"] = {}
        for pol in a.policies.split(","):
            runs = [replay(d2, X2, model.get(), alarm0, pol, a, worm_seed=s) for s in range(a.worm_seeds)]
            for x in runs:
                x.pop("per_round")
            inf = [x["ever_infected"] for x in runs]
            summary["worm"][pol] = {
                "ever_infected_per_seed": inf, "mean": round(float(np.mean(inf)), 2), "std": round(float(np.std(inf)), 2),
                "vulnerable_per_seed": [x["vulnerable"] for x in runs],
                "healthy_host_flows_blocked_pct": round(float(np.mean([x["healthy_host_flows_blocked_pct"] for x in runs])), 3),
                "mean_quarantined_per_round": round(float(np.mean([x["mean_quarantined_per_round"] for x in runs])), 2),
                "infected_curve_mean": [round(float(v), 2) for v in np.mean([x["infected_curve"] for x in runs], axis=0)]}
            w_ = summary["worm"][pol]
            print(f"[worm/{pol}] infected per seed {inf} mean {w_['mean']}; healthy flows blocked "
                  f"{w_['healthy_host_flows_blocked_pct']}%; quarantined/round {w_['mean_quarantined_per_round']}")
    with open(os.path.join(a.out, "summary.json"), "w") as fh:
        json.dump(summary, fh, indent=1, default=str)
    print(f"\ndone in {time.time() - t0:.0f}s -> {a.out}")


if __name__ == "__main__":
    main()
