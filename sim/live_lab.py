"""E12: live lab. Real agents (separate processes, real UDP protocol with signatures and input agreement)
exchange real TCP traffic on this machine, a worm spreads through those connections, and every infection is
logged as ground truth. Compares no containment, detection-only trust and TraceFed-LAN on the same seeds.

    python -m sim.live_lab --hosts 10 --rounds 16 --seeds 10 --out results/v3/live_lab

Each seed fixes the vulnerable hosts, patient zero and every host's random choices; the three policies run
one after the other with the same seed. Enforcement is done by each receiving host (see trustfed/live.py), so
no administrator rights, nftables or Docker are needed. A run takes about rounds x round_seconds seconds.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import subprocess
import sys
import tempfile
import time

import numpy as np

from sim.unsw_outbreak import paired_permutation_p, paired_effect_size

POLICIES = ("none", "trustfed", "tracefed")


def run_once(a, seed: int, policy: str, port: int) -> dict:
    tmp = tempfile.mkdtemp(prefix=f"live-{policy}-{seed}-")
    subprocess.run([sys.executable, "-m", "trustfed.enroll", "--hosts", str(a.hosts), "--local", "--no-probe",
                    "--port", str(port), "--round-seconds", str(a.round_seconds), "--out", tmp],
                   check=True, stdout=subprocess.DEVNULL)
    hosts = [f"10.0.0.{i + 1}" for i in range(a.hosts)]
    rng = random.Random(seed)
    vulnerable = sorted(rng.sample(hosts, max(1, round(a.vulnerable * len(hosts)))))
    patient_zero = rng.choice(vulnerable)
    R = a.round_seconds
    k = int((time.time() + a.startup) // R) + 1
    t0 = k * R                                        # live round 1 = agent round k (spans [kR, (k+1)R))
    until = t0 + a.rounds * R
    tcp = {h: port + 200 + i for i, h in enumerate(hosts)}
    for h in hosts:
        path = os.path.join(tmp, f"{h}.json")
        with open(path) as fh:
            cfg = json.load(fh)
        if policy == "trustfed":
            cfg["params"]["exposure"] = False
            cfg["params"]["rollback"] = False
        cfg["live"] = {"ports": tcp, "t0": t0, "seed": seed, "vulnerable": vulnerable, "patient_zero": patient_zero,
                       "p_inf": a.p_inf, "latency": a.latency, "worm_start": a.worm_start, "fanout": a.fanout,
                       "conns": a.conns, "worm_targets": a.worm_targets, "scans": a.scans,
                       "enforce": policy != "none", "log": os.path.join(tmp, f"{h}.live.json")}
        with open(path, "w") as fh:
            json.dump(cfg, fh)
    procs = [subprocess.Popen([sys.executable, "-m", "trustfed.agent", "--config", os.path.join(tmp, f"{h}.json"),
                               "--until-time", str(until), "--history", os.path.join(tmp, f"{h}.history.json")],
                              stdout=subprocess.DEVNULL, stderr=open(os.path.join(tmp, f"{h}.log"), "w"))
             for h in hosts]
    for p in procs:
        p.wait()

    live = {}
    for h in hosts:
        with open(os.path.join(tmp, f"{h}.live.json")) as fh:
            live[h] = json.load(fh)
    hist = {}
    for h in hosts:
        with open(os.path.join(tmp, f"{h}.history.json")) as fh:
            hist[h] = json.load(fh)
    inf_round = {h: live[h]["infected_round"] for h in hosts}
    act_round = {h: live[h]["active_round"] for h in hosts}

    def infected_by(j):                          # infected (latent or active) by the end of live round j
        return {h for h, r in inf_round.items() if r is not None and r <= j}

    # zones as adopted by the honest majority each round (all honest hosts adopt the same digest)
    rows = {}
    for h in hosts:
        for row in hist[h]:
            rows.setdefault(row["round"], {}).setdefault(row["digest"], row)
    curve, healthy_blocked = [], []
    tp = fp = fn = tn = 0
    latent_caught = set()
    for j in range(1, a.rounds + 1):
        curve.append(len(infected_by(j)))
        r_abs = k + j - 1
        if r_abs not in rows:
            continue
        row = next(iter(rows[r_abs].values()))                    # any adopted digest (they agree)
        blocked = (set(row["untrusted"]) | set(row.get("quarantined", []))) if policy != "none" else set()
        inf = infected_by(j)
        if j >= a.worm_start:
            healthy_blocked.append(len(blocked - inf))
            tp += len(blocked & inf); fp += len(blocked - inf)
            fn += len(inf - blocked); tn += len(set(hosts) - blocked - inf)
        for h in (set(row.get("quarantined", [])) & inf) if policy != "none" else ():
            if act_round[h] is not None and j < act_round[h]:
                latent_caught.add(h)
    span = range(k, k + a.rounds)
    conflicts = sum(1 for r, d in rows.items() if r in span and len(d) > 1)
    adopted = sum(1 for h in hosts for row in hist[h] if row["round"] in span)
    return {"seed": seed, "policy": policy, "infected_final": curve[-1] if curve else 0, "curve": curve,
            "healthy_blocked_per_round": round(float(np.mean(healthy_blocked)), 3) if healthy_blocked else 0.0,
            "precision": round(tp / (tp + fp), 3) if tp + fp else None, "recall": round(tp / (tp + fn), 3) if tp + fn else None,
            "latent_quarantined": len(latent_caught), "patient_zero": patient_zero, "vulnerable": len(vulnerable),
            "conflicting_rounds": conflicts, "adopted_host_rounds": adopted, "expected_host_rounds": a.rounds * a.hosts,
            "blocked_connections": sum(live[h]["blocked"] for h in hosts),
            "accepted_connections": sum(live[h]["accepted"] for h in hosts), "tmp": tmp}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hosts", type=int, default=10)
    ap.add_argument("--rounds", type=int, default=16)
    ap.add_argument("--round-seconds", type=float, default=4.0)
    ap.add_argument("--seeds", type=int, default=10)
    ap.add_argument("--policies", default=",".join(POLICIES))
    ap.add_argument("--vulnerable", type=float, default=0.7)
    ap.add_argument("--p-inf", type=float, default=0.5)
    ap.add_argument("--latency", type=int, default=3)
    ap.add_argument("--worm-start", type=int, default=4)
    ap.add_argument("--fanout", type=int, default=4)
    ap.add_argument("--conns", type=int, default=4)
    ap.add_argument("--worm-targets", type=int, default=3)
    ap.add_argument("--scans", type=int, default=4, help="scanned (virtual) ports per target and round; with more, worm flows outnumber benign ones at the receiver and the median-based alarm threshold breaks down")
    ap.add_argument("--startup", type=float, default=6.0, help="seconds between launch and round 1")
    ap.add_argument("--port", type=int, default=9700)
    ap.add_argument("--out", default="results/live_lab")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    pols = a.policies.split(",")
    done_path = os.path.join(a.out, "runs.jsonl")
    done = []
    if os.path.exists(done_path):                     # resume
        with open(done_path) as fh:
            done = [json.loads(l) for l in fh if l.strip()]
    have = {(d["seed"], d["policy"]) for d in done}
    t_start = time.time()
    for s in range(a.seeds):
        for i, pol in enumerate(pols):
            if (s, pol) in have:
                continue
            res = run_once(a, s, pol, a.port + 20 * ((s * len(pols) + i) % 10))
            done.append(res)
            with open(done_path, "a") as fh:
                fh.write(json.dumps(res) + "\n")
            print(f"seed {s} {pol:9s} infected {res['infected_final']:>2}/{a.hosts}  healthy blocked/round "
                  f"{res['healthy_blocked_per_round']:.2f}  latent quarantined {res['latent_quarantined']}  "
                  f"conflicts {res['conflicting_rounds']}  ({time.time() - t_start:.0f}s)", flush=True)

    summary = []
    for pol in pols:
        rs = [d for d in done if d["policy"] == pol]
        inf = [d["infected_final"] for d in rs]
        hb = [d["healthy_blocked_per_round"] for d in rs]
        summary.append({"policy": pol, "runs": len(rs), "infected_mean": round(float(np.mean(inf)), 2),
                        "infected_sd": round(float(np.std(inf, ddof=1)), 2) if len(inf) > 1 else 0.0,
                        "healthy_blocked_per_round": round(float(np.mean(hb)), 2),
                        "latent_quarantined_mean": round(float(np.mean([d["latent_quarantined"] for d in rs])), 2),
                        "conflicting_rounds": int(sum(d["conflicting_rounds"] for d in rs)),
                        "adopted_share": round(sum(d["adopted_host_rounds"] for d in rs)
                                               / max(1, sum(d["expected_host_rounds"] for d in rs)), 3),
                        "curve": [round(float(np.mean([d["curve"][j] for d in rs if len(d["curve"]) > j])), 2)
                                  for j in range(a.rounds)]})
    ref = {d["seed"]: d["infected_final"] for d in done if d["policy"] == "tracefed"}
    ref_h = {d["seed"]: d["healthy_blocked_per_round"] for d in done if d["policy"] == "tracefed"}
    for row in summary:
        if row["policy"] != "tracefed" and ref:
            c = {d["seed"]: d["infected_final"] for d in done if d["policy"] == row["policy"]}
            ch = {d["seed"]: d["healthy_blocked_per_round"] for d in done if d["policy"] == row["policy"]}
            row["p_infected_vs_tracefed"] = paired_permutation_p(c, ref)
            row["d_infected_vs_tracefed"] = paired_effect_size(c, ref)
            row["p_healthy_vs_tracefed"] = paired_permutation_p(ch, ref_h)
    with open(os.path.join(a.out, "summary.json"), "w") as fh:
        json.dump({"E12": summary, "config": vars(a)}, fh, indent=1)
    print("\nE12 live lab (real agents, real TCP traffic, worm with ground truth)")
    for row in summary:
        print("  " + "  ".join(f"{k}={v}" for k, v in row.items() if k != "curve"))
    print(f"\ndone in {time.time() - t_start:.0f}s; results in {a.out}")


if __name__ == "__main__":
    main()
