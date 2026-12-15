"""Replay CIDDS-001 (OpenStack part) through TraceFed-LAN: a real small-business LAN with INTERNAL attackers.

Data: CIDDS-001.zip from https://www.hs-coburg.de/cidds (Ring et al., 2017). Unzip it and pass the
CIDDS-001 folder (the one holding traffic/OpenStack/CIDDS-001-internal-week1.csv ... week4.csv).

Network, as documented in the CIDDS-001 technical report: four subnets, 192.168.100.0/24 (servers),
192.168.200.0/24 (management), 192.168.210.0/24 (office) and 192.168.220.0/24 (developers). Two
developer clients, 192.168.220.16 (week 1) and 192.168.220.15 (week 2), run ping scans, port scans,
DoS and SSH brute force against hosts INSIDE the network. Every internal host that sends traffic in
the replayed week runs the agent; flows to or from other addresses (DNS, Internet, the external
server) are dropped, because no agent could see both ends of them.

Flows are unidirectional NetFlow records. A flow counts as an attack only when CIDDS labels it
`attacker` (sent by the attacker); `victim` flows are the victims' replies and count as benign
traffic of a healthy host. Because those replies are mostly sent to the attacker, the summary also
reports the share of `normal`-class flows of healthy hosts that were blocked (the real availability cost). OpenStack carries no attacks in weeks 3 and 4: week 3 fits the feature
scaler and bootstraps the detector, and weeks 1 and 2 are replayed in rounds of --window seconds.

    python -m sim.cidds_replay --data dataset/CIDDS-001 --inspect
    python -m sim.cidds_replay --data dataset/CIDDS-001

Worm on the REAL contact graph (--worm-seeds N): the attack-free week --worm-week (default 3) is
replayed with its real hosts, addresses, timing and benign flows, and a worm is injected. It starts on
one random vulnerable host; an infected host stays dormant for --latency rounds, then replaces a share
of its real outgoing flows with real attack flows of type --worm-vector taken from weeks 1-2, sent to
the hosts it actually talks to; a vulnerable host that accepts one is infected with probability
--p-inf. Week 4 bootstraps the detector. Policies: none, trustfed, pwc, tracefed.
    python -m sim.cidds_replay --data dataset/CIDDS-001 --worm-seeds 10
"""
from __future__ import annotations

import argparse
import json
import os
import time
from collections import Counter

import numpy as np
import pandas as pd

from sim.cic_replay import auc
from sim.unsw_replay import replay
from trustfed.behavior import Autoencoder, alarm_threshold

COLS = ["Date first seen", "Duration", "Proto", "Src IP Addr", "Dst IP Addr", "Packets", "Bytes",
        "Flags", "Tos", "class", "attackType", "attackID"]
INTERNAL = ("192.168.100.", "192.168.200.", "192.168.210.", "192.168.220.")
FLAGS = "UAPRSF"


def week_file(folder: str, week: int) -> str:
    for p in (os.path.join(folder, "traffic", "OpenStack", f"CIDDS-001-internal-week{week}.csv"),
              os.path.join(folder, f"CIDDS-001-internal-week{week}.csv")):
        if os.path.exists(p):
            return p
    raise SystemExit(f"CIDDS-001-internal-week{week}.csv not found under {folder}")


def parse_bytes(s: pd.Series) -> np.ndarray:
    """Bytes are integers, or '1.2 M' for millions."""
    s = s.str.strip()
    mega = s.str.endswith("M")
    v = np.array(pd.to_numeric(s.str.rstrip("M").str.strip(), errors="coerce").fillna(0), dtype=np.float64)
    v[mega.to_numpy()] *= 1e6
    return v


def read_week(folder: str, week: int) -> pd.DataFrame:
    df = pd.read_csv(week_file(folder, week), usecols=COLS, dtype=str)
    for c in ("Proto", "Src IP Addr", "Dst IP Addr", "Flags", "class", "attackType"):
        df[c] = df[c].str.strip()
    out = pd.DataFrame({
        "srcip": df["Src IP Addr"], "dstip": df["Dst IP Addr"],
        "stime": (pd.to_datetime(df["Date first seen"], format="%Y-%m-%d %H:%M:%S.%f", errors="coerce")
                  - pd.Timestamp("1970-01-01")) // pd.Timedelta(seconds=1),
        "label": (df["class"] == "attacker").astype(int),
        "attack_cat": np.where(df["class"] == "attacker", df["attackType"], "normal"),
        "cls": df["class"], "proto": df["Proto"],
        "duration": pd.to_numeric(df["Duration"], errors="coerce").fillna(0).to_numpy(),
        "packets": pd.to_numeric(df["Packets"], errors="coerce").fillna(0).to_numpy(),
        "bytes": parse_bytes(df["Bytes"]),
        "tos": pd.to_numeric(df["Tos"], errors="coerce").fillna(0).to_numpy(),
        "flags": df["Flags"]})
    keep = (out.srcip.str.startswith(INTERNAL) & out.dstip.str.startswith(INTERNAL)
            & ~out.srcip.str.endswith(".255") & ~out.dstip.str.endswith(".255")
            & ~out.dstip.str.endswith(".0") & (out.srcip != out.dstip) & out.stime.notna())
    return out[keep].sort_values("stime", kind="stable").reset_index(drop=True)


class Encoder:
    """log1p + z-score of duration, packets, bytes, bytes per packet; the six TCP flags; one-hot (x3)
    of the protocol; fitted on the bootstrap week."""

    def __init__(self, ref: pd.DataFrame):
        self.protos = [p for p, _ in Counter(ref.proto).most_common(4)]
        X = self._num(ref)
        self.mu, self.sd = X.mean(0), X.std(0) + 1e-6

    @staticmethod
    def _num(df):
        b, p = df.bytes.to_numpy(), df.packets.to_numpy()
        X = np.column_stack([df.duration.to_numpy(), p, b, b / np.maximum(p, 1), df.tos.to_numpy()])
        return np.log1p(np.clip(X, 0, None))

    def __call__(self, df: pd.DataFrame) -> np.ndarray:
        Z = np.clip((self._num(df) - self.mu) / self.sd, -10, 10)
        F = np.column_stack([(df["flags"].str[i] == f).to_numpy(dtype=float) for i, f in enumerate(FLAGS)])
        O = np.column_stack([(df.proto.to_numpy() == p).astype(float) for p in self.protos])
        return np.hstack([Z, F, 3 * O]).astype(np.float32)


def inspect(folder: str) -> None:
    for w in (1, 2, 3, 4):
        df = read_week(folder, w)
        print(f"\n=== week {w}: {len(df):,} internal flows, "
              f"{pd.to_datetime(df.stime.min(), unit='s')} .. {pd.to_datetime(df.stime.max(), unit='s')}")
        print("classes:", dict(Counter(df.cls)), " attack types:", dict(Counter(df.attack_cat[df.label == 1])))
        senders = set(df.srcip[df.cls == "normal"])
        print(f"hosts sending normal traffic: {len(senders)}")
        att = df[df.label == 1]
        if len(att):
            print("attackers:", dict(Counter(att.srcip)), f"; distinct targets {att.dstip.nunique()}, of which "
                  f"hosts {len(set(att.dstip) & senders)}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", required=True, help="the CIDDS-001 folder")
    ap.add_argument("--inspect", action="store_true", help="print what is in the files and stop")
    ap.add_argument("--weeks", default="1,2", help="weeks to replay")
    ap.add_argument("--boot-week", type=int, default=3, help="attack-free week that bootstraps the detector")
    ap.add_argument("--window", type=int, default=300, help="round length in seconds")
    ap.add_argument("--hidden", type=int, default=24)
    ap.add_argument("--alarm-k", type=float, default=5.0, help="tuned on UNSW-NB15 validation seeds 100-119 (TUNE)")
    ap.add_argument("--a-crit", type=float, default=0.25)
    ap.add_argument("--n0", type=float, default=3.0)
    ap.add_argument("--theta-e", type=float, default=0.5)
    ap.add_argument("--boot", type=int, default=50000)
    ap.add_argument("--max-train", type=int, default=2000)
    ap.add_argument("--grad-clip", type=float, default=5.0, help="max L2 norm of each local SGD step (0 = off)")
    ap.add_argument("--policies", default=None, help="default none,trustfed,tracefed (+pwc with --worm-seeds)")
    ap.add_argument("--worm-seeds", type=int, default=0, help="inject a worm into an attack-free week instead")
    ap.add_argument("--min-observers", type=int, default=3, help="m: peers needed before behaviour counts")
    ap.add_argument("--worm-week", type=int, default=3)
    ap.add_argument("--worm-hours", type=float, default=24, help="length of the replayed slice")
    ap.add_argument("--worm-start", type=int, default=12, help="round at which patient zero becomes active")
    ap.add_argument("--worm-vector", default="bruteForce", help="CIDDS attack type whose flows the worm sends")
    ap.add_argument("--vulnerable", type=float, default=0.7)
    ap.add_argument("--p-inf", type=float, default=0.5)
    ap.add_argument("--latency", type=int, default=3, help="rounds a new infection stays dormant")
    ap.add_argument("--attack-share", type=float, default=0.4, help="share of an active host's flows replaced")
    ap.add_argument("--out", default="results/cidds_replay")
    a = ap.parse_args()
    a.policies = a.policies or ("none,trustfed,pwc,tracefed" if a.worm_seeds else "none,trustfed,tracefed")
    if a.worm_seeds and a.boot_week == 3:
        a.boot_week = 4 if a.worm_week == 3 else 3
    if a.inspect:
        inspect(a.data)
        return
    os.makedirs(a.out, exist_ok=True)
    t0 = time.time()
    ref = read_week(a.data, a.boot_week)
    ref = ref[ref.label == 0]
    enc = Encoder(ref)
    boot = enc(ref.sample(min(a.boot, len(ref)), random_state=0))
    model = Autoencoder(d=boot.shape[1], h=a.hidden, seed=0)
    model.train(boot, epochs=20, lr=0.05, batch=64, seed=0, clip=a.grad_clip or None)
    if not np.isfinite(model.get()).all():
        raise SystemExit("bootstrap training diverged; lower --grad-clip")
    alarm0 = alarm_threshold(model, boot, a.alarm_k)
    print(f"week {a.boot_week}: {len(ref):,} benign internal flows, {boot.shape[1]} features, "
          f"bootstrap in {time.time() - t0:.0f}s")
    summary = {"config": vars(a), "boot_flows": len(ref), "features": int(boot.shape[1]), "weeks": {}}
    del ref
    if a.worm_seeds:
        run_worm(a, enc, model, alarm0, summary)
        return
    for w in [int(x) for x in a.weeks.split(",") if x]:
        df = read_week(a.data, w)
        X = enc(df)
        lab = df.label.to_numpy()
        agents = set(df.srcip[df.cls == "normal"])
        wk = {"flows": len(df), "attack_flows": int(lab.sum()), "agents": len(agents),
              "attackers": dict(Counter(df.srcip[lab == 1])),
              # attacker flows vs normal flows (victims' replies left out: they are reactions to the attack)
              "bootstrap_auc": auc(model.errors(X[(df.cls != "victim").to_numpy()]), lab[(df.cls != "victim").to_numpy()]),
              "attack_types": dict(Counter(df.attack_cat[lab == 1]).most_common())}
        print(f"\n=== week {w}: {len(df):,} flows, {wk['attack_flows']:,} attack flows, {len(agents)} agents; "
              f"attackers {wk['attackers']}; bootstrap AUC {wk['bootstrap_auc']}")
        to_agent = df.dstip.isin(agents).to_numpy()
        for pol in a.policies.split(","):
            t1 = time.time()
            res = replay(df, X, model.get(), alarm0, pol, a, agents=agents, return_drop=True)
            drop = res.pop("drop_mask")
            pd.DataFrame(res.pop("per_round")).to_csv(os.path.join(a.out, f"week{w}_{pol}_rounds.csv"), index=False)
            res["per_attack_type"] = {
                c: {"flows": int(m.sum()), "to_agents": int((m & to_agent).sum()), "blocked": int((m & drop).sum()),
                    "blocked_pct_of_enforceable": round(100 * int((m & drop).sum()) / max(int((m & to_agent).sum()), 1), 2)}
                for c in wk["attack_types"] for m in [((df.attack_cat == c) & (df.label == 1)).to_numpy()]}
            normal = ((df.cls == "normal") & ~df.srcip.isin(set(wk["attackers"]))).to_numpy()
            res["normal_flows"] = int(normal.sum())
            res["normal_flows_blocked"] = int((normal & drop).sum())
            res["normal_flows_blocked_pct"] = round(100 * res["normal_flows_blocked"] / max(res["normal_flows"], 1), 3)
            wk[pol] = res
            print(f"[week{w}/{pol}] {time.time() - t1:.0f}s  attack blocked {res['attack_blocked_pct']}%  "
                  f"healthy blocked {res['healthy_host_flows_blocked_pct']}% (normal-class {res['normal_flows_blocked_pct']}%)  isolate (min) {res['minutes_to_isolate']}  "
                  f"benign ever untrusted {len(res['benign_hosts_ever_untrusted'])}  "
                  f"quarantined/round {res['mean_quarantined_per_round']}")
            print("   per attack type, % blocked:",
                  {c: v["blocked_pct_of_enforceable"] for c, v in res["per_attack_type"].items()})
        summary["weeks"][w] = wk
        del df, X
    with open(os.path.join(a.out, "summary.json"), "w") as fh:
        json.dump(summary, fh, indent=1, default=str)
    print(f"\ndone in {time.time() - t0:.0f}s -> {a.out}")


def run_worm(a, enc, model, alarm0, summary) -> None:
    from sim.unsw_outbreak import paired_permutation_p, _t95
    pool = []
    for w in (1, 2):
        att = read_week(a.data, w)
        att = att[(att.label == 1) & (att.attack_cat == a.worm_vector)]
        pool.append(enc(att))
    pool = np.vstack(pool)
    df = read_week(a.data, a.worm_week)
    df = df[df.stime < df.stime.min() + a.worm_hours * 3600].reset_index(drop=True)
    X = enc(df)
    agents = set(df.srcip[df.cls == "normal"])
    print(f"\nworm on week {a.worm_week} ({a.worm_hours:g} h: {len(df):,} real flows, {len(agents)} hosts); "
          f"{len(pool):,} real {a.worm_vector} flows as the worm's payload; p_inf {a.p_inf}, latency {a.latency}")
    res_all = {}
    for pol in a.policies.split(","):
        runs = []
        t1 = time.time()
        for s in range(a.worm_seeds):
            r = replay(df, X, model.get(), alarm0, pol, a, worm_seed=s, agents=agents, return_drop=True,
                       worm_pool=pool, worm_start=a.worm_start)
            drop, rows = r.pop("drop_mask"), r.pop("per_round")
            healthy = ~df.srcip.isin(set(r["ever_infected_hosts"])).to_numpy()
            r["healthy_flows_blocked_pct"] = round(100 * float((drop & healthy).sum()) / max(int(healthy.sum()), 1), 3)
            runs.append(r)
        inf = [x["ever_infected"] for x in runs]
        res_all[pol] = {
            "ever_infected_per_seed": inf, "mean": round(float(np.mean(inf)), 2),
            "ci95": round(float(_t95(len(inf)) * np.std(inf, ddof=1) / np.sqrt(len(inf))), 2) if len(inf) > 1 else None,
            "vulnerable_per_seed": [x["vulnerable"] for x in runs],
            "healthy_flows_blocked_pct": round(float(np.mean([x["healthy_flows_blocked_pct"] for x in runs])), 3),
            "mean_quarantined_per_round": round(float(np.mean([x["mean_quarantined_per_round"] for x in runs])), 2),
            "infected_curve_mean": [round(float(v), 2) for v in np.mean([x["infected_curve"] for x in runs], axis=0)]}
        print(f"[worm/{pol}] {time.time() - t1:.0f}s  infected per seed {inf}  mean {res_all[pol]['mean']} "
              f"\u00b1 {res_all[pol]['ci95']}  healthy flows blocked {res_all[pol]['healthy_flows_blocked_pct']}%  "
              f"quarantined/round {res_all[pol]['mean_quarantined_per_round']}")
    if "tracefed" in res_all:
        ref = dict(enumerate(res_all["tracefed"]["ever_infected_per_seed"]))
        for pol, v in res_all.items():
            if pol != "tracefed":
                v["p_infected_vs_tracefed"] = paired_permutation_p(dict(enumerate(v["ever_infected_per_seed"])), ref)
                print(f"  p (infected, {pol} vs tracefed) = {v['p_infected_vs_tracefed']}")
    summary["worm"] = res_all
    with open(os.path.join(a.out, "worm_summary.json"), "w") as fh:
        json.dump(summary, fh, indent=1, default=str)
    print(f"\nresults in {a.out}/worm_summary.json")


if __name__ == "__main__":
    main()
