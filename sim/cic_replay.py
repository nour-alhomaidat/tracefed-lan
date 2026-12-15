"""Replay CIC-IDS2017 through TraceFed-LAN: real hosts, real addresses, real timing, real attacks.

Data: GeneratedLabelledFlows.zip (also called TrafficLabelling) from the Canadian Institute for
Cybersecurity, https://www.unb.ca/cic/datasets/ids-2017.html . Unzip it anywhere and pass the folder;
every *.csv inside (any depth) is read. MachineLearningCSV will NOT work: it has no IP addresses.

Network, as documented by CIC: the victim LAN is 192.168.10.0/24, and every host there runs the
agent. The attackers sit in 205.174.165.0/24 and reach the LAN through the firewall, whose inside
address 172.16.0.1 is what the victims see. Those addresses are kept as hosts that are only observed:
they send and receive flows but never report, train, enforce or lead. Flows that touch any other
address (the Internet) are dropped, because no agent could see both ends of them.

Monday has no attacks: its benign flows fit the feature scaler and bootstrap the detector. Each other
day is replayed on its own, from that bootstrap, in time order and in rounds of --window seconds.

    python -m sim.cic_replay --data dataset/TrafficLabelling_ --inspect     # quick look, no training
    python -m sim.cic_replay --data dataset/TrafficLabelling_               # the experiment
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import time
from collections import Counter

import numpy as np
import pandas as pd

from sim.unsw_replay import replay
from trustfed.behavior import Autoencoder, alarm_threshold

DAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday")
ALIASES = {"src ip": "srcip", "source ip": "srcip", "dst ip": "dstip", "destination ip": "dstip",
           "timestamp": "ts", "label": "Label"}
ID_COLUMNS = {"flow id", "source ip", "src ip", "destination ip", "dst ip", "source port", "src port",
              "destination port", "dst port", "timestamp", "label"}
CATEGORICAL = ("protocol",)


def day_of(path: str) -> str | None:
    name = os.path.basename(path).lower()
    return next((d for d in DAYS if d.lower() in name), None)


def find_csvs(folder: str) -> dict[str, list[str]]:
    by_day: dict[str, list[str]] = {}
    for p in sorted(glob.glob(os.path.join(folder, "**", "*.csv"), recursive=True)):
        d = day_of(p)
        if d:
            by_day.setdefault(d, []).append(p)
    return by_day


def parse_time(s: pd.Series) -> pd.Series:
    """CIC-IDS2017 writes day-first dates ('6/7/2017 8:59', '06/07/2017 08:59:00') and, in some files,
    afternoon hours without AM/PM ('1:05' for 13:05). The capture ran from about 08:00 to 18:00, so an
    hour below 8 is an afternoon hour."""
    t = pd.to_datetime(s.astype(str).str.strip(), dayfirst=True, errors="coerce", format="mixed")
    pm = t.dt.hour < 8
    t = t.where(~pm, t + pd.Timedelta(hours=12))
    return (t - pd.Timestamp("1970-01-01")) // pd.Timedelta(seconds=1)


def read_day(paths: list[str]) -> pd.DataFrame:
    parts = []
    for p in paths:
        df = pd.read_csv(p, encoding="latin-1", low_memory=False, skipinitialspace=True)
        df.columns = [c.strip() for c in df.columns]
        df = df.rename(columns={c: ALIASES[c.lower()] for c in df.columns if c.lower() in ALIASES})
        df = df.dropna(subset=["Label", "srcip", "dstip"])
        df["file"] = os.path.basename(p)
        parts.append(df)
    df = pd.concat(parts, ignore_index=True)
    for c in ("srcip", "dstip"):
        df[c] = df[c].astype(str).str.strip()
    df["attack_cat"] = df["Label"].astype(str).str.strip().str.replace("�", "-").str.replace("\x96", "-")
    df["label"] = (df["attack_cat"].str.upper() != "BENIGN").astype(int)
    df["stime"] = parse_time(df["ts"])
    return df


def keep_mask(df: pd.DataFrame, keep: tuple[str, ...]) -> pd.Series:
    inside = lambda s: s.str.startswith(keep) & ~s.str.endswith(".255") & ~s.str.startswith(("224.", "0.", "255."))
    return inside(df.srcip) & inside(df.dstip) & (df.srcip != df.dstip) & df.stime.notna()


class Encoder:
    """log1p + z-score of the numeric flow features, one-hot (x3) of the protocol; fitted on Monday."""

    def __init__(self, ref: pd.DataFrame, top_k: int = 4):
        skip = ID_COLUMNS | {"srcip", "dstip", "ts", "file", "attack_cat", "stime"} | set(CATEGORICAL)
        self.num = [c for c in ref.columns if c.lower() not in skip and c != "Label"]
        self.cat = [c for c in ref.columns if c.lower() in CATEGORICAL]
        self.top = {c: [v for v, _ in Counter(ref[c].astype(str)).most_common(top_k)] for c in self.cat}
        X = self._num(ref)
        self.mu, self.sd = X.mean(0), X.std(0) + 1e-6

    def _num(self, df):
        X = np.array(df[self.num].apply(pd.to_numeric, errors="coerce").to_numpy(dtype=np.float64))
        X[~np.isfinite(X)] = 0.0
        return np.log1p(np.clip(X, 0, None))

    def __call__(self, df: pd.DataFrame) -> np.ndarray:
        Z = np.clip((self._num(df) - self.mu) / self.sd, -10, 10)
        cols = [(df[c].astype(str).to_numpy() == v).astype(float) for c in self.cat for v in self.top[c]]
        O = np.column_stack(cols) if cols else np.zeros((len(df), 0))
        return np.hstack([Z, 3 * O]).astype(np.float32)


def auc(err: np.ndarray, lab: np.ndarray) -> float | None:
    """Mann-Whitney AUC of reconstruction error, attack vs benign, average ranks for ties."""
    n0, n1 = int((lab == 0).sum()), int((lab == 1).sum())
    if not n0 or not n1:
        return None
    allv = np.concatenate([err[lab == 0], err[lab == 1]])
    o = allv.argsort(); rk = np.empty(len(allv)); rk[o] = np.arange(1, len(allv) + 1)
    _, inv, cnt = np.unique(allv, return_inverse=True, return_counts=True)
    rk = (np.bincount(inv, weights=rk) / cnt)[inv]
    return round(float((rk[n0:].sum() - n1 * (n1 + 1) / 2) / (n1 * n0)), 4)


def inspect(by_day: dict[str, list[str]], keep: tuple[str, ...], lan: str) -> None:
    for d in DAYS:
        if d not in by_day:
            print(f"\n{d}: no file found"); continue
        df = read_day(by_day[d])
        k = keep_mask(df, keep)
        print(f"\n=== {d}: {', '.join(os.path.basename(p) for p in by_day[d])}")
        print(f"rows {len(df):,}; columns {df.shape[1]}; timestamps not parsed {int(df.stime.isna().sum()):,}")
        if df.stime.notna().any():
            print(f"time range {pd.to_datetime(df.stime.min(), unit='s')} .. {pd.to_datetime(df.stime.max(), unit='s')}")
        print(f"kept (LAN + attacker network) {int(k.sum()):,}; attack flows kept "
              f"{int(df.label[k].sum()):,} of {int(df.label.sum()):,}")
        print("labels:", dict(Counter(df.attack_cat).most_common()))
        att = df[k & (df.label == 1)]
        if len(att):
            print("attack sources:", dict(Counter(att.srcip).most_common(10)))
            print("attack destinations:", dict(Counter(att.dstip).most_common(10)))
            lat = att[att.srcip.str.startswith(lan) & att.dstip.str.startswith(lan)]
            print(f"attack flows inside the LAN (lateral): {len(lat):,}", dict(Counter(lat.attack_cat)))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", required=True, help="folder with the GeneratedLabelledFlows (TrafficLabelling) CSVs")
    ap.add_argument("--inspect", action="store_true", help="print what is in the files and stop")
    ap.add_argument("--days", default="Tuesday,Wednesday,Thursday,Friday")
    ap.add_argument("--lan", default="192.168.10.", help="address prefix of the hosts that run the agent")
    ap.add_argument("--observed", default="172.16.0.1,205.174.165.",
                    help="other address prefixes kept as observed-only hosts (attacker side)")
    ap.add_argument("--window", type=int, default=300, help="round length in seconds")
    ap.add_argument("--hidden", type=int, default=24)
    ap.add_argument("--alarm-k", type=float, default=5.0, help="tuned on UNSW-NB15 validation seeds 100-119 (TUNE)")
    ap.add_argument("--a-crit", type=float, default=0.25)
    ap.add_argument("--n0", type=float, default=3.0)
    ap.add_argument("--theta-e", type=float, default=0.5)
    ap.add_argument("--boot", type=int, default=50000)
    ap.add_argument("--max-train", type=int, default=2000)
    ap.add_argument("--grad-clip", type=float, default=5.0, help="max L2 norm of each local SGD step (0 = off)")
    ap.add_argument("--policies", default="none,trustfed,tracefed")
    ap.add_argument("--out", default="results/cic_replay")
    a = ap.parse_args()
    # unused here, but replay() reads them when a worm is injected
    a.vulnerable, a.p_inf, a.latency, a.attack_share = 0.7, 0.3, 3, 0.4
    keep = tuple([a.lan] + [x for x in a.observed.split(",") if x])
    by_day = find_csvs(a.data)
    if not by_day:
        raise SystemExit(f"no CSV with a weekday in its name under {a.data}")
    if a.inspect:
        inspect(by_day, keep, a.lan)
        return
    if "Monday" not in by_day:
        raise SystemExit("Monday's file is needed to bootstrap the detector")
    os.makedirs(a.out, exist_ok=True)
    t0 = time.time()
    mon = read_day(by_day["Monday"])
    mon = mon[keep_mask(mon, keep) & (mon.label == 0)]
    enc = Encoder(mon)
    boot = enc(mon.sample(min(a.boot, len(mon)), random_state=0))
    model = Autoencoder(d=boot.shape[1], h=a.hidden, seed=0)
    model.train(boot, epochs=20, lr=0.05, batch=64, seed=0)
    alarm0 = alarm_threshold(model, boot, a.alarm_k)
    print(f"Monday: {len(mon):,} benign LAN flows, {boot.shape[1]} features, bootstrap in {time.time() - t0:.0f}s")
    summary = {"config": vars(a), "monday_benign_flows": len(mon), "features": int(boot.shape[1]), "days": {}}
    for d in [x for x in a.days.split(",") if x in by_day]:
        df = read_day(by_day[d])
        df = df[keep_mask(df, keep)].sort_values("stime", kind="stable").reset_index(drop=True)
        X = enc(df)
        lab = df.label.to_numpy()
        agents = {h for h in set(df.srcip) | set(df.dstip) if h.startswith(a.lan)}
        day = {"flows": len(df), "attack_flows": int(lab.sum()), "agents": len(agents),
               "observed_only": sorted((set(df.srcip) | set(df.dstip)) - agents),
               "bootstrap_auc": auc(model.errors(X), lab),
               "attack_types": dict(Counter(df.attack_cat[lab == 1]).most_common())}
        print(f"\n=== {d}: {len(df):,} flows, {day['attack_flows']:,} attacks, {len(agents)} agents; "
              f"bootstrap AUC {day['bootstrap_auc']}")
        if not day["attack_flows"]:
            print("no attack flows between kept hosts; skipped")
            summary["days"][d] = day
            continue
        to_agent = df.dstip.isin(agents).to_numpy()
        for pol in a.policies.split(","):
            t1 = time.time()
            res = replay(df, X, model.get(), alarm0, pol, a, agents=agents, return_drop=True)
            drop = res.pop("drop_mask")
            pd.DataFrame(res.pop("per_round")).to_csv(os.path.join(a.out, f"{d}_{pol}_rounds.csv"), index=False)
            res["per_attack_type"] = {
                c: {"flows": int(m.sum()), "to_agents": int((m & to_agent).sum()), "blocked": int((m & drop).sum()),
                    "blocked_pct_of_enforceable": round(100 * int((m & drop).sum()) / max(int((m & to_agent).sum()), 1), 2),
                    "sources": sorted(set(df.srcip[m]))}
                for c in day["attack_types"] for m in [(df.attack_cat == c).to_numpy()]}
            day[pol] = res
            print(f"[{d}/{pol}] {time.time() - t1:.0f}s  attack blocked {res['attack_blocked_pct']}%  healthy "
                  f"blocked {res['healthy_host_flows_blocked_pct']}%  isolate (min) {res['minutes_to_isolate']}  "
                  f"benign ever untrusted {len(res['benign_hosts_ever_untrusted'])}  "
                  f"quarantined/round {res['mean_quarantined_per_round']}")
        summary["days"][d] = day
    with open(os.path.join(a.out, "summary.json"), "w") as fh:
        json.dump(summary, fh, indent=1, default=str)
    print(f"\ndone in {time.time() - t0:.0f}s -> {a.out}")


if __name__ == "__main__":
    main()
