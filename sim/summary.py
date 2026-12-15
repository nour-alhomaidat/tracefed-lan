"""Summarise the per-host histories written by the agents (used by the Mininet and Docker runners)."""
from __future__ import annotations

import glob
import json
import os


def summarise(out: str, n: int) -> dict:
    hist = {}
    for path in glob.glob(os.path.join(out, "*.history.json")):
        with open(path) as fh:
            hist[os.path.basename(path).split(".history")[0]] = json.load(fh)
    rounds = sorted({row["round"] for rows in hist.values() for row in rows})
    per_round = []
    for r in rounds:
        rows = [row for rows in hist.values() for row in rows if row["round"] == r]
        first = rows[0]
        per_round.append({"round": r, "hosts_reporting": len(rows), "agree": len({x["digest"] for x in rows}) == 1,
                          "untrusted": first["untrusted"], "quarantined": first.get("quarantined", []),
                          "leaders": first["leaders"],
                          "faulty": first["faulty"], "rejected": first["rejected"]})
    return {"hosts": n, "hosts_with_history": len(hist), "rounds": per_round}


def print_summary(s: dict, out: str) -> None:
    for row in s["rounds"]:
        print(f"round {row['round'] % 10000:>5}  agree={row['agree']}  hosts={row['hosts_reporting']}  "
              f"untrusted={row['untrusted']}  quarantined={row['quarantined']}  faulty={row['faulty']}")
    print(f"\nhistories from {s['hosts_with_history']}/{s['hosts']} hosts; details in {out}")
