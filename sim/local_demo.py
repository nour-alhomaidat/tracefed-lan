"""Run N real agents (separate processes, real UDP, real crypto) on this machine and summarise.

    python -m sim.local_demo --hosts 7 --rounds 6 --round-seconds 3

Traffic is synthetic (demo only). Port probing is disabled locally because all agents share 127.0.0.1.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile

import numpy as np


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hosts", type=int, default=7)
    ap.add_argument("--rounds", type=int, default=6)
    ap.add_argument("--round-seconds", type=float, default=3)
    ap.add_argument("--port", type=int, default=9600)
    ap.add_argument("--roles", default="infected:10.0.0.7,poisoner:10.0.0.6")
    ap.add_argument("--no-input-agreement", action="store_true")
    ap.add_argument("--drop-rate", type=float, default=0.0, help="drop this share of datagrams (liveness test)")
    a = ap.parse_args()

    tmp = tempfile.mkdtemp(prefix="trustfed-demo-")
    subprocess.run([sys.executable, "-m", "trustfed.enroll", "--hosts", str(a.hosts), "--local",
                    "--port", str(a.port), "--round-seconds", str(a.round_seconds),
                    "--demo-roles", a.roles, "--out", tmp, "--drop-rate", str(a.drop_rate)]
                   + (["--no-input-agreement"] if a.no_input_agreement else []), check=True)
    procs = []
    for i in range(a.hosts):
        h = f"10.0.0.{i + 1}"
        procs.append(subprocess.Popen(
            [sys.executable, "-m", "trustfed.agent", "--config", os.path.join(tmp, f"{h}.json"),
             "--rounds", str(a.rounds), "--history", os.path.join(tmp, f"{h}.history.json")],
            stdout=subprocess.DEVNULL, stderr=open(os.path.join(tmp, f"{h}.log"), "w")))
    for p in procs:
        p.wait()

    print(f"roles: {a.roles}\n")
    digests = {}
    for i in range(a.hosts):
        h = f"10.0.0.{i + 1}"
        with open(os.path.join(tmp, f"{h}.history.json")) as fh:
            hist = json.load(fh)
        for row in hist:
            digests.setdefault(row["round"], set()).add(row["digest"])
        if i == 0:
            for row in hist:
                print(f"round {row['round'] % 1000:>3}: untrusted={row['untrusted']} "
                      f"quarantined={row.get('quarantined', [])} rejected={row['rejected']} faulty={row['faulty']}")
    # cost (E5): messages, bytes and CPU per host per round, from the agents' own counters
    per = []
    for i in range(a.hosts):
        with open(os.path.join(tmp, f"10.0.0.{i + 1}.history.json")) as fh:
            hist = json.load(fh)
        if len(hist) >= 2 and "sent_bytes" in hist[-1]:
            k = len(hist) - 1
            per.append(((hist[-1]["sent_msgs"] - hist[0]["sent_msgs"]) / k,
                        (hist[-1]["sent_bytes"] - hist[0]["sent_bytes"]) / k,
                        (hist[-1]["cpu_s"] - hist[0]["cpu_s"]) / k))
    if per:
        m = np.array(per)
        print(f"cost per host per round: {m[:, 0].mean():.1f} messages, {m[:, 1].mean() / 1024:.1f} KiB sent "
              f"(max {m[:, 1].max() / 1024:.1f} KiB, a leader), {m[:, 2].mean() * 1000:.0f} ms CPU")
    # agreement and liveness over the hosts that follow the protocol
    roles = dict(x.split(":")[::-1] for x in filter(None, a.roles.split(",")))
    honest = [f"10.0.0.{i + 1}" for i in range(a.hosts) if roles.get(f"10.0.0.{i + 1}") in (None, "infected")]
    per_round = {}
    for h in honest:
        with open(os.path.join(tmp, f"{h}.history.json")) as fh:
            for row in json.load(fh):
                per_round.setdefault(row["round"], {})[h] = row["digest"]
    rounds = sorted(per_round)
    conflicts = [r for r in rounds if len(set(per_round[r].values())) > 1]
    adopted = [len(per_round[r]) for r in rounds]
    total = a.rounds * len(honest)
    ia = []
    for i in range(a.hosts):
        with open(os.path.join(tmp, f"10.0.0.{i + 1}.history.json")) as fh:
            hist = json.load(fh)
        if len(hist) >= 2 and "ia_bytes" in hist[-1]:
            k = len(hist) - 1
            ia.append(((hist[-1]["ia_msgs"] - hist[0]["ia_msgs"]) / k, (hist[-1]["ia_bytes"] - hist[0]["ia_bytes"]) / k))
    if ia and max(x[1] for x in ia) > 0:
        m = np.array(ia)
        print(f"input agreement: {m[:, 0].sum():.0f} relay messages, {m[:, 1].sum() / 1024:.1f} KiB per round (all leaders)")
    print(f"\nagreement: honest hosts adopted conflicting results in {len(conflicts)} of {len(rounds)} rounds {conflicts}")
    print(f"liveness: {sum(adopted)} of {total} honest host-rounds adopted a result")
    agree = not conflicts
    print(f"all honest hosts adopted the same result every round: {agree}  (logs in {tmp})")


if __name__ == "__main__":
    main()
