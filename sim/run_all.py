"""Run every experiment of the paper, one after the other, and keep going where it stopped.

    py -3.13 -m sim.run_all
    py -3.13 -m sim.run_all --only unsw_main,e7          # a subset
    py -3.13 -m sim.run_all --list                       # what would run, and what is done

Each step writes to <out>/<step>/ and is skipped next time if its summary.json (or log) exists, so
the run can be interrupted and started again. The console output of each step is saved in
<out>/<step>.log. Dataset folders are those of the README; change them with --unsw, --unsw-full,
--cidds and --cic, or leave a dataset out with --only.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time


def steps(a):
    o = lambda name: os.path.join(a.out, name)
    py = [sys.executable, "-m"]
    S = [
        ("unsw_main", py + ["sim.unsw_outbreak", "--data", a.unsw, "--seeds", "20", "--experiments", "E0,E3,E6",
                            "--out", o("unsw_main")]),
        ("e7", py + ["sim.unsw_outbreak", "--data", a.unsw, "--seeds", "20", "--experiments", "E7", "--out", o("e7")]),
        ("e8", py + ["sim.unsw_outbreak", "--data", a.unsw, "--seeds", "20", "--experiments", "E8", "--out", o("e8")]),
        ("robustness", py + ["sim.unsw_outbreak", "--data", a.unsw, "--seeds", "20",
                             "--experiments", "E2,E10,E11,E3b,E3c", "--out", o("robustness")]),
        # baselines at the detector settings that suit detection alone best (validation grid), not tracing
        ("e7_det_tuned", py + ["sim.unsw_outbreak", "--data", a.unsw, "--seeds", "20", "--experiments", "E7",
                               "--alarm-k", "3", "--a-crit", "0.1", "--out", o("e7_det_tuned")]),
        ("hosts50", py + ["sim.unsw_outbreak", "--data", a.unsw, "--hosts", "50", "--seeds", "20",
                          "--experiments", "E0", "--out", o("hosts50")]),
        ("hosts100", py + ["sim.unsw_outbreak", "--data", a.unsw, "--hosts", "100", "--seeds", "20",
                           "--experiments", "E0", "--out", o("hosts100")]),
        ("expm", py + ["sim.unsw_outbreak", "--data", a.unsw, "--seeds", "20", "--experiments", "EXPM",
                       "--out", o("expm")]),
        ("pareto", py + ["sim.unsw_outbreak", "--data", a.unsw, "--seeds", "20", "--experiments", "PARETO",
                         "--out", o("pareto")]),
        ("live_lab", py + ["sim.live_lab", "--hosts", "10", "--rounds", "16", "--seeds", "10", "--out", o("live_lab")]),
        ("tune", py + ["sim.unsw_outbreak", "--data", a.unsw, "--experiments", "TUNE",
                       "--val-seeds", ",".join(str(s) for s in range(100, 120)), "--out", o("tune")]),
        ("sens", py + ["sim.unsw_outbreak", "--data", a.unsw, "--experiments", "SENS",
                       "--val-seeds", ",".join(str(s) for s in range(100, 120)), "--out", o("sens")]),
        ("unsw_replay", py + ["sim.unsw_replay", "--data", a.unsw_full, "--out", o("unsw_replay")]),
        ("cidds_replay", py + ["sim.cidds_replay", "--data", a.cidds, "--out", o("cidds_replay")]),
        ("cidds_worm", py + ["sim.cidds_replay", "--data", a.cidds, "--worm-seeds", "10", "--out", o("cidds_worm")]),
        ("cic_replay", py + ["sim.cic_replay", "--data", a.cic, "--out", o("cic_replay")]),
    ]
    # committee tests with real agents (E4/E4b): agreement and liveness under attacks and packet loss
    port = 12000
    for roles_name, roles in (("honest", "infected:10.0.0.7"),
                              ("byzantine", "byz-leader:10.0.0.2,equivocator:10.0.0.5,infected:10.0.0.7"),
                              ("faulty", "faulty-leader:10.0.0.3,infected:10.0.0.7")):
        for drop in ("0", "0.05", "0.1"):
            for ia in ("on", "off"):
                port += 20
                S.append((f"committee_{roles_name}_drop{drop}_ia{ia}",
                          py + ["sim.local_demo", "--hosts", "7", "--rounds", "10", "--round-seconds", "4",
                                "--port", str(port), "--roles", roles, "--drop-rate", drop]
                          + ([] if ia == "on" else ["--no-input-agreement"])))
    return S


def done(a, name) -> bool:
    return (os.path.exists(os.path.join(a.out, name, "summary.json"))
            or (name.startswith("committee_") and os.path.exists(os.path.join(a.out, name + ".log"))
                and "liveness" in open(os.path.join(a.out, name + ".log"), encoding="utf-8", errors="replace").read()))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=os.path.join("results", "v3"))
    ap.add_argument("--unsw", default=os.path.join("dataset", "unsw"))
    ap.add_argument("--unsw-full", default=os.path.join("dataset", "unsw_full"))
    ap.add_argument("--cidds", default=os.path.join("dataset", "CIDDS-001"))
    ap.add_argument("--cic", default=os.path.join("dataset", "TrafficLabelling_"))
    ap.add_argument("--only", default="", help="comma-separated step names (prefixes allowed)")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    todo = steps(a)
    if a.only:
        keys = a.only.split(",")
        todo = [s for s in todo if any(s[0].startswith(k) for k in keys)]
    if a.list:
        for name, cmd in todo:
            print(f"{'done   ' if done(a, name) else 'pending'}  {name}")
        return
    t0 = time.time()
    for i, (name, cmd) in enumerate(todo, 1):
        if done(a, name):
            print(f"[{i}/{len(todo)}] {name}: already done")
            continue
        print(f"[{i}/{len(todo)}] {name}: running ({time.strftime('%H:%M')})", flush=True)
        t = time.time()
        with open(os.path.join(a.out, name + ".log"), "w", encoding="utf-8") as log:
            rc = subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT).returncode
        print(f"    {'ok' if rc == 0 else f'FAILED (exit {rc}), see ' + name + '.log'} in {(time.time() - t) / 60:.0f} min",
              flush=True)
    print(f"all done in {(time.time() - t0) / 3600:.1f} h; results in {a.out}")


if __name__ == "__main__":
    main()
