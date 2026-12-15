# Reproducing the paper

One command runs every experiment of the paper in order:

```bash
tracefed-run-all                 # or: python -m sim.run_all
tracefed-run-all --list          # which steps are done and which are pending
tracefed-run-all --only pareto   # one step, or several separated by commas (prefixes allowed)
```

Each step writes `results/v3/<step>/summary.json` and its console output to `results/v3/<step>.log`. A
step whose summary exists is skipped, so an interrupted run continues where it stopped. Dataset folders
default to those of [Datasets](datasets.md); change them with `--unsw`, `--unsw-full`, `--cidds` and
`--cic`, or skip a dataset with `--only`.

The `summary.json` of every step used in the paper is already in [`results/v3/`](../results/v3), so each
table can be checked without rerunning anything.

## Steps and where their results appear

Test seeds are 0-19 unless stated; the validation seeds 100-119 are used only by `tune` and `sens`.

| Step | Script and experiments | Paper |
| --- | --- | --- |
| `unsw_main` | [`sim/unsw_outbreak.py`](../sim/unsw_outbreak.py) E0, E3, E6 | Figure 2, Section 5.5, Table 6 (scaled attack), Table S2 |
| `e7` | `sim/unsw_outbreak.py` E7 at the chosen setting | Table 5 (left) |
| `e7_det_tuned` | E7 at the most sensitive setting (k = 3, a_c = 0.10) | Table 5 (right) |
| `e8` | worm model, p and L | Table S3 |
| `robustness` | E2 collusion, E10 topology, E11 quarantine cap, E3b and E3c aggregation rules | Table 7, Table S4, Section 5.5, Table 6 |
| `hosts50`, `hosts100` | E0 on 50 and 100 hosts | Table S1 |
| `expm` | exposure-model ablation | Table 8 |
| `pareto` | E13, every policy over ten detector settings (about 1 hour) | Figure 3, Table S6 |
| `live_lab` | [`sim/live_lab.py`](../sim/live_lab.py) E12, ten real agents, ten seeds | Table 13 |
| `tune` | validation grid (seeds 100-119) | Table 3 |
| `sens` | one-at-a-time sensitivity (seeds 100-119) | Supplement S1 |
| `unsw_replay` | [`sim/unsw_replay.py`](../sim/unsw_replay.py), full UNSW-NB15 capture, day 2 | Table 9 |
| `cidds_replay` | [`sim/cidds_replay.py`](../sim/cidds_replay.py), weeks 1 and 2 | Table 10 |
| `cidds_worm` | worm injected into the real CIDDS-001 contact graph, ten seeds | Table 12 |
| `cic_replay` | [`sim/cic_replay.py`](../sim/cic_replay.py) | Section 6, Supplement S3 |
| `committee_*` | [`sim/local_demo.py`](../sim/local_demo.py) with honest, faulty and Byzantine roles, 0/5/10% packet loss, with and without input agreement | Table 11 (E4), Section 5.8 (E5) |

## Expected run time

On the paper's workstation (Intel Core Ultra 9 275HX, 32 GB RAM) the whole run takes several hours; the
`pareto` step alone took 57 minutes and the live lab about 3 minutes per seed. The steps run one at a
time on one CPU core each.

## Numerical differences between machines

Results that depend on hosts close to an alarm threshold can change slightly between processors because
of floating-point rounding (Section 5.6 of the paper gives an example: 0.046% against 0.044% of healthy
traffic blocked). Means over 20 seeds and the conclusions are not affected. Use the package versions of
`requirements-lock.txt`, if present, to get as close as possible to the published numbers.
