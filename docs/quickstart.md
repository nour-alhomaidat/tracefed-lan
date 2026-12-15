# Quick start

After [installation](installation.md), these commands show the scheme at work. Each takes a few minutes
or less.

## 1. Unit tests

```bash
python -m pytest -q
```

## 2. A worm outbreak with synthetic flows (no dataset needed)

```bash
python -m sim.outbreak --hosts 30 --rounds 25 --seeds 5
```

Prints the hosts infected with no containment, with detection-only trust and with TraceFed-LAN. The
synthetic flows only check that the code runs; they are not used for any result of the paper.

## 3. The same outbreak with real UNSW-NB15 flows

```bash
tracefed-get-data --full-dir dataset/unsw_full --partition-dir dataset/unsw   # once
tracefed-outbreak --data dataset/unsw --seeds 5 --experiments E0 --out results/quick
```

Results are written to `results/quick/summary.json` (means per policy) and `results/quick/E0_rounds.csv`
(one row per policy, seed and round). With five seeds the numbers are close to, but not the same as, the
paper's 20-seed results in Figure 2.

## 4. Real agents on this machine

```bash
tracefed-local-demo --hosts 7 --rounds 6 --roles infected:10.0.0.7,faulty-leader:10.0.0.1
```

Seven agents run as separate processes and exchange signed, encrypted UDP messages on 127.0.0.1. The
output shows, round by round, the trust table, the zones, the committee and whether every honest host
adopted the same result. More in [Real agents](real_agents.md).

## 5. The live lab: a worm between real agents

```bash
tracefed-live-lab --hosts 10 --rounds 10 --seeds 1 --out results/live_check
```

About three minutes. On Windows, allow the Python firewall prompt for private networks only: all traffic
stays on 127.0.0.1.

## What next

- Every experiment of the paper: [Reproducing the paper](reproducing.md).
- The same in the browser: [Running online](online.md).
- How the code is organised: [Architecture](architecture.md).
