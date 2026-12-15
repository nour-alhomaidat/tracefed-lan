# TraceFed-LAN

Retrospective, peer-observed contact tracing for proactive and reversible worm containment in local area networks.
Reference implementation for the paper *TraceFed-LAN: Retrospective, Peer-Observed Contact Tracing for Proactive and Reversible Worm Containment in Local Area Networks*.
The Python package is still called `trustfed`; exposure tracing lives in `trustfed/exposure.py`.

## The idea: contact tracing for worms

When a host is found to be spreading (it starts sending attack traffic), the leaders look back over the
contact reports of the last W rounds for the hosts that accepted anomalous traffic from it, score their
exposure, and put the exposed hosts in a **quarantine zone** before they show symptoms. A quarantined host
cannot send traffic to others and does not take part in training, but it keeps reporting what it observes,
and it is released automatically after Q rounds without symptoms.

```bash
python -m sim.outbreak --hosts 30 --rounds 25 --seeds 5     # worm outbreak: none vs TrustFed vs TraceFed
```

## How it works

Every host runs an agent. In each round:

1. The host sends the leaders its posture score, its observations of the traffic it received from each peer
   (the share of anomalous flows according to the shared autoencoder), and, if trusted, its model update.
2. The leaders (2f+1) probe each host's open ports and compute trust as verified posture combined with the
   behaviour its peers observed (median over observers); they aggregate the updates of trusted,
   non-quarantined hosts with Krum.
3. The leaders first agree on the same inputs (Dolev-Strong authenticated broadcast); each leader then sends
   the result with its digest and a signed vote, and every host adopts the result that f+1 leaders agree on.
   A deviating leader is exposed by its own signed messages.
4. Every host drops connections from hosts in the untrusted or quarantined zone (nftables, or Windows
   Defender Firewall).

**Note:** the default data of the quick simulation is synthetic (`trustfed/synthetic.py`) and only checks
that the code runs. The paper's results come from `python -m sim.run_all` on real datasets (see below).

## Real data without installing anything

Open `notebooks/TraceFed_Colab.ipynb` in Google Colab (https://colab.research.google.com, then File, Upload
notebook), upload the project archive when asked, then Runtime, Run all. UNSW-NB15 is downloaded
automatically, experiments E0, E3 and E6 run in about 3 minutes, and the plots and results are downloaded.

Locally, the same in two commands:

```bash
git clone --depth 1 https://github.com/InitRoot/UNSW_NB15 && unzip UNSW_NB15/UNSW_NB15.zip -d unsw
python -m sim.unsw_outbreak --data unsw --seeds 5        # E0 outbreak, E3 poisoning, E6 sweep
```

The paper's numbers come from `python -m sim.run_all` (results in `results/v3/`), not from this quick command. Flow content is real
UNSW-NB15; the network (who talks to whom, infection) is simulated, because the released partition has no IPs.

### Full real capture (real IPs and timing)

```bash
pip install pandas
python -m sim.get_data                                   # downloads + verifies SHA-256 (~600 MB)
python -m sim.unsw_replay --data unsw_full               # replays day 2 (1.45 M flows, 44 hosts), ~2 min
```
The paper's run is step `unsw_replay` of `sim.run_all` (`results/v3/unsw_replay/`, Section 5.6).

## Layout

| Path | What it does | Paper section |
| --- | --- | --- |
| `trustfed/config.py` | default parameters | Table 1 |
| `trustfed/metrics.py` | 22 posture metrics, score, port verification, EPSS/KEV | 4.1 |
| `trustfed/behavior.py` | flow features, NumPy autoencoder, peer observations, behavioural trust | 4.2 |
| `trustfed/trust.py` | combined asymmetric trust, zones, leader election, f+1 majority | 4.3, 4.4 |
| `trustfed/fl.py` | Krum (default, after trust filtering), FedAvg, trimmed mean, earlier screening + trust-weighted trimmed mean (ablation) | 4.6 |
| `trustfed/exposure.py` | contact-graph exposure (retrospective, paper), ablations concurrent/cumulative (EXPM), quarantine decay, rollback point | 4.4 |
| `trustfed/committee.py` | `run_round`: the deterministic round every leader computes | 4.3-4.6 |
| `trustfed/crypto.py`, `protocol.py` | Ed25519, X25519+HKDF, AES-256-GCM, replay guard, messages | 4.6 |
| `trustfed/agent.py` | UDP agent run on every host | 5.1 |
| `trustfed/live.py`, `sim/live_lab.py` | live lab: real TCP traffic between agents, a worm with ground truth (E12) | 5.10 |
| `trustfed/enforce.py` | nftables rules for the untrusted zone | 4.3 |
| `trustfed/enroll.py` | one-time key generation and per-host configs | 3 |
| `trustfed/datasets.py` | CIC-IDS2017 loader, non-IID mapping onto hosts | 5.2 |
| `trustfed/flower_strategy.py` | the same aggregation as a Flower strategy | 5.1 |
| `sim/outbreak.py` | worm outbreak with dormant infections, synthetic flows (quick check) | 5.4 |
| `sim/unsw_outbreak.py`, `trustfed/realdata.py` | the same with real UNSW-NB15 flows: E0, E2, E3, E3b, E6-E8, E10, E11 | 5.5 |
| `sim/unsw_replay.py`, `sim/get_data.py` | replay of the FULL UNSW-NB15 capture with real IPs and timing | 5.6 |
| `sim/cic_replay.py` | replay of CIC-IDS2017 (GeneratedLabelledFlows): real LAN 192.168.10.0/24, Monday bootstraps, Tue-Fri replayed; `--inspect` first | 6 |
| `sim/cidds_replay.py` | replay of CIDDS-001 OpenStack weeks 1-2 (internal attackers) and the worm on its real contact graph (E9) | 5.7, 5.9 |
| `sim/unraveled_scan.py` | scan of the Unraveled (DAPT2021) labelled flows: attack stages, host pairs and days | 5.6 |
| `notebooks/TraceFed_Colab.ipynb` | everything above in Google Colab, no local installation | 5.5 |
| `sim/run_sim.py` | round-level simulator with attackers and baselines (E1-E4, E6) | 5.4 |
| `sim/local_demo.py` | N real agents on one machine | - |
| `sim/mininet_topo.py` | star LAN in Mininet (Linux bridge by default: Ubuntu, Kali, WSL2) | 5.1, E5 |
| `sim/docker_lan.py`, `Dockerfile` | the same LAN as Docker containers (Windows, Kali, Linux, macOS) | 5.1, E5 |
| `sim/summary.py` | per-round summary of the agents' histories | - |
| `tests/` | unit tests | - |

## Quick start

```bash
pip install -r requirements.txt
python -m pytest -q                        # 27 tests

# Simulator: TrustFed vs FedAvg vs trimmed mean, with 2 infected, 1 liar, 3 poisoners,
# 1 bad-mouthing host and a faulty leader in round 7
python -m sim.run_sim --hosts 20 --rounds 20 --seeds 3 --policy all

# Real agents on this machine (UDP + crypto), 7 hosts, 3-second rounds
python -m sim.local_demo --hosts 7 --rounds 6 --roles infected:10.0.0.7,faulty-leader:10.0.0.1
```

## Which platform?

| You have | Use | Command |
| --- | --- | --- |
| **Kali Linux** or Ubuntu | Mininet (fastest, closest to a real LAN) | `sudo apt install mininet bridge-utils iputils-ping nftables python3-numpy python3-cryptography` then `sudo python3 -m sim.mininet_topo ...` |
| **Windows**, simplest | Docker Desktop | `python -m sim.docker_lan --hosts 10 --rounds 8` |
| **Windows**, Mininet | WSL2 with Ubuntu or Kali, then as for Kali | in PowerShell (admin): `wsl --install -d Ubuntu`, then use the Kali row inside WSL |
| **Windows VMs** (EVE-NG, as in the thesis) | the agent directly on each VM | `python -m trustfed.agent --config <id>.json` as Administrator; zones are enforced with Windows Defender Firewall |

Mininet runs with a plain Linux bridge (`--switch lxbr`) because Open vSwitch often lacks its kernel module on Kali and WSL2; use `--switch ovsk` only where Open vSwitch works.

Tested here: Mininet 2.3 with a Linux bridge, and Docker 29 with Compose, each with 10 hosts, an infected host, a poisoner and a faulty leader; every host adopted the same result in every round, and the nftables rules were applied inside each host. Not tested here: Windows itself (the Windows Firewall code is covered by a unit test of the PowerShell it generates).

### Mininet on Kali (or Ubuntu / WSL2)

```bash
sudo apt install mininet bridge-utils iputils-ping nftables python3-numpy python3-cryptography
python3 -m trustfed.enroll --hosts 20 --round-seconds 10 --enforce \
    --demo-roles infected:10.0.0.20,poisoner:10.0.0.19,faulty-leader:10.0.0.1 --out configs/mn
sudo python3 -m sim.mininet_topo --hosts 20 --configs configs/mn --rounds 15 --out results/mn
```

### Docker on Windows (Docker Desktop) or Kali

```powershell
pip install numpy cryptography
python -m sim.docker_lan --hosts 10 --rounds 8 --round-seconds 5 --roles infected:10.0.0.10,poisoner:10.0.0.9,faulty-leader:10.0.0.1
```
If 10.0.0.x is already used on your network, add `--subnet 172.30.0.0/24`.

## Live lab: a worm spreading between real agents (E12)

```
py -3.13 -m sim.live_lab --hosts 10 --rounds 16 --seeds 10 --out results/v3/live_lab
```

Ten real agents run as separate processes on this machine and use the full protocol (UDP, signatures,
input agreement, committee). Every host also runs a small TCP service and exchanges real benign connections
with its peers; a worm started on one host scans and exploits its peers over those connections, and a
vulnerable host that accepts an exploit is infected and starts spreading after a latent period. Each host
logs when and by whom it was infected (ground truth). Enforcement is done by the receiving host, so no
administrator rights are needed. Runs no containment, detection-only trust and TraceFed-LAN on the same
seeds; about 3 minutes per seed. Results: `summary.json` and `runs.jsonl` (one line per run).

## Reproducing every result of the paper

```
py -3.13 -m sim.run_all            # Windows;  python -m sim.run_all elsewhere
py -3.13 -m sim.run_all --list     # what is done and what is pending
```

It runs all experiments in order (UNSW-NB15 outbreak E0-E11, operating-point sweep against PWC (PARETO), validation grid and sensitivity,
full UNSW-NB15 replay, CIDDS-001 replay and worm, CIC-IDS2017 replay, committee tests with real
agents) and writes each to `results/v3/<step>/`. Interrupted runs continue where they stopped.
Expected datasets: `dataset/unsw`, `dataset/unsw_full`, `dataset/CIDDS-001`, `dataset/TrafficLabelling_`.

The `summary.json` of every step in `results/v3/` is included in this repository: each table of the paper
can be checked against it without rerunning anything. Per-run logs (`runs.jsonl`) are not included because
they hold temporary paths of the machine that produced them; rerunning a step recreates them. The paper's
results were produced on Windows with Python 3.13 and the package versions in `requirements-lock.txt`.

## Running the paper experiments (manual, older notes)

1. **Data.** Download CIC-IDS2017 (TrafficLabelling CSVs). Convert and spread onto hosts:
   ```python
   from trustfed.datasets import cicids_rows, map_to_hosts, split_by_receiver
   rows = cicids_rows("Wednesday-workingHours.pcap_ISCX.csv")
   rows = map_to_hosts(rows, [f"10.0.0.{i}" for i in range(1, 21)], alpha=0.5)
   split_by_receiver(rows, "data/flows")
   ```
   Re-base the timestamps so they fall in the experiment's time range, or replay them.
2. **Enrol.** `python -m trustfed.enroll --hosts 20 --flows-dir data/flows --benign-csv data/benign.csv --enforce --out configs/mn`
3. **Run.** With Mininet (Kali/Ubuntu/WSL2): `sudo python3 -m sim.mininet_topo --hosts 20 --configs configs/mn --rounds 30`, or with Docker: `python -m sim.docker_lan --hosts 20 --rounds 30 --flows-dir data/flows`
4. **Simulator experiments.** For E1-E4 and E6 at scale, adapt `sim/run_sim.py` to draw flows from the converted CSVs instead of `synthetic.py`, and sweep the parameters in `trustfed/config.py`.
5. Repeat every configuration with at least 5 seeds; report mean and standard deviation.

## Known limits (also in the paper)

- Host-internal metrics are self-reported; only open ports are verified.
- A per-flow autoencoder catches scans well but not brute force that looks like normal flows; add window-level features (connection counts) if that matters.
- Hosts join through enrolment (new configs); there is no dynamic join message yet.
- UDP without retransmission: relays and results are sent twice, and input agreement plus state recovery keep honest hosts in step (98% of honest host-rounds adopted a result at 10% loss in our tests); agreement assumes synchronous rounds.
