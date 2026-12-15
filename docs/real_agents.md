# Real agents

The experiments of Section 5.5 run the round function in an emulator. This guide runs the full agent of
[`trustfed/agent.py`](../trustfed/agent.py): separate processes that exchange signed and encrypted UDP
messages, agree on their inputs and vote on every result.

## Agents on one machine

```bash
tracefed-local-demo --hosts 7 --rounds 6 --roles infected:10.0.0.7,faulty-leader:10.0.0.1
```

Roles: `infected`, `poisoner`, `liar`, `faulty-leader`, `byz-leader`, `equivocator`; `--drop-rate 0.1` drops 10%
of datagrams, and `--no-input-agreement` turns off the Dolev–Strong step (the E4 comparison of Table 11).

## Live lab: a worm between real agents (E12)

```bash
tracefed-live-lab --hosts 10 --rounds 16 --seeds 10 --out results/v3/live_lab
```

Ten agents run the full protocol; every host also runs a TCP service and exchanges real benign
connections with its peers, and a scripted worm spreads over those connections from round 4. Every
infection is logged with its time and source, which gives the ground truth. Each receiving host drops
connections from untrusted and quarantined senders itself, so no administrator rights are needed. The
three policies (no containment, detection-only trust, TraceFed-LAN) run with the same seeds, about
3 minutes per seed. Results: `summary.json` (Table 13 of the paper) and `runs.jsonl` (one line per run;
it holds local temporary paths and is not committed).

All traffic stays on 127.0.0.1, and the worm is a script that only exchanges text messages; nothing
malicious runs on the machine.

## Mininet (Linux, or WSL2 on Windows)

```bash
sudo apt install mininet bridge-utils iputils-ping nftables python3-numpy python3-cryptography
tracefed-enroll --hosts 20 --round-seconds 10 --enforce \
    --demo-roles infected:10.0.0.20,poisoner:10.0.0.19,faulty-leader:10.0.0.1 --out configs/mn
sudo python3 -m sim.mininet_topo --hosts 20 --configs configs/mn --rounds 15 --out results/mn
```

Mininet uses a plain Linux bridge (`--switch lxbr`), because Open vSwitch often lacks its kernel module
on Kali and WSL2; use `--switch ovsk` where Open vSwitch works. On Windows, install WSL2 first
(`wsl --install -d Ubuntu` in an administrator PowerShell) and run the commands inside it.

## Docker (Windows, macOS, Linux)

```bash
python -m sim.docker_lan --hosts 10 --rounds 8 --round-seconds 5 \
    --roles infected:10.0.0.10,poisoner:10.0.0.9,faulty-leader:10.0.0.1
```

Needs Docker Desktop (or Docker Engine with Compose). If 10.0.0.x is already used on your network, add
`--subnet 172.30.0.0/24`.

## Physical hosts or virtual machines

1. On one machine, create the keys and one configuration file per host:
   `tracefed-enroll --hosts 10 --subnet 192.168.1. --out configs/lab`.
2. Copy `configs/lab/<address>.json` to the matching host. **These files hold private keys: never commit
   or share them** (`configs/` is in `.gitignore`).
3. On every host, as administrator or root: `tracefed-agent --config <address>.json`.

Zones are enforced with nftables on Linux and with Windows Defender Firewall on Windows
([`trustfed/enforce.py`](../trustfed/enforce.py)). The real agents of the paper ran on one machine, not on
a physical network (Section 6 of the paper).
