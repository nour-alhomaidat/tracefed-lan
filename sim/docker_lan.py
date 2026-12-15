"""Run TrustFed-LAN as N Docker containers on one virtual LAN. Works on Windows (Docker Desktop),
Kali/Ubuntu (docker.io) and macOS; no Mininet needed.

    python -m sim.docker_lan --hosts 10 --rounds 8 --round-seconds 5 \
        --roles infected:10.0.0.10,poisoner:10.0.0.9,faulty-leader:10.0.0.1

It enrols the hosts, writes docker-compose.yml, starts the containers, waits for every agent to
finish, stops them and prints a summary. Each container gets its own IP on a bridge network,
real listeners on its open ports, and NET_ADMIN so its nftables rules enforce the untrusted zone.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import shutil
import subprocess
import sys
import time

from sim.summary import print_summary, summarise


def compose_yaml(n: int, subnet: str, until: float, configs: str, results: str, image: str,
                 flows: str | None = None) -> str:
    base = subnet.rsplit(".", 1)[0]
    lines = ["name: trustfed", "services:"]
    for i in range(1, n + 1):
        hid = f"{base}.{i}"
        cmd = (f"for p in $(python3 -c \"import json;print(' '.join(map(str,json.load(open('/configs/{hid}.json'))"
               f"['open_ports'])))\"); do python3 -m http.server $$p --bind {hid} >/dev/null 2>&1 & done; "
               f"python3 -m trustfed.agent --config /configs/{hid}.json --until-time {until:.0f} "
               f"--history /results/{hid}.history.json > /results/{hid}.log 2>&1; "
               f"nft list table inet trustfed > /results/{hid}.nft.txt 2>&1")
        lines += [
            f"  h{i}:",
            f"    image: {image}",
            "    cap_add: [NET_ADMIN]",
            f"    volumes: [\"{configs}:/configs:ro\", \"{results}:/results\""
            + (f", \"{flows}:/flows:ro\"" if flows else "") + "]",
            "    networks:",
            f"      lan: {{ipv4_address: {hid}}}",
            f"    command: [\"sh\", \"-c\", {json.dumps(cmd)}]",
        ]
    lines += ["networks:", "  lan:", "    driver: bridge", "    ipam:",
              f"      config: [{{subnet: {subnet}, gateway: {base}.254}}]"]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hosts", type=int, default=10)
    ap.add_argument("--rounds", type=int, default=8)
    ap.add_argument("--round-seconds", type=float, default=5)
    ap.add_argument("--roles", default="infected:10.0.0.10,poisoner:10.0.0.9,faulty-leader:10.0.0.1")
    ap.add_argument("--subnet", default="10.0.0.0/24", help="change it if 10.0.0.x is used on your network")
    ap.add_argument("--image", default="trustfed-agent:latest")
    ap.add_argument("--base", default=None, help="base image for the build (default python:3.12-slim)")
    ap.add_argument("--flows-dir", default=None, help="per-host flow CSVs instead of synthetic traffic")
    ap.add_argument("--workdir", default="docker_run")
    a = ap.parse_args()
    if shutil.which("docker") is None:
        sys.exit("docker not found. Windows: install Docker Desktop. Kali: sudo apt install docker.io docker-compose")

    work = os.path.abspath(a.workdir)
    configs, results = os.path.join(work, "configs"), os.path.join(work, "results")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(results)
    prefix = a.subnet.rsplit(".", 1)[0] + "."
    enroll = [sys.executable, "-m", "trustfed.enroll", "--hosts", str(a.hosts), "--subnet", prefix,
              "--round-seconds", str(a.round_seconds), "--enforce", "--demo-roles", a.roles, "--out", configs]
    if a.flows_dir:
        enroll += ["--flows-dir", "/flows"]
    subprocess.run(enroll, check=True)

    build = ["docker", "build", "-t", a.image, "."]
    if a.base:
        build[2:2] = ["--build-arg", f"BASE={a.base}"]
    subprocess.run(build, check=True)

    compose = os.path.join(work, "docker-compose.yml")
    with open(compose, "w") as fh:
        until = time.time() + 20 + (a.rounds + 1) * a.round_seconds    # 20 s for containers to start
        fh.write(compose_yaml(a.hosts, a.subnet, until, configs.replace("\\", "/"),
                              results.replace("\\", "/"), a.image,
                              os.path.abspath(a.flows_dir).replace("\\", "/") if a.flows_dir else None))
    dc = ["docker", "compose", "-f", compose]
    subprocess.run(dc + ["up", "-d"], check=True)
    try:
        deadline = time.time() + (a.rounds + 2) * a.round_seconds + 30
        print(f"{a.hosts} containers running; waiting up to {deadline - time.time():.0f}s")
        while time.time() < deadline and len(glob.glob(os.path.join(results, "*.history.json"))) < a.hosts:
            time.sleep(2)
        time.sleep(2)                      # let the containers write their firewall rules
    finally:
        subprocess.run(dc + ["down", "-t", "2"], check=False, capture_output=True)

    s = summarise(results, a.hosts)
    with open(os.path.join(results, "summary.json"), "w") as fh:
        json.dump(s, fh, indent=1)
    print_summary(s, results)


if __name__ == "__main__":
    main()
