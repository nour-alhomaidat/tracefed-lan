"""Run TrustFed-LAN agents on an emulated star LAN in Mininet.

Works on Ubuntu, Kali Linux and Windows (inside WSL2 Ubuntu/Kali). The default switch is a plain
Linux bridge (`lxbr`), which needs no Open vSwitch kernel module and no controller; this is what
makes it run on Kali and WSL2. Use `--switch ovsk` only if Open vSwitch works on your machine.

Setup (Ubuntu / Kali / WSL2):
    sudo apt install mininet bridge-utils iputils-ping nftables python3-numpy python3-cryptography
    python3 -m trustfed.enroll --hosts 20 --round-seconds 10 --enforce \
        --demo-roles infected:10.0.0.20,poisoner:10.0.0.19 --out configs/mn
    sudo python3 -m sim.mininet_topo --hosts 20 --configs configs/mn --rounds 15

Each host runs `python3 -m trustfed.agent`; results go to --out (<id>.history.json, <id>.log, summary.json).
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import shutil
import sys
import time

from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import OVSBridge, OVSKernelSwitch
from mininet.nodelib import LinuxBridge
from mininet.topo import Topo

from sim.summary import print_summary, summarise

SWITCHES = {"lxbr": LinuxBridge, "ovsbr": OVSBridge, "ovsk": OVSKernelSwitch}


class StarTopo(Topo):
    def build(self, n: int):
        sw = self.addSwitch("s1")
        for i in range(n):
            h = self.addHost(f"h{i + 1}", ip=f"10.0.0.{i + 1}/24")
            self.addLink(h, sw)


def check_tools(switch: str):
    need = ["ip", "nft"] + (["brctl"] if switch == "lxbr" else ["ovs-vsctl"])
    missing = [t for t in need if shutil.which(t) is None]
    if missing:
        sys.exit(f"missing tools: {missing}. Install: sudo apt install bridge-utils nftables iproute2")
    if os.geteuid() != 0:
        sys.exit("Mininet needs root: run with sudo")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hosts", type=int, default=20)
    ap.add_argument("--configs", default="configs/mn")
    ap.add_argument("--rounds", type=int, default=15)
    ap.add_argument("--switch", default="lxbr", choices=list(SWITCHES))
    ap.add_argument("--no-services", action="store_true", help="do not start listeners on the configs' open ports")
    ap.add_argument("--out", default="results/mininet")
    a = ap.parse_args()
    check_tools(a.switch)
    out = os.path.abspath(a.out)
    os.makedirs(out, exist_ok=True)
    for f in glob.glob(os.path.join(out, "*.history.json")):
        os.remove(f)
    with open(os.path.join(a.configs, "10.0.0.1.json")) as fh:
        R = float(json.load(fh)["round_seconds"])

    if a.switch == "lxbr":
        for k in ("arptables", "iptables", "ip6tables"):
            os.system(f"sysctl -qw net.bridge.bridge-nf-call-{k}=0 2>/dev/null")
    setLogLevel("warning")
    net = Mininet(topo=StarTopo(n=a.hosts), switch=SWITCHES[a.switch], controller=None, waitConnected=True)
    net.start()
    try:
        cwd = os.getcwd()
        until = time.time() + 10 + (a.rounds + 1) * R          # shared stop time for every agent
        for i in range(a.hosts):
            host = net.get(f"h{i + 1}")
            hid = f"10.0.0.{i + 1}"
            cfg_path = os.path.abspath(os.path.join(a.configs, f"{hid}.json"))
            with open(cfg_path) as fh:
                cfg = json.load(fh)
            if not a.no_services:              # real listeners so the leaders' port probes find them
                for port in cfg.get("open_ports", []):
                    host.cmd(f"{sys.executable} -m http.server {port} --bind {hid} >/dev/null 2>&1 &")
            host.cmd(f"cd {cwd} && {sys.executable} -m trustfed.agent --config {cfg_path} --until-time {until:.0f} "
                     f"--history {out}/{hid}.history.json > {out}/{hid}.log 2>&1 &")
        deadline = time.time() + (a.rounds + 2) * R + 15
        print(f"{a.hosts} agents running on switch '{a.switch}'; up to {deadline - time.time():.0f}s")
        while time.time() < deadline:
            if len(glob.glob(os.path.join(out, "*.history.json"))) == a.hosts:
                break
            time.sleep(2)
        # show the nftables rules one host applied, as evidence of enforcement
        rules = net.get("h1").cmd("nft list table inet trustfed 2>&1")
        with open(os.path.join(out, "h1.nft.txt"), "w") as fh:
            fh.write(rules)
    finally:
        for h in net.hosts:
            h.cmd("pkill -f trustfed.agent; pkill -f http.server")
        net.stop()

    s = summarise(out, a.hosts)
    with open(os.path.join(out, "summary.json"), "w") as fh:
        json.dump(s, fh, indent=1)
    print_summary(s, out)


if __name__ == "__main__":
    main()
