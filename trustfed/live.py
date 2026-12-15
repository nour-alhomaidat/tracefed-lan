"""Live lab traffic for one agent: real TCP connections between hosts on one machine, a worm that
spreads through them, and ground truth of every infection (experiment E12, sim/live_lab.py).

Every host runs a small TCP service. Each round it opens benign connections to a few random peers, with
message counts, sizes and durations drawn from the same profiles as the synthetic benign flows. An infected
host whose latent period has passed also runs the worm: it scans each target with short connections to many
(virtual) service ports and then sends one exploit connection; a vulnerable host that accepts the exploit is
infected with probability p_inf and becomes active itself after `latency` rounds. The receiving host measures
every accepted connection (messages, bytes, duration, distinct ports per sender) and hands those flows to the
agent as its observations. Enforcement is done by the receiver: a connection from a sender in the agent's
untrusted or quarantined zone is closed before anything is read, so it neither counts as a contact nor can
infect. Because all hosts share 127.0.0.1, the sender names itself in the first line of each connection and
the scanned port is carried in that line (a real LAN would use the source address and the TCP port).
"""
from __future__ import annotations

import asyncio
import json
import random
import time

from . import synthetic as S
from .behavior import Flow
from .flows import FlowSource


class LiveTraffic(FlowSource):
    def __init__(self, agent, cfg: dict):
        self.agent, self.cfg = agent, cfg
        self.me = agent.id
        self.port = int(cfg["ports"][self.me])
        self.peers = {h: int(p) for h, p in cfg["ports"].items() if h != self.me}
        self.R = float(agent.R)
        self.t0 = float(cfg["t0"])                       # start of relative round 1, shared by all hosts
        seed = int(cfg.get("seed", 0))
        self.rng = random.Random(f"{seed}-{self.me}")
        import hashlib
        import numpy as np
        self.nrng = np.random.default_rng(int(hashlib.sha256(f"{seed}-{self.me}".encode()).hexdigest()[:8], 16))
        self.vulnerable = self.me in set(cfg.get("vulnerable", []))
        self.p_inf = float(cfg.get("p_inf", 0.5))
        self.latency = int(cfg.get("latency", 3))
        self.fanout = int(cfg.get("fanout", 4))
        self.conns = int(cfg.get("conns", 4))
        self.worm_targets = int(cfg.get("worm_targets", 3))
        self.scans = int(cfg.get("scans", 4))
        self.enforce = bool(cfg.get("enforce", True))
        self.infected_round: int | None = None
        self.active_round: int | None = None
        self.infected_by: str | None = None
        if self.me == cfg.get("patient_zero"):
            self.infected_round = self.active_round = int(cfg.get("worm_start", 4))
            self.infected_by = "seed"
        self.records: list[tuple] = []                   # (end_ts, src, vport, msgs, bytes, dur_ms, dropped)
        self.blocked = 0
        self.accepted = 0
        self.attempts = 0
        self._server = None
        self._tasks: list[asyncio.Task] = []
        self._stop = False

    # ------------------------------------------------------------------ time
    def round_now(self) -> int:
        return int((time.time() - self.t0) // self.R) + 1

    def zone_blocked(self) -> set[str]:
        a = self.agent
        if not self.enforce or not a.history:
            return set()
        last = a.history[-1]
        return set(last["untrusted"]) | set(last.get("quarantined", []))

    # ------------------------------------------------------------------ FlowSource
    def accepted_counts(self, start: float, end: float) -> dict[str, int]:
        """Flows accepted (not dropped) from each sender in the window: the contacts."""
        out: dict[str, int] = {}
        for r in self.records:
            if start <= r[0] < end and not r[6]:
                out[r[1]] = out.get(r[1], 0) + 1
        return out

    def window(self, start: float, end: float) -> list[Flow]:
        rec = [r for r in self.records if start <= r[0] < end]
        ports: dict[str, set] = {}
        for r in rec:
            ports.setdefault(r[1], set()).add(r[2])
        self.records = [r for r in self.records if r[0] >= start - 2 * self.R]
        return [Flow(src=r[1], pkts=max(1, r[3]), bytes=r[4], duration_ms=r[5], syn_pkts=1,
                     distinct_ports=len(ports[r[1]])) for r in rec]

    # ------------------------------------------------------------------ server
    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        t = time.time()
        try:
            head = json.loads((await asyncio.wait_for(reader.readline(), 5)).decode() or "{}")
            src, vport = head.get("src"), int(head.get("vport", 0))
            if src is None or src not in self.peers:
                return
            dropped = src in self.zone_blocked()     # dropped by this host's firewall, but still logged:
            msgs = nbytes = 0                         # the peer observes it, it is no contact, cannot infect
            exploit = False
            while True:
                line = await asyncio.wait_for(reader.readline(), 5)
                if not line or line.startswith(b"END"):
                    break
                msgs += 1
                nbytes += len(line)
                if line.startswith(b"EXPLOIT"):
                    exploit = True
            self.records.append((time.time(), src, vport, msgs, nbytes, (time.time() - t) * 1000.0, dropped))
            if dropped:
                self.blocked += 1
                return
            self.accepted += 1
            if exploit and self.vulnerable and self.infected_round is None and self.rng.random() < self.p_inf:
                r = self.round_now()
                self.infected_round, self.active_round, self.infected_by = r, r + self.latency, src
        except (asyncio.TimeoutError, ConnectionError, ValueError, OSError):
            pass
        finally:
            try:
                writer.close()                       # the server closes first: TIME_WAIT stays here
            except Exception:
                pass

    # ------------------------------------------------------------------ client
    async def connect(self, peer: str, vport: int, msgs: int, size: int, dur_s: float, exploit: bool = False):
        self.attempts += 1
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", self.peers[peer]), 3)
        except (OSError, asyncio.TimeoutError):
            return
        try:
            writer.write((json.dumps({"src": self.me, "vport": vport}) + "\n").encode())
            pause = dur_s / max(msgs, 1)
            for i in range(msgs):
                tag = b"EXPLOIT" if exploit and i == 0 else b"DATA"
                writer.write(tag + b" " + b"x" * max(1, size - len(tag) - 2) + b"\n")
                await writer.drain()
                if pause > 0:
                    await asyncio.sleep(pause)
            writer.write(b"END\n")
            await writer.drain()
            await asyncio.wait_for(reader.read(), 5)  # wait for the server to close
        except (OSError, asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    def benign(self, peer: str):
        f = S.benign_flow(self.me, "workstation", self.nrng)
        msgs = min(f.pkts, 60)
        return self.connect(peer, self.rng.choice((80, 443, 445, 22)), msgs, max(40, f.bytes // max(f.pkts, 1)),
                            min(f.duration_ms, 1500) / 1000.0)

    async def worm(self, targets: list[str]):
        jobs = []
        for t in targets:
            ports = self.rng.sample(range(1, 1024), self.scans)
            for p in ports:
                jobs.append(self.connect(t, p, self.rng.randint(1, 2), self.rng.randint(40, 80), 0.0))
            jobs.append(self.connect(t, 22, self.rng.randint(8, 20), self.rng.randint(60, 120),
                                     self.rng.uniform(0.005, 0.06), exploit=True))
        await asyncio.gather(*jobs)

    async def traffic_loop(self):
        while not self._stop:
            r = self.round_now()
            start = self.t0 + (r - 1) * self.R
            await asyncio.sleep(max(0.0, start + 0.05 * self.R - time.time()))
            if self._stop:
                break
            peers = list(self.peers)
            jobs = []
            for p in self.rng.sample(peers, min(self.fanout, len(peers))):
                for _ in range(self.conns):
                    jobs.append(self.benign(p))
            if self.active_round is not None and r >= self.active_round:
                jobs.append(self.worm(self.rng.sample(peers, min(self.worm_targets, len(peers)))))
            await asyncio.gather(*jobs)
            nxt = self.t0 + r * self.R
            await asyncio.sleep(max(0.0, nxt - time.time()))

    async def start(self):
        self._server = await asyncio.start_server(self.handle, "127.0.0.1", self.port, backlog=512)
        self._tasks.append(asyncio.create_task(self.traffic_loop()))

    async def stop(self):
        self._stop = True
        for t in self._tasks:
            t.cancel()
        if self._server:
            self._server.close()

    def log(self) -> dict:
        return {"host": self.me, "vulnerable": self.vulnerable, "infected_round": self.infected_round,
                "active_round": self.active_round, "infected_by": self.infected_by,
                "accepted": self.accepted, "blocked": self.blocked, "attempts": self.attempts}
