"""TrustFed-LAN agent: one process per host, talking UDP to its peers.

Rounds are aligned to wall-clock time (round r starts at r * round_seconds), with three phases:
  0.00 R  every host sends POSTURE, OBS and (if eligible) UPDATE to the current leaders, each with a
          receiver-independent signature over (round, type, sender, hash of the body);
          leaders probe every host's ports
  0.30-0.50 R  input agreement (if enabled): f+1 steps of Dolev-Strong authenticated broadcast among
          the leaders, so that every honest leader ends with the same set of signed report items
  0.55 R  each leader runs `run_round` on the agreed items and sends RESULT (with a signed vote) to every host
  0.90 R  every host adopts the RESULT digest held by f+1 leaders

Run:  python -m trustfed.agent --config configs/10.0.0.1.json
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import random
import time

import numpy as np

from . import metrics as M
from .behavior import Autoencoder, alarm_threshold, featurize, observe_peers
from collections import Counter

from .committee import PostureReport, RoundInputs, _digest, new_memory, run_round
from . import enforce
from .config import Params
from .crypto import Identity, ReplayGuard, verify
from .fl import local_update
from .flows import CsvFlowSource, SyntheticFlowSource
from .protocol import Message, MsgType, decode, encode, peek_sender
from .trust import majority, sort_hosts

log = logging.getLogger("trustfed")


async def probe_ports(ip: str, ports, timeout: float = 0.3) -> list[int]:
    async def one(p):
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(ip, p), timeout)
            w.close()
            return p
        except (OSError, asyncio.TimeoutError):
            return None
    return sorted(p for p in await asyncio.gather(*(one(p) for p in ports)) if p is not None)


class Agent(asyncio.DatagramProtocol):
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.id: str = cfg["id"]
        self.me = Identity.from_dict(cfg["identity"])
        self.peers: dict[str, dict] = cfg["peers"]               # id -> {addr, sign_pub, dh_pub}
        self.hosts = sort_hosts(list(self.peers) + [self.id])
        self.P = Params.from_dict(cfg.get("params", {}))
        self.R = float(cfg.get("round_seconds", 10))
        self.role = cfg.get("demo_role", "honest")              # demo: honest|liar|poisoner|faulty-leader
        self.findings = cfg.get("findings", {})
        self.open_ports = cfg.get("open_ports", [])
        self.probe = cfg.get("probe", True)
        self.keys: dict[str, bytes] = {}
        self.guard = ReplayGuard()
        self.counter = int(time.time() * 1000)
        # shared state, identical on every honest host after each round
        self.trust = {h: self.P.initial_trust for h in self.hosts}
        self.strikes: dict[str, float] = {}
        self.memory: dict = new_memory()                         # exposure-tracing state
        self.leaders = self.hosts[:self.P.n_leaders]
        self.penalized: set[str] = set()
        theta0 = cfg.get("initial_model")
        self.theta = np.array(theta0, dtype=np.float32) if theta0 else Autoencoder(h=self.P.hidden, seed=0).get()
        self.theta_alarm = float(cfg.get("initial_alarm", "inf"))
        # per-round inboxes
        self.inbox: dict[int, dict[str, dict]] = {}
        src = cfg.get("flows", "synthetic")
        self.live = None
        self.current_round: int | None = None
        if cfg.get("live"):                                   # live lab (E12): real TCP traffic and a worm
            from .live import LiveTraffic
            self.live = LiveTraffic(self, cfg["live"])
            self.flows = self.live
        elif src == "synthetic":
            self.flows = SyntheticFlowSource(self.id, self.hosts, cfg.get("demo_roles", {}),
                                             seed=abs(hash(self.id)) % 2**32)
        else:
            self.flows = CsvFlowSource(src)
        self.history: list[dict] = []
        self.sent_msgs = self.sent_bytes = 0          # cost accounting (E5)
        self.ia_msgs = self.ia_bytes = 0              # of which input agreement (leader-to-leader relays)
        self.drop_rate = float(cfg.get("drop_rate", 0.0))   # test only: drop outgoing datagrams at random
        self.copies = int(cfg.get("copies", 2))
        self._rnd = random.Random(abs(hash(self.id)) % 2**32)
        # input agreement state, per round: (orig, type, stmt_round, hash) -> item
        self.items: dict[int, dict[tuple, dict]] = {}
        self.pending: dict[int, list[tuple]] = {}
        self.step: dict[int, int] = {}
        self.adopted_round: int | None = None
        self.adopted_digest: dict[int, str] = {}
        self.votes_seen: dict[int, dict[str, dict]] = {}
        self.first_round: int | None = None
        self.adopted_state: dict | None = None

    # ------------------------------------------------------------------ transport
    def connection_made(self, transport):
        self.transport = transport

    def key_for(self, peer: str) -> bytes:
        if peer not in self.keys:
            self.keys[peer] = self.me.pairwise_key(self.peers[peer]["dh_pub"], self.id, peer)
        return self.keys[peer]

    def send(self, to: str, mtype: MsgType, rnd: int, body: dict):
        if to == self.id:
            self.handle(Message(mtype, self.id, self.id, rnd, 0, body))
            return
        # relays and results are sent `copies` times (UDP has no retransmission); duplicates are ignored
        copies = self.copies if mtype in (MsgType.RELAY, MsgType.RESULT) else 1
        for _ in range(copies):
            self.counter += 1
            data = encode(Message(mtype, self.id, to, rnd, self.counter, body), self.me, self.key_for(to))
            self.sent_msgs += 1
            self.sent_bytes += len(data)
            if mtype == MsgType.RELAY:
                self.ia_msgs += 1
                self.ia_bytes += len(data)
            if self.drop_rate and self._rnd.random() < self.drop_rate:
                continue
            self.transport.sendto(data, tuple(self.peers[to]["addr"]))

    def datagram_received(self, data, addr):
        sender = peek_sender(data)
        if sender not in self.peers:
            return
        m = decode(data, self.peers[sender]["sign_pub"], self.key_for(sender), self.guard)
        if m is None or m.receiver != self.id:
            log.warning("%s dropped invalid message from %s", self.id, sender)
            return
        self.handle(m)

    def handle(self, m: Message):
        if m.type == MsgType.RELAY:
            self.on_relay(m)
            return
        if self.P.input_agreement and m.type.value in ("POSTURE", "OBS", "UPDATE") and self.id in self.leaders:
            self.accept_direct(m.round, m.sender, m.type.value, m.body)
        box = self.inbox.setdefault(m.round, {})
        box.setdefault(m.type.value, {})[m.sender] = m.body

    # ------------------------------------------------------------------ input agreement (Dolev-Strong)
    @staticmethod
    def body_hash(body: dict) -> str:
        return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    @staticmethod
    def stmt(sr: int, typ: str, orig: str, h: str) -> bytes:
        return f"{sr}|{typ}|{orig}|{h}".encode()

    def pub(self, h: str) -> str:
        return self.me.sign_pub if h == self.id else self.peers[h]["sign_pub"]

    def signed(self, r: int, typ: str, body: dict) -> dict:
        """Attach a receiver-independent signature, so leaders can relay the report as evidence."""
        h = self.body_hash(body)
        return {**body, "_st": {"h": h, "sig": self.me.sign(self.stmt(r, typ, self.id, h))}}

    def item_valid(self, it: dict) -> bool:
        if it["o"] not in self.hosts:
            return False
        if it["t"] != "VOTE" and it["h"] != self.body_hash(it["b"]):
            return False
        return verify(self.pub(it["o"]), self.stmt(it["sr"], it["t"], it["o"], it["h"]), it["sig"])

    def chain_valid(self, r: int, it: dict, chain: list) -> int:
        """Number of distinct current leaders with a valid relay signature on the item."""
        seen = set()
        base = self.stmt(it["sr"], it["t"], it["o"], it["h"]) + f"|relay|{r}".encode()
        for l, sig in chain:
            if l in self.leaders and l not in seen and verify(self.pub(l), base, sig):
                seen.add(l)
        return len(seen)

    def accept_direct(self, r: int, sender: str, typ: str, body: dict):
        st = body.get("_st") if isinstance(body, dict) else None
        if not st:
            return
        b = {k: v for k, v in body.items() if k != "_st"}
        it = {"o": sender, "t": typ, "sr": r, "h": st["h"], "sig": st["sig"], "b": b}
        if self.item_valid(it):
            self.items.setdefault(r, {}).setdefault((sender, typ, r, st["h"]), {**it, "chain": []})

    def on_relay(self, m: Message):
        r, it, chain = m.round, m.body["item"], m.body["chain"]
        if self.id not in self.leaders or not self.item_valid(it):
            return
        key = (it["o"], it["t"], it["sr"], it["h"])
        store = self.items.setdefault(r, {})
        if key in store:
            return
        s = max(1, self.step.get(r, 0))          # a relay received during step s needs s leader signatures
        if self.chain_valid(r, it, chain) < s:
            return
        store[key] = {**it, "chain": chain}
        if s <= self.P.f:                         # relay it once more in the next step
            self.pending.setdefault(r, []).append(key)

    def relay_step(self, r: int, k: int):
        """Step k of f+1: relay (with our signature) the items held directly (k = 1) or newly accepted."""
        self.step[r] = k
        if self.id not in self.leaders:
            return
        store = self.items.setdefault(r, {})
        keys = [key for key, it in store.items() if not it["chain"]] if k == 1 else self.pending.pop(r, [])
        others = [l for l in self.leaders if l != self.id]
        for key in sorted(keys):
            it = store[key]
            base = self.stmt(it["sr"], it["t"], it["o"], it["h"]) + f"|relay|{r}".encode()
            chain = list(it["chain"]) + [[self.id, self.me.sign(base)]]
            it["chain"] = chain
            item = {f: it[f] for f in ("o", "t", "sr", "h", "sig", "b")}
            targets = others
            if self.role == "byz-leader":         # demo attack: withhold in step 1, reveal to one leader late
                targets = [] if k == 1 else others[:1]
                if k > 1:
                    chain = chain[-1:]
            for l in targets:
                self.send(l, MsgType.RELAY, r, {"item": item, "chain": chain})
        if self.role == "byz-leader" and k == self.P.f + 1:
            for key in sorted(store):                # late reveal of everything it held directly
                it = store[key]
                if len(it["chain"]) <= 1 and others:
                    base = self.stmt(it["sr"], it["t"], it["o"], it["h"]) + f"|relay|{r}".encode()
                    item = {f: it[f] for f in ("o", "t", "sr", "h", "sig", "b")}
                    self.send(others[0], MsgType.RELAY, r, {"item": item, "chain": [[self.id, self.me.sign(base)]]})

    def recover_state(self, r: int):
        """After a failed or missed round, honest leaders may hold different states. Every leader's last
        adopted state is in the agreed items; the most recent state that f+1 leaders hold was adopted
        by at least one honest leader, and its digest binds its content, so a stale leader installs it."""
        claims = {}
        for (o, t, sr, h), it in self.items.get(r, {}).items():
            if t == "STATE" and it["chain"] and o in self.leaders and it["b"].get("state"):
                st = it["b"]["state"]
                claims.setdefault((st["r"], st["d"]), []).append((o, st))
        support = [(k, [st for _, st in v]) for k, v in claims.items() if len({o for o, _ in v}) >= self.P.f + 1]
        if not support:
            return
        (ra, d), sts = max(support, key=lambda kv: kv[0][0])
        if self.adopted_state and (self.adopted_state["r"], self.adopted_state["d"]) == (ra, d):
            return
        for st in sts:
            theta = np.array(st["theta"], dtype=np.float32)
            if _digest(ra, st["trust"], st["leaders"], theta, st["strikes"], st["memory"]) == d:
                self.trust = {h: float(st["trust"][h]) for h in self.hosts}
                self.strikes = {h: float(v) for h, v in st["strikes"].items()}
                self.memory, self.theta = st["memory"], theta
                self.adopted_round, self.adopted_digest[ra], self.adopted_state = ra, d, st
                log.info("%s round %d: recovered state of round %d from the committee", self.id, r, ra)
                return

    def agreed_inputs(self, r: int):
        """Inputs of round r from the agreed item set; equivocating senders are dropped and penalised."""
        store = {k: v for k, v in self.items.get(r, {}).items() if v["chain"]}   # only items that went
        by = {}                                                                     # through the broadcast
        for (o, t, sr, h), it in store.items():
            by.setdefault((o, t, sr), {})[h] = it
        equivocators, chosen = set(), {}
        for (o, t, sr), hs in by.items():
            if t == "VOTE":
                continue
            if len(hs) > 1:
                equivocators.add(o)
            else:
                chosen[(o, t)] = next(iter(hs.values()))["b"]
        faulty_votes = set()
        prev = self.adopted_digest.get(r - 1)
        for (o, t, sr), hs in by.items():
            if t == "VOTE" and sr == r - 1 and prev is not None and any(h != prev for h in hs):
                faulty_votes.add(o)
        for (o, t), b in chosen.items():                  # evidence forwarded by hosts in their reports
            if t == "OBS" and prev is not None:
                for X, d, sig in b.get("ev", []):
                    if X in self.hosts and d != prev and verify(self.pub(X), self.stmt(r - 1, "VOTE", X, d), sig):
                        faulty_votes.add(X)
        pick = lambda t: {o: b for (o, tt), b in chosen.items() if tt == t and o not in equivocators}
        return pick("POSTURE"), pick("OBS"), pick("UPDATE"), pick("PROBE"), equivocators, faulty_votes

    # ------------------------------------------------------------------ round logic
    def eligible(self) -> bool:
        trusted = [h for h in self.hosts if self.trust[h] >= self.P.tau]
        return len(trusted) < self.P.m + 1 or self.trust[self.id] >= self.P.tau

    async def phase_report(self, r: int):
        model = Autoencoder(h=self.P.hidden).set(self.theta)
        now = time.time()
        flows = self.flows.window(now - self.R, now)
        obs = observe_peers(model, flows, self.theta_alarm)
        counts = Counter(f.src for f in flows)          # flows accepted from each sender this window
        if self.live:                                   # live lab: dropped flows are observed, not contacts
            acc = self.live.accepted_counts(now - self.R, now)
            counts = Counter({k: n for k, n in acc.items() if n > 0})
        contacts = {k: [n, round(obs.get(k, 0.0) * n, 3)] for k, n in counts.items()}
        trusted = {h for h in self.hosts if self.trust[h] >= self.P.tau}
        boot = len(trusted) < self.P.m + 1
        Xall = featurize([f for f in flows if boot or f.src in trusted])
        X = Xall[model.errors(Xall) <= self.theta_alarm] if len(Xall) else Xall
        if len(Xall) >= 20:
            self.theta_alarm = alarm_threshold(model, Xall, self.P.alarm_k)

        all_findings = {**self.findings, **M.findings_from_ports(self.open_ports)}
        score, ports = M.posture_score(all_findings), self.open_ports
        if self.role == "liar":
            score, ports = 0.0, []
        posture = {"score": score, "open_ports": ports, "fail_closed": M.fails_closed(self.findings)}
        upd = None
        if self.eligible():
            u = local_update(self.theta, X, self.P.hidden, self.P.local_steps, self.P.local_lr, seed=r)
            if self.role == "poisoner":
                u = -8.0 * u
            upd = u.tolist()
        ia = self.P.input_agreement
        if self.first_round is None:
            self.first_round = r
        for i, l in enumerate(self.leaders):
            ob = {"obs": obs, "contacts": contacts}
            if ia:                                         # forward signed votes that conflict with what
                prev = self.adopted_digest.get(r - 1)      # we adopted: evidence against a leader
                ev = [[X, v["digest"], v["vote"]] for X, v in sorted(self.votes_seen.get(r - 1, {}).items())
                      if prev is not None and v["digest"] != prev]
                if ev:
                    ob["ev"] = ev
            if self.role == "equivocator":                 # demo attack: a different report to each leader
                ob = {"obs": {k: min(1.0, v + 0.3 * i) for k, v in obs.items()}, "contacts": contacts}
            self.send(l, MsgType.POSTURE, r, self.signed(r, "POSTURE", posture) if ia else posture)
            self.send(l, MsgType.OBS, r, self.signed(r, "OBS", ob) if ia else ob)
            if upd is not None:
                body = {"update": upd}
                self.send(l, MsgType.UPDATE, r, self.signed(r, "UPDATE", body) if ia else body)
        if self.id in self.leaders:
            probes = {}
            for h in self.hosts:
                ip = self.peers[h]["addr"][0] if h != self.id else self.id
                probes[h] = await probe_ports(ip, M.PROBED_PORTS) if self.probe else []
            if ia:
                body = {"probes": probes}
                st = self.signed(r, "PROBE", body)["_st"]
                self.items.setdefault(r, {})[(self.id, "PROBE", r, st["h"])] = {
                    "o": self.id, "t": "PROBE", "sr": r, "h": st["h"], "sig": st["sig"], "b": body, "chain": []}
                claim = {"state": self.adopted_state}             # last adopted state, for recovery
                st = self.signed(r, "STATE", claim)["_st"]
                self.items[r][(self.id, "STATE", r, st["h"])] = {
                    "o": self.id, "t": "STATE", "sr": r, "h": st["h"], "sig": st["sig"], "b": claim, "chain": []}
                for X, v in self.votes_seen.get(r - 1, {}).items():     # evidence of conflicting votes
                    if v["digest"] != self.adopted_digest.get(r - 1):
                        self.items[r][(X, "VOTE", r - 1, v["digest"])] = {
                            "o": X, "t": "VOTE", "sr": r - 1, "h": v["digest"], "sig": v["vote"], "b": {}, "chain": []}
            else:
                for l in self.leaders:
                    self.send(l, MsgType.PROBE, r, {"probes": probes})

    def phase_compute(self, r: int):
        if self.id not in self.leaders:
            return
        if self.P.input_agreement:
            self.recover_state(r)
            post, obs_, upd_, prob_, equiv, fv = self.agreed_inputs(r)
            penalized = equiv | fv
        else:
            box = self.inbox.get(r, {})
            post, obs_, upd_ = box.get("POSTURE", {}), box.get("OBS", {}), box.get("UPDATE", {})
            prob_, penalized = box.get("PROBE", {}), set(self.penalized)
        posture = {h: PostureReport(b["score"], b["open_ports"], b["fail_closed"]) for h, b in post.items()}
        inp = RoundInputs(
            round=r, hosts=self.hosts, prev_trust=dict(self.trust), posture=posture,
            probes={l: b["probes"] for l, b in prob_.items()},
            observations={h: b["obs"] for h, b in obs_.items()},
            updates={h: np.array(b["update"], dtype=np.float32) for h, b in upd_.items()},
            theta=self.theta, penalized=penalized, strikes=dict(self.strikes),
            contacts={h: b.get("contacts", {}) for h, b in obs_.items()},
            memory=self.memory)
        res = run_round(inp, self.P)
        body = {"trust": res.trust, "strikes": res.strikes, "leaders": res.leaders,
                "theta": res.theta.tolist(), "digest": res.digest,
                "untrusted": res.untrusted, "quarantined": res.quarantined, "rejected": res.rejected,
                "rolled_back_to": res.rolled_back_to, "memory": res.memory}
        bad = dict(body, trust={h: 1.0 for h in res.trust}, digest="tampered-" + res.digest)
        for i, h in enumerate(self.hosts):
            b = body
            if self.role == "faulty-leader" or (self.role == "byz-leader" and i % 2):   # demo attacks
                b = bad                                     # whitewash all hosts / split the hosts
            b = dict(b, vote=self.me.sign(self.stmt(r, "VOTE", self.id, b["digest"])))
            self.send(h, MsgType.RESULT, r, b)

    def phase_adopt(self, r: int):
        results = self.inbox.get(r, {}).get("RESULT", {})
        results = {l: b for l, b in results.items() if l in self.leaders
                   and verify(self.pub(l), self.stmt(r, "VOTE", l, b["digest"]), b.get("vote", ""))}
        self.votes_seen[r] = {l: {"digest": b["digest"], "vote": b["vote"]} for l, b in results.items()}
        win, faulty = majority({l: b["digest"] for l, b in results.items()}, self.P.f + 1)
        if win is None:
            log.warning("%s round %d: no f+1 agreement (%d results)", self.id, r, len(results))
            return
        b = next(v for v in results.values() if v["digest"] == win)
        self.trust = {h: float(b["trust"][h]) for h in self.hosts}
        self.strikes = {h: float(v) for h, v in b["strikes"].items()}
        self.memory = b.get("memory", new_memory())
        quarantined = b.get("quarantined", [])
        self.theta = np.array(b["theta"], dtype=np.float32)
        self.penalized = set(faulty)
        if self.P.input_agreement:     # the committee comes from the agreed result; faulty leaders are
            self.leaders = list(b["leaders"])[:self.P.n_leaders]    # removed through signed evidence next round
        else:
            self.leaders = [l for l in b["leaders"] if l not in faulty][:self.P.n_leaders]
        self.adopted_round, self.adopted_digest[r] = r, win
        self.adopted_state = {"r": r, "d": win, "trust": b["trust"], "strikes": b["strikes"],
                              "leaders": b["leaders"], "theta": b["theta"], "memory": b.get("memory", {})}
        if self.cfg.get("enforce"):
            if not enforce.apply(b["untrusted"] + quarantined, int(self.cfg["listen"][1])):
                log.warning("%s could not apply nftables rules", self.id)
        self.history.append({"round": r, "untrusted": b["untrusted"], "quarantined": quarantined,
                             "rolled_back_to": b.get("rolled_back_to"), "leaders": self.leaders,
                             "faulty": faulty, "digest": win[:12], "rejected": b["rejected"],
                             "sent_msgs": self.sent_msgs, "sent_bytes": self.sent_bytes,
                             "ia_msgs": self.ia_msgs, "ia_bytes": self.ia_bytes,
                             "cpu_s": round(time.process_time(), 3)})
        log.info("%s round %d adopted %s untrusted=%s quarantined=%s leaders=%s faulty=%s", self.id, r,
                 win[:8], b["untrusted"], quarantined, self.leaders, faulty)
        self.inbox = {k: v for k, v in self.inbox.items() if k >= r}
        self.items = {k: v for k, v in self.items.items() if k > r}
        self.votes_seen = {k: v for k, v in self.votes_seen.items() if k >= r}

    async def run(self, rounds: int | None = None, until: float | None = None):
        """Run `rounds` rounds, or every round that starts before the shared deadline `until`
        (so agents started a few seconds apart still stop on the same round)."""
        done = 0
        while rounds is None or done < rounds:
            now = time.time()
            r = int(now // self.R) + 1
            start = r * self.R
            if until is not None and start + self.R > until:
                break
            await asyncio.sleep(start - now)
            self.current_round = r
            await self.phase_report(r)
            if self.P.input_agreement:
                steps = self.P.f + 1
                for k in range(1, steps + 1):
                    await asyncio.sleep(max(0, start + (0.30 + 0.20 * (k - 1) / steps) * self.R - time.time()))
                    self.relay_step(r, k)
            await asyncio.sleep(max(0, start + 0.55 * self.R - time.time()))
            self.phase_compute(r)
            await asyncio.sleep(max(0, start + 0.90 * self.R - time.time()))
            self.phase_adopt(r)
            done += 1


async def main_async(cfg: dict, rounds: int | None, until: float | None = None):
    loop = asyncio.get_running_loop()
    host, port = cfg["listen"]
    agent = Agent(cfg)
    await loop.create_datagram_endpoint(lambda: agent, local_addr=(host, port))
    if agent.live:
        await agent.live.start()
    await agent.run(rounds, until)
    if agent.live:
        await agent.live.stop()
    agent.transport.close()
    return agent


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--rounds", type=int, default=None)
    ap.add_argument("--until-time", type=float, default=None, help="unix time after which no round starts")
    ap.add_argument("--history", default=None, help="write adopted round results to this JSON file")
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    with open(a.config) as fh:
        cfg = json.load(fh)
    agent = asyncio.run(main_async(cfg, None if a.until_time else a.rounds, a.until_time))
    if a.history:
        with open(a.history, "w") as fh:
            json.dump(agent.history, fh, indent=1)
    if agent.live and cfg["live"].get("log"):
        with open(cfg["live"]["log"], "w") as fh:
            json.dump(agent.live.log(), fh)


if __name__ == "__main__":
    main()
