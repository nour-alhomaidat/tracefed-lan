"""One TrustFed-LAN round as computed by every leader.

`run_round` is a pure, deterministic function: honest leaders that receive the same signed
inputs produce byte-identical results, so a leader whose result hash differs from the
f+1 majority is faulty (paper Sections 4.4-4.5).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Mapping

import numpy as np

from . import metrics as M
from .behavior import behaviour_trust, network_baseline
from .config import Params
from .fl import AggregationResult, aggregate, fedavg, krum, model_hash, trust_weighted_trimmed_mean
from .exposure import exposure_scores_variant, exposure_scores, rollback_point
from .trust import asymmetric_update, combine, elect_leaders, sort_hosts, zones


@dataclass
class PostureReport:
    score: float                     # self-reported s_j
    open_ports: list[int]            # self-reported open ports
    fail_closed: bool = False        # self-reported critical finding / KEV hit


@dataclass
class RoundInputs:
    round: int
    hosts: list[str]
    prev_trust: dict[str, float]
    posture: dict[str, PostureReport]
    probes: dict[str, dict[str, list[int]]]          # leader -> host -> ports seen open
    observations: dict[str, dict[str, float]]        # observer -> peer -> a_ij
    updates: dict[str, np.ndarray]                   # host -> model update
    theta: np.ndarray                                # current global model
    penalized: set[str] = field(default_factory=set) # leaders found faulty last round
    strikes: dict[str, float] = field(default_factory=dict)  # misbehaviour memory, carried between rounds
    contacts: dict[str, dict[str, list]] = field(default_factory=dict)  # receiver -> sender -> [accepted, anomalous]
    memory: dict = field(default_factory=dict)       # tracing state carried between rounds (see new_memory)


def new_memory() -> dict:
    return {"contacts": [], "exposure": {}, "symptomatic": [], "checkpoints": []}


@dataclass
class RoundResult:
    round: int
    trust: dict[str, float]
    raw: dict[str, float]
    posture_trust: dict[str, float]
    behaviour: dict[str, float | None]
    s_hat: dict[str, float]
    hidden_ports: dict[str, list[int]]
    trusted: list[str]
    untrusted: list[str]
    leaders: list[str]
    theta: np.ndarray
    accepted: list[str]
    rejected: list[str]
    digest: str
    strikes: dict[str, float] = field(default_factory=dict)
    quarantined: list[str] = field(default_factory=list)
    exposure: dict[str, float] = field(default_factory=dict)
    symptomatic: list[str] = field(default_factory=list)
    rolled_back_to: int | None = None
    memory: dict = field(default_factory=new_memory)
    committee_degraded: bool = False   # leaders not all trusted (bootstrap or mass quarantine); see run_round

    def summary(self) -> dict:
        return {"round": self.round, "trusted": self.trusted, "untrusted": self.untrusted,
                "quarantined": self.quarantined, "rolled_back_to": self.rolled_back_to,
                "leaders": self.leaders, "accepted": self.accepted, "rejected": self.rejected,
                "committee_degraded": self.committee_degraded, "digest": self.digest[:16]}


def _digest(rnd: int, trust: Mapping[str, float], leaders: list[str], theta: np.ndarray,
            strikes: Mapping[str, float], memory: dict | None = None) -> str:
    payload = json.dumps({"r": rnd, "t": {h: round(trust[h], 6) for h in sort_hosts(trust)},
                          "s": {h: round(strikes[h], 6) for h in sort_hosts(strikes)},
                          "l": leaders, "m": model_hash(theta), "mem": memory or {}}, sort_keys=True)
    return hashlib.sha256(payload.encode()).hexdigest()


def run_round(inp: RoundInputs, P: Params, aggregator: str | None = None) -> RoundResult:
    """aggregator (default P.aggregator): "trust-krum" (paper: eligible hosts only, combined by Krum),
    "trust-trimmed", "trustfed" (screening + trust-weighted trimmed mean, the earlier version), or
    baselines "fedavg" / "trimmed" / "krum" that use every host's update (trust is still computed,
    so zoning can be compared)."""
    aggregator = aggregator or P.aggregator
    hosts = sort_hosts(inp.hosts)
    prev = {h: inp.prev_trust.get(h, P.initial_trust) for h in hosts}

    # Bootstrap rule: while fewer than m+1 hosts are trusted, every non-failing host may observe and train.
    prev_trusted = {h for h in hosts if prev[h] >= P.tau}
    bootstrap = len(prev_trusted) < P.m + 1
    failing = {h for h in hosts if inp.posture.get(h, PostureReport(100.0, [], True)).fail_closed}
    mem = inp.memory or new_memory()
    prev_exposure = mem.get("exposure", {})
    quarantined_prev = {h for h, e in prev_exposure.items() if e >= P.theta_e and h in hosts} if P.exposure else set()
    # Quarantined hosts are exposed, not symptomatic: they keep reporting what they observe (otherwise
    # quarantining the victims of an attacker would blind the only peers that can judge it), but they
    # may not train or lead until they are released.
    observers = (set(hosts) - failing) if bootstrap else (prev_trusted - failing)
    if not P.quarantined_observe:
        observers = observers - quarantined_prev
    eligible = observers - quarantined_prev

    # 1. Posture trust with port verification by majority of probing leaders
    p, s_hat, hidden = {}, {}, {}
    for h in hosts:
        rep = inp.posture.get(h)
        if rep is None:                       # no report: treat as maximal risk
            p[h], s_hat[h], hidden[h] = 0.0, P.S, []
            continue
        observed = M.majority_open_ports({l: pr.get(h, []) for l, pr in inp.probes.items()})
        s, hid = M.verified_score(rep.score, rep.open_ports, observed, P.delta)
        s_hat[h], hidden[h] = s, sorted(hid)
        p[h] = M.posture_trust(s, P.S)

    # 2. Behavioural trust from peers' observations (median over eligible observers)
    a0 = network_baseline(inp.observations, observers) if P.baseline_correct else 0.0
    b = {h: behaviour_trust(h, inp.observations, observers, P.m, P.a_crit, a0) for h in hosts}

    # 3. Federated aggregation: only eligible hosts, weighted by their trust when they sent the update
    if aggregator == "trustfed":
        ups = {h: np.asarray(u, dtype=np.float32) for h, u in inp.updates.items() if h in eligible}
        weights = {h: max(prev[h], P.initial_trust) if bootstrap else prev[h] for h in ups}
        agg = aggregate(ups, weights, P.beta, P.kappa, P.rho)
    elif aggregator in ("trust-trimmed", "trust-krum"):
        # Trust decides WHO trains (eligible = trusted, not quarantined, not failing); an established
        # robust rule decides HOW their updates are combined. No screening, so no strikes from rejection.
        ups = {h: np.asarray(u, dtype=np.float32) for h, u in inp.updates.items() if h in eligible}
        if not ups:
            agg = AggregationResult(np.zeros(0, dtype=np.float32), [], [], 0.0)
        elif aggregator == "trust-krum":
            fk = int(P.beta * len(ups))
            if len(ups) > 2 * fk + 2:     # Krum's condition n > 2f + 2; otherwise keep the current model
                agg = AggregationResult(krum(ups, fk), sorted(ups), [], 0.0)
            else:
                agg = AggregationResult(np.zeros(0, dtype=np.float32), [], [], 0.0)
        else:
            agg = AggregationResult(trust_weighted_trimmed_mean(ups, {h: 1.0 for h in ups}, P.beta),
                                    sorted(ups), [], 0.0)
    else:
        ups = {h: np.asarray(u, dtype=np.float32) for h, u in inp.updates.items()}
        if not ups:
            agg = AggregationResult(np.zeros(0, dtype=np.float32), [], [], 0.0)
        elif aggregator == "fedavg":
            agg = AggregationResult(fedavg(ups), sorted(ups), [], 0.0)
        elif aggregator == "krum":
            agg = AggregationResult(krum(ups, int(P.beta * len(ups))), sorted(ups), [], 0.0)
        elif aggregator == "trimmed":
            agg = AggregationResult(trust_weighted_trimmed_mean(ups, {h: 1.0 for h in ups}, P.beta),
                                    sorted(ups), [], 0.0)
        else:
            raise ValueError(f"unknown aggregator {aggregator}")
    theta_new = (inp.theta + P.server_lr * agg.update).astype(np.float32) if agg.accepted else inp.theta.astype(np.float32)

    # 3b. Exposure tracing over the contact graph of the last W rounds
    symptomatic = {h for h in hosts if b[h] is not None and b[h] < P.b_symptom}
    window = list(mem.get("contacts", [])) + [inp.contacts]
    model = getattr(P, "exposure_model", "retrospective")
    sources_now = {k: 1.0 for k in symptomatic}
    for k in quarantined_prev:
        sources_now.setdefault(k, P.second_order)
    if P.exposure and model == "retrospective":
        exposure = exposure_scores(hosts, window, symptomatic, quarantined_prev, prev_exposure,
                                   P.n0, P.second_order, P.quarantine_rounds, P.eps_benign, a0)
    elif P.exposure:
        src_hist = list(mem.get("src_hist", []))[-(len(window) - 1):] if len(window) > 1 else []
        src_hist = [{}] * (len(window) - 1 - len(src_hist)) + src_hist + [sources_now]
        exposure = exposure_scores_variant(model, hosts, window, src_hist, sources_now, mem.get("sources", {}),
                                           prev_exposure, symptomatic, P.n0, P.quarantine_rounds,
                                           P.eps_benign, a0)
    else:
        exposure = {h: 0.0 for h in hosts}

    # 3c. Retroactive model hygiene: a trainer of the last W rounds just turned symptomatic -> restore
    checkpoints = list(mem.get("checkpoints", []))
    rolled_back_to, newly = None, symptomatic - set(mem.get("symptomatic", []))
    idx = rollback_point(checkpoints, newly) if (P.rollback and P.exposure and newly) else None
    if idx is not None:
        rolled_back_to = int(checkpoints[idx]["round"])
        theta_new = np.array(checkpoints[idx]["theta"], dtype=np.float32)
        checkpoints = checkpoints[:idx]
        checkpoints.append({"round": inp.round, "theta": [float(x) for x in theta_new], "trainers": []})
    else:
        checkpoints.append({"round": inp.round, "theta": [float(x) for x in np.asarray(inp.theta, dtype=np.float32)],
                            "trainers": sorted(agg.accepted)})
    checkpoints = checkpoints[-P.window:]

    # 4. Combined, asymmetric trust with penalties
    #    Raw trust is scaled by (1-gamma)^strikes, c_t = max(0, c_{t-1} - d) + v_t (paper Eq. 8), so repeat
    #    offenders stay out longer each time. In the paper's design (trust-krum) a strike is given only for
    #    proven misbehaviour (inp.penalized: an equivocating report or a vote for a non-adopted digest).
    #    The earlier rule ("trustfed", kept as the E3c ablation) also gave a strike for every rejected
    #    update; that is what made it block honest hosts, so it is reproduced only on that path.
    raw, trust, strikes = {}, {}, {}
    for h in hosts:
        st = max(0.0, inp.strikes.get(h, 0.0) - P.strike_decay)
        if h in inp.penalized or (aggregator == "trustfed" and h in agg.rejected):
            st += 1.0
        strikes[h] = round(st, 6)
        raw[h] = combine(p[h], b[h], P.alpha) * (1 - P.gamma) ** st
        trust[h] = 0.0 if h in failing else asymmetric_update(prev[h], raw[h], P.lam)

    # Three zones: untrusted (T < tau), quarantined (trusted but exposed), trusted
    trusted, untrusted = zones(trust, P.tau)
    if P.exposure:                             # a symptomatic host is a source of infection: untrusted
        untrusted, trusted = untrusted | symptomatic, trusted - symptomatic
    quarantined = {h for h in trusted if exposure.get(h, 0.0) >= P.theta_e} if P.exposure else set()
    cap = int(P.max_quarantine_share * len(hosts))
    if P.max_quarantine_share > 0 and len(quarantined) > cap:   # keep only the most exposed hosts
        quarantined = set(sorted(quarantined, key=lambda h: (-exposure[h], sort_hosts([h])[0]))[:cap])
    trusted = trusted - quarantined
    # Leaders: the 2f+1 highest-trust hosts that are trusted (not untrusted, quarantined or penalised).
    # Theorem 1 assumes at most f Byzantine leaders (A1). If fewer than 2f+1 hosts are trusted (in the
    # first rounds every host starts below tau), seats are filled, in this order, from untrusted hosts that
    # are not symptomatic, then from quarantined hosts; symptomatic and penalised hosts never lead. Such a
    # committee keeps the protocol live, but A1 is then an assumption, not something trust supports, so
    # the round is flagged committee_degraded. If even these pools are short, the committee is smaller.
    never = set(inp.penalized) | symptomatic
    leaders = elect_leaders(trust, P.n_leaders, exclude=never | quarantined | untrusted)
    degraded = len(leaders) < P.n_leaders
    for pool in (untrusted - quarantined - never, quarantined - never):
        if len(leaders) >= P.n_leaders:
            break
        leaders += [h for h in elect_leaders(trust, len(hosts), exclude=set(hosts) - pool) if h not in leaders]
    leaders = leaders[:P.n_leaders]
    memory = {"contacts": [{r: {k: ([round(float(v[0]), 3), round(float(v[1]), 3)] if isinstance(v, (list, tuple))
                                    else round(float(v), 3)) for k, v in sorted(s_.items())}
                                for r, s_ in sorted(c.items())}
                           for c in window[-(P.window - 1):]] if P.window > 1 else [],
              "exposure": {h: exposure[h] for h in hosts if exposure[h] > 1e-6},
              "symptomatic": sort_hosts(symptomatic),
              "checkpoints": checkpoints}
    if P.exposure and model != "retrospective":      # ablation state only; the paper's digest is unchanged
        memory["sources"] = {k: round(v, 6) for k, v in sorted(sources_now.items())}
        memory["src_hist"] = (list(mem.get("src_hist", [])) + [memory["sources"]])[-(P.window - 1):] if P.window > 1 else []
    return RoundResult(inp.round, trust, raw, p, b, s_hat, hidden, sort_hosts(trusted), sort_hosts(untrusted),
                       leaders, theta_new, agg.accepted, agg.rejected,
                       _digest(inp.round, trust, leaders, theta_new, strikes, memory), strikes,
                       sort_hosts(quarantined), exposure, sort_hosts(symptomatic), rolled_back_to, memory,
                       committee_degraded=degraded)
