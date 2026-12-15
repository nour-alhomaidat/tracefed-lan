"""Exposure tracing ("contact tracing" for a LAN) - the TraceFed contribution.

Peers already report, every round, how many flows they accepted from each sender (OBS). Together
these reports form a contact graph. When a host becomes symptomatic (its peers see attack traffic
from it), every host that accepted anomalous traffic from it during the last W rounds is *exposed*:
it may be infected but still dormant. Tracing is retrospective: the sources are the hosts symptomatic
NOW, and their contacts are taken from the whole window. Exposed hosts go to a quarantine zone before
they show symptoms: others stop accepting their traffic and they may not train or lead, but they keep
reporting what they observe (Params.quarantined_observe), and they are released after an incubation
period without symptoms. All functions here are pure and deterministic.
"""
from __future__ import annotations

import math
from typing import Iterable, Mapping

Contacts = Mapping[str, Mapping[str, list]]   # receiver -> sender -> [flows accepted, of which anomalous]


def contact_weight(c, eps: float, a0: float = 0.0) -> float:
    """A worm spreads through attack traffic, so a contact counts by its anomalous flows beyond the
    false alarms expected at the network baseline a0; ordinary flows count only a little (eps), to
    catch infections the detector could not see."""
    n, anom = (float(c), 0.0) if not isinstance(c, (list, tuple)) else (float(c[0]), float(c[1]))
    return max(0.0, anom - a0 * n) + eps * n


def exposure_pressure(hosts: Iterable[str], window: list[Contacts], sources: Mapping[str, float],
                      eps: float = 0.02, a0: float = 0.0) -> dict[str, float]:
    """raw_i = sum over rounds in the window and over sources k of weight_k * contact_weight(k -> i)."""
    raw = {h: 0.0 for h in hosts}
    for contacts in window:
        for receiver, senders in contacts.items():
            if receiver not in raw:
                continue
            for k, c in senders.items():
                w = sources.get(k, 0.0)
                if w and k != receiver:
                    raw[receiver] += w * contact_weight(c, eps, a0)
    return raw


def exposure_scores(hosts: list[str], window: list[Contacts], symptomatic: set[str], quarantined_prev: set[str],
                    prev_exposure: Mapping[str, float], n0: float, second_order: float,
                    quarantine_rounds: int, eps: float = 0.02, a0: float = 0.0) -> dict[str, float]:
    """E_i = max(1 - exp(-raw_i / n0), (1 - 1/Q) * E_i_prev). Symptomatic hosts are the sources (E = 1).
    Previously quarantined hosts are weaker sources (second-order exposure)."""
    sources = {k: 1.0 for k in symptomatic}
    for k in quarantined_prev:
        sources.setdefault(k, second_order)
    raw = exposure_pressure(hosts, window, sources, eps, a0)
    decay = 1.0 - 1.0 / max(quarantine_rounds, 1)
    out = {}
    for h in hosts:
        if h in symptomatic:
            out[h] = 1.0
            continue
        fresh = 1.0 - math.exp(-raw[h] / n0) if n0 > 0 else 0.0
        out[h] = round(max(fresh, decay * prev_exposure.get(h, 0.0)), 6)
    return out


def exposure_scores_variant(model: str, hosts: list[str], window: list[Contacts], src_hist: list[dict],
                            sources_now: dict, sources_prev: dict, prev_exposure: Mapping[str, float],
                            symptomatic: set[str], n0: float, quarantine_rounds: int, eps: float = 0.02,
                            a0: float = 0.0) -> dict[str, float]:
    """Ablations of the exposure model (experiment EXPM).
    concurrent: window[k] is weighted by the sources of ITS round (src_hist[k]), not by today's sources,
                and E = max(fresh, decayed) as in the paper.
    cumulative: each (source, contact round) pair is counted once, in the round it first becomes a source
                pair: r_new = sum over old rounds of max(0, w_now - w_prev) * contact + w_now * today's contact;
                E = 1 - (1 - rho E_prev) exp(-r_new / n0), rho = 1 - 1/Q (noisy-OR accumulation)."""
    rho = 1.0 - 1.0 / max(quarantine_rounds, 1)
    out = {}
    if model == "concurrent":
        raw = {h: 0.0 for h in hosts}
        for contacts, src in zip(window, src_hist):
            part = exposure_pressure(hosts, [contacts], src, eps, a0)
            for h in hosts:
                raw[h] += part[h]
        for h in hosts:
            fresh = 1.0 - math.exp(-raw[h] / n0) if n0 > 0 else 0.0
            out[h] = 1.0 if h in symptomatic else round(max(fresh, rho * prev_exposure.get(h, 0.0)), 6)
        return out
    if model == "cumulative":
        inc = {k: max(0.0, w - sources_prev.get(k, 0.0)) for k, w in sources_now.items()}
        raw = exposure_pressure(hosts, window[:-1], inc, eps, a0) if len(window) > 1 else {h: 0.0 for h in hosts}
        today = exposure_pressure(hosts, window[-1:], sources_now, eps, a0)
        for h in hosts:
            r = raw[h] + today[h]
            e = 1.0 - (1.0 - rho * prev_exposure.get(h, 0.0)) * (math.exp(-r / n0) if n0 > 0 else 1.0)
            out[h] = 1.0 if h in symptomatic else round(min(1.0, max(0.0, e)), 6)
        return out
    raise ValueError(f"unknown exposure model {model}")


def rollback_point(checkpoints: list[dict], newly_symptomatic: set[str]) -> int | None:
    """Index of the oldest checkpoint in the window whose round accepted an update from a host that
    has just turned symptomatic; the model is restored to the state before that round."""
    for i, cp in enumerate(checkpoints):
        if newly_symptomatic & set(cp.get("trainers", [])):
            return i
    return None
