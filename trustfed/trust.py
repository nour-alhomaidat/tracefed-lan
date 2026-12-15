"""Combined asymmetric trust, zoning, leader election and majority agreement (paper Sections 4.3-4.4)."""
from __future__ import annotations

import ipaddress
from collections import Counter
from typing import Mapping


def combine(p: float, b: float | None, alpha: float) -> float:
    """T~_j = alpha*p_j + (1-alpha)*b_j. With no behavioural evidence (b is None) trust rests on posture."""
    if b is None:
        return p
    return alpha * p + (1 - alpha) * b


def asymmetric_update(prev: float, raw: float, lam: float) -> float:
    """Drop at once on bad evidence, recover slowly: lam*prev + (1-lam)*raw."""
    if raw < prev:
        return raw
    return lam * prev + (1 - lam) * raw


def zones(trust: Mapping[str, float], tau: float) -> tuple[set[str], set[str]]:
    trusted = {h for h, t in trust.items() if t >= tau}
    return trusted, set(trust) - trusted


def _addr_key(h: str):
    try:
        return (0, int(ipaddress.ip_address(h.split(":")[0])), h)
    except ValueError:
        return (1, 0, h)


def sort_hosts(hosts) -> list[str]:
    return sorted(hosts, key=_addr_key)


def elect_leaders(trust: Mapping[str, float], n_leaders: int, exclude: set[str] = frozenset()) -> list[str]:
    """Highest trust first, ties broken by address."""
    cands = [h for h in trust if h not in exclude]
    cands.sort(key=lambda h: (-round(trust[h], 9), _addr_key(h)))
    return cands[:n_leaders]


def majority(values: Mapping[str, str], quorum: int) -> tuple[str | None, list[str]]:
    """Value held by at least `quorum` leaders, and the leaders that disagree with it."""
    if not values:
        return None, []
    val, cnt = Counter(values.values()).most_common(1)[0]
    if cnt < quorum:
        return None, []
    return val, sorted(l for l, v in values.items() if v != val)
