"""Posture metrics, posture score, port verification and posture trust (paper Section 4.1).

The 22 metrics follow the thesis (Table 3.1). Priorities: 1 very low ... 5 critical.
Any metric with priority 5 that is present on a host makes it fail closed (zero trust).
"""
from __future__ import annotations

import csv
from collections import Counter
from dataclasses import dataclass
from typing import Iterable, Mapping

P_MAX = 5


@dataclass(frozen=True)
class Metric:
    name: str
    category: str          # "host", "user" or "port"
    priority: int          # 1..5
    default_prob: float    # probability used when the finding is present (R_i)
    port: int | None = None  # set for network-observable metrics


def _port(p: int, name: str, prio: int, prob: float) -> Metric:
    return Metric(f"port_{p}", "port", prio, prob, port=p)


DEFAULT_METRICS: tuple[Metric, ...] = (
    # Host posture (self-reported)
    Metric("no_antivirus", "host", 4, 0.5),
    Metric("os_not_updated", "host", 3, 0.5),
    Metric("firewall_off", "host", 5, 0.5),
    Metric("software_not_updated", "host", 3, 0.1),   # R replaced by max EPSS when CVEs are known
    Metric("unlicensed_software", "host", 1, 0.1),
    Metric("not_in_asset_inventory", "host", 2, 0.1),
    Metric("abnormal_shutdowns", "host", 3, 0.0),     # R = abnormal shutdowns / uptime hours
    # User behaviour (self-reported, R = observed failure ratio)
    Metric("logon_failures", "user", 4, 0.0),
    Metric("failed_privileged_ops", "user", 4, 0.0),
    Metric("event_log_clear_attempts", "user", 4, 0.0),
    Metric("unauthorized_share_access", "user", 3, 0.0),
    # Exposed services (verifiable by probing). Probabilities follow the thesis.
    # The thesis marked 9002 and 8443 as critical; we use 4 so an open port alone does not fail closed.
    _port(22, "ssh", 2, 0.35),
    _port(443, "https", 2, 0.15),
    _port(80, "http", 2, 0.15),
    _port(3389, "rdp", 4, 0.05),
    _port(3301, "tarantool", 2, 0.047),
    _port(3306, "mysql", 2, 0.037),
    _port(8080, "http-alt", 4, 0.02),
    _port(53, "dns", 3, 0.02),
    _port(9002, "dynamid", 4, 0.02),
    _port(5985, "wsman", 2, 0.02),
    _port(8443, "https-alt", 4, 0.02),
)

PROBED_PORTS: tuple[int, ...] = tuple(m.port for m in DEFAULT_METRICS if m.port is not None)


def metric_by_name(metrics: Iterable[Metric] = DEFAULT_METRICS) -> dict[str, Metric]:
    return {m.name: m for m in metrics}


def weight(metric: Metric, prob: float) -> float:
    """w_i = P_i * R_i / P_max."""
    return metric.priority * max(0.0, min(1.0, prob)) / P_MAX


def posture_score(findings: Mapping[str, float], metrics: Iterable[Metric] = DEFAULT_METRICS) -> float:
    """s_j = 100/|M| * sum_i w_i. `findings` maps metric name -> R_i (absent = 0)."""
    metrics = tuple(metrics)
    total = sum(weight(m, findings.get(m.name, 0.0)) for m in metrics)
    return 100.0 * total / len(metrics)


def fails_closed(findings: Mapping[str, float], kev_hit: bool = False,
                 metrics: Iterable[Metric] = DEFAULT_METRICS) -> bool:
    """True if a critical (priority 5) finding is present or a CVE is in CISA KEV."""
    if kev_hit:
        return True
    return any(m.priority == P_MAX and findings.get(m.name, 0.0) > 0 for m in metrics)


def findings_from_ports(open_ports: Iterable[int], metrics: Iterable[Metric] = DEFAULT_METRICS) -> dict[str, float]:
    ports = set(open_ports)
    return {m.name: m.default_prob for m in metrics if m.port is not None and m.port in ports}


def majority_open_ports(probes: Mapping[str, Iterable[int]]) -> set[int]:
    """Ports seen open by a strict majority of the probing leaders."""
    probes = {k: set(v) for k, v in probes.items()}
    if not probes:
        return set()
    counts = Counter(p for s in probes.values() for p in s)
    need = len(probes) // 2 + 1
    return {p for p, c in counts.items() if c >= need}


def verified_score(reported_score: float, reported_ports: Iterable[int], observed_ports: Iterable[int],
                   delta: float, metrics: Iterable[Metric] = DEFAULT_METRICS) -> tuple[float, set[int]]:
    """Add the weight of every observed-but-unreported port plus a penalty delta (paper Eq. for s-hat)."""
    metrics = tuple(metrics)
    by_port = {m.port: m for m in metrics if m.port is not None}
    hidden = set(observed_ports) - set(reported_ports)
    extra = sum(weight(by_port[p], by_port[p].default_prob) + delta for p in hidden if p in by_port)
    return reported_score + 100.0 * extra / len(metrics), hidden


def posture_trust(s_hat: float, S: float) -> float:
    """p_j = 1 - min(s_hat, S) / S."""
    return 1.0 - min(max(s_hat, 0.0), S) / S


# ---------------------------------------------------------------- EPSS / KEV
def load_epss_csv(path: str) -> dict[str, float]:
    """Load the daily EPSS file from FIRST (columns: cve, epss, percentile; first line may be a comment)."""
    out: dict[str, float] = {}
    with open(path, newline="") as fh:
        rows = (line for line in fh if not line.startswith("#"))
        for row in csv.DictReader(rows):
            out[row["cve"].strip()] = float(row["epss"])
    return out


def load_kev_cves(path: str) -> set[str]:
    """Load CISA KEV catalogue CSV (column cveID)."""
    with open(path, newline="") as fh:
        return {row["cveID"].strip() for row in csv.DictReader(fh)}


def software_risk(cves: Iterable[str], epss: Mapping[str, float], kev: set[str] | None = None) -> tuple[float, bool]:
    """R for 'software_not_updated' = highest EPSS among the host's CVEs; also report any KEV hit."""
    cves = list(cves)
    r = max((epss.get(c, 0.0) for c in cves), default=0.0)
    return r, bool(kev and any(c in kev for c in cves))
