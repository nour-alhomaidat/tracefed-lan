"""Default parameters of TrustFed-LAN (Table 1 of the paper)."""
from __future__ import annotations

from dataclasses import dataclass, asdict, field


@dataclass
class Params:
    f: int = 1                 # faulty leaders tolerated -> 2f+1 leaders
    S: float = 25.0            # posture risk cap used to normalise posture trust
    delta: float = 2.0         # penalty per port a host failed to report
    alpha: float = 0.5         # weight of posture trust vs behavioural trust
    lam: float = 0.7           # recovery factor (trust rises slowly)
    tau: float = 0.6           # trust threshold for the trusted zone and FL eligibility
    initial_trust: float = 0.5 # trust of a host that has just joined
    m: int = 3                 # minimum observers before behaviour counts
    beta: float = 0.2          # trim ratio of the aggregator
    kappa: float = -0.5        # cosine screening threshold (poisoned updates point the opposite way, cos ~ -1)
    rho: float = 3.0           # norm screening: reject updates larger than rho x median norm
    gamma: float = 0.5         # trust penalty for a rejected update or a faulty leader
    local_steps: int = 30      # mini-batch steps of local training per round
    local_lr: float = 0.05     # learning rate of local training
    grad_clip: float = 0.0     # max L2 norm of each local SGD step's gradient (0 = off)
    server_lr: float = 1.0     # eta, applied to the aggregated update
    alarm_k: float = 8.0       # alarm threshold = median + k*MAD of reconstruction error
    a_crit: float = 0.25       # excess anomalous-flow share at which behavioural trust reaches 0
    baseline_correct: bool = True  # subtract the network-wide median anomalous share (false-alarm floor)
    strike_decay: float = 0.1  # strikes forgiven per round (raw trust is scaled by (1-gamma)^strikes)
    hidden: int = 3            # autoencoder hidden units
    n_features: int = 6        # flow features fed to the autoencoder (6 built-in, 57 for UNSW-NB15)
    # --- exposure tracing (TraceFed) ---
    exposure: bool = True      # turn exposure tracing on/off (ablation)
    window: int = 3            # W: rounds of contact history kept for tracing
    n0: float = 3.0            # anomalous flows from a symptomatic host that give exposure 1 - 1/e
    eps_benign: float = 0.02   # weight of an ordinary (non-anomalous) flow in a contact
    second_order: float = 0.3  # weight of contacts with already-quarantined hosts
    theta_e: float = 0.5       # exposure at which a host is quarantined
    quarantine_rounds: int = 4 # Q: incubation period; exposure decays by (1 - 1/Q) per round
    b_symptom: float = 0.5     # behavioural trust below which a host counts as symptomatic
    exposure_model: str = "retrospective"  # A "retrospective" (paper): contacts of the last W rounds of hosts
                                           #   symptomatic NOW, E = max(fresh, decayed); ablations (EXPM):
                                           # B "concurrent": a contact counts only if its sender was already a
                                           #   source in the round of the contact (S_t', Z_t'-1)
                                           # C "cumulative": E = 1 - (1 - rho E_prev) exp(-r_new / n0), where
                                           #   r_new counts each (source, contact round) pair once
    rollback: bool = True      # restore the model if a recent trainer turns symptomatic
    quarantined_observe: bool = True  # quarantined (exposed) hosts still count as observers
    max_quarantine_share: float = 0.0  # cap on the share of hosts quarantined at once (0 = no cap);
                                       # above it only the most exposed hosts are quarantined
    aggregator: str = "trust-krum"  # who trains is decided by trust; how updates combine: Krum.
                                    # "trustfed" = screening + trust-weighted trimmed mean (earlier version)
    # --- committee ---
    input_agreement: bool = True  # leaders agree on the round's inputs (Dolev-Strong broadcast) before computing
    extra: dict = field(default_factory=dict)

    @property
    def n_leaders(self) -> int:
        return 2 * self.f + 1

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Params":
        known = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        return cls(**known)
