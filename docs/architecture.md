# Architecture

The library has two packages:

- [`trustfed/`](../trustfed) is the scheme itself: what every agent and every leader runs.
- [`sim/`](../sim) holds the experiments: emulators, replays of recorded traffic, and the scripts that
  start real agents.

The emulators and the agents call the same function, [`trustfed.committee.run_round`](../trustfed/committee.py),
so a result measured in an emulator is computed by the same code that a deployed leader runs.

## One round

```text
hosts ──posture, observations, contacts, model update──▶ leaders
leaders: input agreement (Dolev–Strong) ─▶ run_round ─▶ signed vote on the result digest
hosts adopt the result that f+1 leaders voted for, rebuild the three zones, enforce them
```

## Equations of the paper and where they are implemented

| Paper | Quantity | Code |
| --- | --- | --- |
| Eq. (1), (2) | posture score and posture trust | [`metrics.posture_score`, `metrics.verified_score`, `metrics.posture_trust`](../trustfed/metrics.py) |
| Eq. (3) | alarm threshold, median + k·MAD | [`behavior.alarm_threshold`](../trustfed/behavior.py) |
| Eq. (4) | anomalous share reported by each observer | [`behavior.observe_peers`](../trustfed/behavior.py) |
| Eq. (5) | behavioural trust and network baseline a0 | [`behavior.behaviour_trust`, `behavior.network_baseline`](../trustfed/behavior.py) |
| Eq. (6) | combined raw trust | [`trust.combine`](../trustfed/trust.py) |
| Eq. (7) | asymmetric update | [`trust.asymmetric_update`](../trustfed/trust.py) |
| Eq. (8) | strike count and penalty | [`committee.run_round`](../trustfed/committee.py) |
| Eq. (9) | contact weight | [`exposure.contact_weight`](../trustfed/exposure.py) |
| Eq. (10) | exposure pressure over the window | [`exposure.exposure_pressure`](../trustfed/exposure.py) |
| Eq. (11) | exposure with saturation and decay | [`exposure.exposure_scores`](../trustfed/exposure.py) (ablations: `exposure_scores_variant`) |
| Eq. (12) | zones (untrusted, quarantined, trusted) | [`committee.run_round`](../trustfed/committee.py), [`trust.zones`](../trustfed/trust.py) |
| Eq. (13) | Krum aggregation | [`fl.krum`, `fl.aggregate`](../trustfed/fl.py) |
| Section 4.4 | model rollback | [`exposure.rollback_point`](../trustfed/exposure.py) |
| Section 4.5 | committee election, f+1 majority | [`trust.elect_leaders`, `trust.majority`](../trustfed/trust.py) |
| Section 4.7 | signatures, encryption, replay guard, messages | [`crypto.py`](../trustfed/crypto.py), [`protocol.py`](../trustfed/protocol.py) |
| Table 2 | every parameter and its default | [`config.Params`](../trustfed/config.py) |

## Modules

| Module | Role |
| --- | --- |
| [`trustfed/agent.py`](../trustfed/agent.py) | the asyncio UDP agent run on every host: reports, input agreement, voting, enforcement |
| [`trustfed/committee.py`](../trustfed/committee.py) | `run_round`, the deterministic computation of one round |
| [`trustfed/behavior.py`](../trustfed/behavior.py) | flow features, NumPy autoencoder, peer observations, behavioural trust |
| [`trustfed/exposure.py`](../trustfed/exposure.py) | contact graph, exposure, rollback point |
| [`trustfed/trust.py`](../trustfed/trust.py) | trust combination, zones, leader election, quorum |
| [`trustfed/fl.py`](../trustfed/fl.py) | local training, Krum, FedAvg, trimmed means, the earlier screening rule |
| [`trustfed/metrics.py`](../trustfed/metrics.py) | posture metrics, port verification, EPSS and CISA KEV |
| [`trustfed/crypto.py`](../trustfed/crypto.py), [`protocol.py`](../trustfed/protocol.py) | Ed25519, X25519 + HKDF, AES-256-GCM, message encoding |
| [`trustfed/enroll.py`](../trustfed/enroll.py) | one-time key generation and per-host configuration files |
| [`trustfed/enforce.py`](../trustfed/enforce.py) | nftables rules on Linux, Windows Defender Firewall rules on Windows |
| [`trustfed/live.py`](../trustfed/live.py) | real TCP traffic and the scripted worm of the live lab |
| [`trustfed/flows.py`](../trustfed/flows.py), [`synthetic.py`](../trustfed/synthetic.py), [`realdata.py`](../trustfed/realdata.py), [`datasets.py`](../trustfed/datasets.py) | flow sources: synthetic, UNSW-NB15 pools, CIC-IDS2017 loader |
| [`trustfed/flower_strategy.py`](../trustfed/flower_strategy.py) | the same aggregation as a Flower strategy |
| [`trustfed/config.py`](../trustfed/config.py) | `Params`, the defaults of Table 2 |

## Using the library from Python

```python
from trustfed.config import Params
from trustfed.exposure import contact_weight, exposure_scores
from trustfed.committee import run_round, RoundInputs

P = Params()                 # defaults of Table 2
print(P.theta_e, P.quarantine_rounds)   # quarantine threshold and incubation period Q
```

The emulator in [`sim/unsw_outbreak.py`](../sim/unsw_outbreak.py) (function `simulate`) shows how to
build `RoundInputs` for a whole network and call `run_round` every round.
