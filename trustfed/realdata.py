"""Real flow features from UNSW-NB15 for trace-driven experiments.

Uses the official training/testing partition (UNSW_NB15_training-set.csv, UNSW_NB15_testing-set.csv),
e.g. from https://github.com/InitRoot/UNSW_NB15 (UNSW_NB15.zip). These files carry 42 flow features
and a binary label but no IP addresses, so experiments draw the CONTENT of each flow from the dataset
while the network (who sends to whom, infection spread) is simulated. State this in the paper.

Benign flows of the training set fit the scaler and the bootstrap model; the testing set is used only
to measure detection, so no test flow is ever seen in training.
"""
from __future__ import annotations

import csv
import os

import numpy as np

from collections import Counter

DROP = {"id", "label", "attack_cat"}
CATEGORICAL = ("xProt", "xServ", "xState", "proto", "service", "state")   # coded or text, depending on the copy


def _read(path: str) -> tuple[list[dict], list[str]]:
    with open(path, newline="") as fh:
        rd = csv.DictReader(fh)
        return list(rd), list(rd.fieldnames)


def _encode(rows, num, cat, top):
    X = np.array([[float(r[c]) for c in num] for r in rows])
    O = np.array([[1.0 if r[c] == v else 0.0 for c in cat for v in top[c]] for r in rows])
    y = np.array([int(r["label"]) for r in rows])
    return X, O, y


class FlowPool:
    """Standardised benign/attack flow vectors to sample from."""

    def __init__(self, benign_train, attack_train, benign_test, attack_test, columns, seed: int = 0):
        self.bt, self.at, self.bv, self.av = benign_train, attack_train, benign_test, attack_test
        self.columns = columns
        self.rng = np.random.default_rng(seed)

    @property
    def d(self) -> int:
        return self.bt.shape[1]

    def benign(self, n: int, split: str = "train") -> np.ndarray:
        pool = self.bt if split == "train" else self.bv
        return pool[self.rng.integers(0, len(pool), n)]

    def attack(self, n: int, split: str = "train") -> np.ndarray:
        pool = self.at if split == "train" else self.av
        return pool[self.rng.integers(0, len(pool), n)]


def load_unsw(folder: str, seed: int = 0, top_k: int = 8) -> FlowPool:
    """Numeric features: log1p, then z-score on benign training flows (clipped to +-10).
    Categorical features (protocol, service, state): one-hot of the top_k values seen in benign
    training flows, scaled by 3 so they weigh about as much as a numeric deviation."""
    tr, fields = _read(os.path.join(folder, "UNSW_NB15_training-set.csv"))
    te, _ = _read(os.path.join(folder, "UNSW_NB15_testing-set.csv"))
    cat = [c for c in CATEGORICAL if c in fields]
    num = [c for c in fields if c not in DROP and c not in cat]
    top = {c: [v for v, _ in Counter(r[c] for r in tr if r["label"] == "0").most_common(top_k)] for c in cat}
    Xtr, Otr, ytr = _encode(tr, num, cat, top)
    Xte, Ote, yte = _encode(te, num, cat, top)
    Xtr, Xte = np.log1p(np.clip(Xtr, 0, None)), np.log1p(np.clip(Xte, 0, None))
    mu = Xtr[ytr == 0].mean(0)
    sd = Xtr[ytr == 0].std(0) + 1e-6
    Ztr = np.hstack([np.clip((Xtr - mu) / sd, -10, 10), 3 * Otr])
    Zte = np.hstack([np.clip((Xte - mu) / sd, -10, 10), 3 * Ote])
    cols = num + [f"{c}={v}" for c in cat for v in top[c]]
    return FlowPool(Ztr[ytr == 0], Ztr[ytr == 1], Zte[yte == 0], Zte[yte == 1], cols, seed)
