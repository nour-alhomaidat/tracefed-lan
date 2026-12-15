"""TrustFed-LAN message format (paper Table 2).

Wire format (UDP datagram, JSON):
  {"type", "sender", "receiver", "round", "counter", "body": <AES-GCM blob>, "sig": <Ed25519 over header+blob>}
The body is encrypted with the pairwise key of sender and receiver; the header is authenticated as AAD.
"""
from __future__ import annotations

import json
import zlib
from dataclasses import dataclass
from enum import Enum

from .crypto import Identity, ReplayGuard, open_sealed, seal, verify


class MsgType(str, Enum):
    POSTURE = "POSTURE"    # host -> leaders: self-reported score and open ports
    OBS = "OBS"            # host -> leaders: anomaly fractions a_ij for peers seen this window
    PROBE = "PROBE"        # leader -> leaders: ports this leader saw open on each host
    UPDATE = "UPDATE"      # trusted host -> leaders: model update
    RELAY = "RELAY"        # leader -> leaders: a signed report item with a chain of leader signatures
                           # (input agreement, Dolev-Strong authenticated broadcast, f+1 steps)
    RESULT = "RESULT"      # leader -> all: trust table, strikes, next leaders, model and digest
                           # (each host adopts the digest sent by f+1 leaders; dissenters are faulty)


@dataclass
class Message:
    type: MsgType
    sender: str
    receiver: str
    round: int
    counter: int
    body: dict


def _header(m: Message) -> bytes:
    return json.dumps([m.type.value, m.sender, m.receiver, m.round, m.counter], separators=(",", ":")).encode()


def encode(m: Message, me: Identity, key: bytes) -> bytes:
    aad = _header(m)
    blob = seal(key, zlib.compress(json.dumps(m.body, separators=(",", ":")).encode(), 6), aad)
    sig = me.sign(aad + blob.encode())
    return json.dumps({"type": m.type.value, "sender": m.sender, "receiver": m.receiver, "round": m.round,
                       "counter": m.counter, "body": blob, "sig": sig}).encode()


def decode(data: bytes, sender_sign_pub: str, key: bytes, guard: ReplayGuard | None = None) -> Message | None:
    """Verify signature, decrypt, and drop replays. Returns None for anything invalid."""
    try:
        d = json.loads(data)
        m = Message(MsgType(d["type"]), d["sender"], d["receiver"], int(d["round"]), int(d["counter"]), {})
    except (ValueError, KeyError):
        return None
    aad = _header(m)
    if not verify(sender_sign_pub, aad + d["body"].encode(), d["sig"]):
        return None
    plain = open_sealed(key, d["body"], aad)
    if plain is None:
        return None
    if guard is not None and not guard.accept(m.sender, m.counter):
        return None
    try:
        m.body = json.loads(zlib.decompress(plain))
    except (zlib.error, ValueError):
        return None
    return m


def peek_sender(data: bytes) -> str | None:
    try:
        return json.loads(data)["sender"]
    except (ValueError, KeyError):
        return None
