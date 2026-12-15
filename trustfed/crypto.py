"""Message security: Ed25519 signatures, X25519+HKDF pairwise keys, AES-256-GCM, replay guard (paper Section 4.6)."""
from __future__ import annotations

import base64
import os

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def unb64(s: str) -> bytes:
    return base64.b64decode(s)


class Identity:
    """Long-term keys of one host, created once when the agent is installed (enrolment)."""

    def __init__(self, sign_key: Ed25519PrivateKey | None = None, dh_key: X25519PrivateKey | None = None):
        self.sign_key = sign_key or Ed25519PrivateKey.generate()
        self.dh_key = dh_key or X25519PrivateKey.generate()

    @property
    def sign_pub(self) -> str:
        return b64(self.sign_key.public_key().public_bytes(**_RAW))

    @property
    def dh_pub(self) -> str:
        return b64(self.dh_key.public_key().public_bytes(**_RAW))

    def sign(self, data: bytes) -> str:
        return b64(self.sign_key.sign(data))

    def pairwise_key(self, peer_dh_pub: str, my_id: str, peer_id: str) -> bytes:
        shared = self.dh_key.exchange(X25519PublicKey.from_public_bytes(unb64(peer_dh_pub)))
        info = ("trustfed|" + "|".join(sorted([my_id, peer_id]))).encode()
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(shared)

    # persistence
    def to_dict(self) -> dict:
        priv = dict(encoding=serialization.Encoding.Raw, format=serialization.PrivateFormat.Raw,
                    encryption_algorithm=serialization.NoEncryption())
        return {"sign": b64(self.sign_key.private_bytes(**priv)), "dh": b64(self.dh_key.private_bytes(**priv))}

    @classmethod
    def from_dict(cls, d: dict) -> "Identity":
        return cls(Ed25519PrivateKey.from_private_bytes(unb64(d["sign"])),
                   X25519PrivateKey.from_private_bytes(unb64(d["dh"])))


def verify(sign_pub: str, data: bytes, sig: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(unb64(sign_pub)).verify(unb64(sig), data)
        return True
    except (InvalidSignature, ValueError):
        return False


def seal(key: bytes, plaintext: bytes, aad: bytes = b"") -> str:
    """AES-256-GCM with a fresh 96-bit nonce per message."""
    nonce = os.urandom(12)
    return b64(nonce + AESGCM(key).encrypt(nonce, plaintext, aad))


def open_sealed(key: bytes, blob: str, aad: bytes = b"") -> bytes | None:
    raw = unb64(blob)
    try:
        return AESGCM(key).decrypt(raw[:12], raw[12:], aad)
    except (InvalidTag, ValueError):
        return None


class ReplayGuard:
    """Reject a counter already seen from that sender, or older than the sliding window.
    The window tolerates UDP reordering; anything older than `window` behind the newest is dropped."""

    def __init__(self, window: int = 4096):
        self.window = window
        self.newest: dict[str, int] = {}
        self.seen: dict[str, set[int]] = {}

    def accept(self, sender: str, counter: int) -> bool:
        newest = self.newest.get(sender, -1)
        seen = self.seen.setdefault(sender, set())
        if counter in seen or counter <= newest - self.window:
            return False
        seen.add(counter)
        if counter > newest:
            self.newest[sender] = counter
            lo = counter - self.window
            self.seen[sender] = {c for c in seen if c > lo}
        return True
