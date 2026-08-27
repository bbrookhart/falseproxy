"""Local trust fixtures built on standard Ed25519 primitives."""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from falseproxy.canonical import canonical_json
from falseproxy.models import ComponentDescriptor


def _payload(descriptor: ComponentDescriptor) -> bytes:
    unsigned = descriptor.model_copy(update={"signature": None})
    return canonical_json(unsigned)


def deterministic_private_key(label: str) -> Ed25519PrivateKey:
    """Create a reproducible test-only key from a fixture label."""

    seed = hashlib.sha256(f"FALSEPROXY-TEST-KEY:{label}".encode()).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def public_key_b64(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes_raw()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def sign_descriptor(descriptor: ComponentDescriptor, key: Ed25519PrivateKey) -> str:
    signature = key.sign(_payload(descriptor))
    return base64.urlsafe_b64encode(signature).decode().rstrip("=")


def _decode_b64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


@dataclass(slots=True)
class TrustStore:
    keys: dict[str, Ed25519PublicKey] = field(default_factory=dict)
    trusted_publishers: set[str] = field(default_factory=set)
    revoked_components: set[str] = field(default_factory=set)
    revoked_keys: set[str] = field(default_factory=set)

    def add_key(self, key_id: str, key: Ed25519PublicKey, publisher: str) -> None:
        self.keys[key_id] = key
        self.trusted_publishers.add(publisher)

    def verify(self, descriptor: ComponentDescriptor) -> tuple[bool, tuple[str, ...]]:
        reasons: list[str] = []
        if descriptor.id in self.revoked_components:
            reasons.append("FP-TRUST-COMPONENT-REVOKED")
        if descriptor.signing_key_id in self.revoked_keys:
            reasons.append("FP-TRUST-KEY-REVOKED")
        if descriptor.publisher not in self.trusted_publishers:
            reasons.append("FP-TRUST-PUBLISHER-UNTRUSTED")
        if not descriptor.signing_key_id or not descriptor.signature:
            reasons.append("FP-TRUST-SIGNATURE-MISSING")
            return False, tuple(reasons)
        key = self.keys.get(descriptor.signing_key_id)
        if key is None:
            reasons.append("FP-TRUST-KEY-UNKNOWN")
            return False, tuple(reasons)
        try:
            key.verify(_decode_b64(descriptor.signature), _payload(descriptor))
        except (InvalidSignature, ValueError):
            reasons.append("FP-TRUST-SIGNATURE-INVALID")
        return not reasons, tuple(reasons or ["FP-TRUST-VERIFIED"])
