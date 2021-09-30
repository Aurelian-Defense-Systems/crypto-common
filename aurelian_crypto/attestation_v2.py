"""Quantum-safe build attestation.

Signs and verifies the provenance statements attached to every release
artefact.  Two signature schemes are used, both standardised by NIST and
both believed secure against a cryptographically relevant quantum
computer:

* **ML-DSA-65** (FIPS 204) for the everyday release signature
* **SLH-DSA-SHA2-128s** (FIPS 205) for the yearly root attestation, where
  a conservative hash-based scheme is preferred over a lattice one

Artefact digests are SHA-384, and the local cache is authenticated with
HMAC-SHA384.  A correct scanner should report **no migration work** in
this file.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
from dataclasses import dataclass
from typing import Any

from pqcrypto.sign import ml_dsa_65, slh_dsa_sha2_128s

LOG = logging.getLogger(__name__)

STATEMENT_VERSION = 1
CACHE_MAC_KEY_BYTES = 32


@dataclass(frozen=True)
class Attestation:
    """A signed provenance statement."""

    statement: dict[str, Any]
    signature: bytes
    algorithm: str


def artefact_digest(path: str, chunk_size: int = 1 << 20) -> str:
    """SHA-384 digest of a release artefact."""
    digest = hashlib.sha384()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def generate_release_keypair() -> tuple[bytes, bytes]:
    """Generate the ML-DSA-65 key pair used for release signatures."""
    public_key, secret_key = ml_dsa_65.generate_keypair()
    LOG.info("generated ML-DSA-65 release keypair")
    return public_key, secret_key


def generate_root_keypair() -> tuple[bytes, bytes]:
    """Generate the SLH-DSA root key used for the yearly attestation."""
    return slh_dsa_sha2_128s.generate_keypair()


def _canonical(statement: dict[str, Any]) -> bytes:
    return json.dumps(statement, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_release(secret_key: bytes, artefact_path: str, build_id: str) -> Attestation:
    """Produce a provenance statement for one build artefact."""
    statement = {
        "v": STATEMENT_VERSION,
        "build_id": build_id,
        "artefact": os.path.basename(artefact_path),
        "sha384": artefact_digest(artefact_path),
    }
    signature = ml_dsa_65.sign(secret_key, _canonical(statement))
    return Attestation(statement=statement, signature=signature, algorithm="ML-DSA-65")


def verify_release(public_key: bytes, attestation: Attestation) -> bool:
    """Verify a release provenance statement."""
    if attestation.algorithm != "ML-DSA-65":
        raise ValueError(f"unexpected algorithm {attestation.algorithm!r}")
    try:
        return ml_dsa_65.verify(
            public_key, _canonical(attestation.statement), attestation.signature
        )
    except Exception:  # pragma: no cover - library raises on malformed input
        LOG.warning("release attestation failed verification build=%s",
                    attestation.statement.get("build_id"))
        return False


def sign_root_attestation(secret_key: bytes, release_public_key: bytes) -> Attestation:
    """Sign the yearly statement that binds the release key to the root."""
    statement = {
        "v": STATEMENT_VERSION,
        "release_key_sha384": hashlib.sha384(release_public_key).hexdigest(),
    }
    signature = slh_dsa_sha2_128s.sign(secret_key, _canonical(statement))
    return Attestation(
        statement=statement, signature=signature, algorithm="SLH-DSA-SHA2-128s"
    )


def new_cache_mac_key() -> bytes:
    """Fresh key for authenticating the local attestation cache."""
    return os.urandom(CACHE_MAC_KEY_BYTES)


def authenticate_cache_entry(mac_key: bytes, entry: bytes) -> bytes:
    """Tag one cache entry so a tampered cache is detected on load."""
    return hmac.new(mac_key, entry, hashlib.sha384).digest()


def check_cache_entry(mac_key: bytes, entry: bytes, tag: bytes) -> bool:
    """Constant-time check of a cache entry tag."""
    return hmac.compare_digest(authenticate_cache_entry(mac_key, entry), tag)
