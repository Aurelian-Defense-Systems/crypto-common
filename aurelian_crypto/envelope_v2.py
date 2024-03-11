"""Quantum-safe envelope encryption for the archive tier.

This is the replacement path for ``python/envelope_store.py``.  Nothing in
this module depends on a hardness assumption that Shor's algorithm
breaks:

* key transport is ML-KEM-768 (FIPS 203) rather than RSA-OAEP
* bulk encryption is AES-256-GCM, whose 256-bit key retains a 128-bit
  security level against Grover
* key derivation is HKDF-SHA384
* integrity of the stored header is an HMAC-SHA384 tag

A correct scanner should report **no migration work** in this file.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pqcrypto.kem import ml_kem_768

LOG = logging.getLogger(__name__)

DEK_BYTES = 32
HEADER_VERSION = 3


@dataclass(frozen=True)
class ArchiveObject:
    """One archived object: KEM ciphertext, nonce, and body."""

    kem_ciphertext: bytes
    nonce: bytes
    body: bytes
    header_tag: bytes

    def header(self) -> str:
        return json.dumps(
            {
                "v": HEADER_VERSION,
                "kem": "ML-KEM-768",
                "aead": "AES-256-GCM",
                "kem_ciphertext": self.kem_ciphertext.hex(),
                "nonce": self.nonce.hex(),
            }
        )


def generate_archive_keypair() -> tuple[bytes, bytes]:
    """Generate the archive tier's ML-KEM-768 key pair."""
    public_key, secret_key = ml_kem_768.generate_keypair()
    LOG.info("generated ML-KEM-768 archive keypair (%d byte public key)", len(public_key))
    return public_key, secret_key


def _derive_keys(shared_secret: bytes, salt: bytes) -> tuple[bytes, bytes]:
    """Split one KEM shared secret into a data key and a header MAC key."""
    material = HKDF(
        algorithm=hashes.SHA384(),
        length=DEK_BYTES * 2,
        salt=salt,
        info=b"archive envelope v3",
    ).derive(shared_secret)
    return material[:DEK_BYTES], material[DEK_BYTES:]


def seal_object(archive_public_key: bytes, plaintext: bytes) -> ArchiveObject:
    """Encapsulate to the archive key and encrypt one object."""
    kem_ciphertext, shared_secret = ml_kem_768.encrypt(archive_public_key)
    nonce = os.urandom(12)
    data_key, mac_key = _derive_keys(shared_secret, nonce)

    body = AESGCM(data_key).encrypt(nonce, plaintext, kem_ciphertext)
    tag = hmac.new(mac_key, kem_ciphertext + nonce, hashlib.sha384).digest()
    return ArchiveObject(kem_ciphertext=kem_ciphertext, nonce=nonce, body=body, header_tag=tag)


def open_object(archive_secret_key: bytes, obj: ArchiveObject) -> bytes:
    """Decapsulate and decrypt one archived object."""
    shared_secret = ml_kem_768.decrypt(archive_secret_key, obj.kem_ciphertext)
    data_key, mac_key = _derive_keys(shared_secret, obj.nonce)

    expected = hmac.new(mac_key, obj.kem_ciphertext + obj.nonce, hashlib.sha384).digest()
    if not hmac.compare_digest(expected, obj.header_tag):
        raise ValueError("archive header failed integrity check")

    return AESGCM(data_key).decrypt(obj.nonce, obj.body, obj.kem_ciphertext)


def rewrap_object(
    old_secret_key: bytes, new_public_key: bytes, obj: ArchiveObject
) -> ArchiveObject:
    """Move one object onto a new archive key pair."""
    return seal_object(new_public_key, open_object(old_secret_key, obj))
