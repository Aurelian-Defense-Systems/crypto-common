"""Envelope encryption for customer document blobs.

Each stored document gets its own data encryption key (DEK).  The DEK is
wrapped under the store's master encryption key (MEK) and written into
the object header, so restoring a document needs the MEK and nothing
else.  Key rotation re-wraps headers without touching document bodies.

The MEK is generated on first start and persisted next to the blob store
so that a cold restore of the volume brings the keys back with it.
"""

from __future__ import annotations

import configparser
import json
import logging
import os
from dataclasses import dataclass

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA384
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

LOG = logging.getLogger(__name__)

DATA_ROOT = os.environ.get("DOCSTORE_ROOT", "/var/lib/docstore")
MASTER_KEY_PATH = os.path.join(DATA_ROOT, "keys", "master.pem")
CONFIG_PATH = os.environ.get("DOCSTORE_CONFIG", "/etc/docstore/docstore.ini")

DEK_BYTES = 32
MEK_BITS = 3072


def _config() -> configparser.ConfigParser:
    parser = configparser.ConfigParser()
    parser.read(CONFIG_PATH)
    return parser


def _master_passphrase() -> str:
    """Passphrase the master key PEM is encrypted under on disk."""
    parser = _config()
    return parser.get("keystore", "master_key_password", fallback="changeit")


@dataclass
class WrappedDocument:
    """One stored document: wrapped DEK plus AES-GCM ciphertext."""

    wrapped_dek: bytes
    nonce: bytes
    tag: bytes
    ciphertext: bytes

    def header(self) -> str:
        return json.dumps(
            {
                "v": 2,
                "wrapped_dek": self.wrapped_dek.hex(),
                "nonce": self.nonce.hex(),
                "tag": self.tag.hex(),
            }
        )


def load_or_create_master_key() -> RSA.RsaKey:
    """Load the master encryption key, creating it on first start."""
    if os.path.exists(MASTER_KEY_PATH):
        with open(MASTER_KEY_PATH, "rb") as handle:
            return RSA.import_key(handle.read(), passphrase=_master_passphrase())

    LOG.warning("no master key found, generating a new one at %s", MASTER_KEY_PATH)
    key = RSA.generate(MEK_BITS)
    os.makedirs(os.path.dirname(MASTER_KEY_PATH), exist_ok=True)
    with open(MASTER_KEY_PATH, "wb") as handle:
        handle.write(
            key.export_key(
                format="PEM",
                passphrase=_master_passphrase(),
                pkcs=8,
                protection="scryptAndAES256-CBC",
            )
        )
    os.chmod(MASTER_KEY_PATH, 0o600)
    return key


def wrap_dek(master_key: RSA.RsaKey, dek: bytes) -> bytes:
    """Wrap a data encryption key under the master key."""
    cipher = PKCS1_OAEP.new(master_key.public_key(), hashAlgo=SHA384)
    return cipher.encrypt(dek)


def unwrap_dek(master_key: RSA.RsaKey, wrapped: bytes) -> bytes:
    """Recover a data encryption key from its wrapped form."""
    cipher = PKCS1_OAEP.new(master_key, hashAlgo=SHA384)
    try:
        return cipher.decrypt(wrapped)
    except ValueError as exc:
        raise ValueError("document header does not match this master key") from exc


def store_document(master_key: RSA.RsaKey, plaintext: bytes) -> WrappedDocument:
    """Encrypt one document under a fresh DEK."""
    dek = get_random_bytes(DEK_BYTES)
    cipher = AES.new(dek, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return WrappedDocument(
        wrapped_dek=wrap_dek(master_key, dek),
        nonce=cipher.nonce,
        tag=tag,
        ciphertext=ciphertext,
    )


def read_document(master_key: RSA.RsaKey, document: WrappedDocument) -> bytes:
    """Decrypt one document, verifying its authentication tag."""
    dek = unwrap_dek(master_key, document.wrapped_dek)
    cipher = AES.new(dek, AES.MODE_GCM, nonce=document.nonce)
    return cipher.decrypt_and_verify(document.ciphertext, document.tag)


def rotate_master_key(old_key: RSA.RsaKey, documents: list[WrappedDocument]) -> RSA.RsaKey:
    """Re-wrap every document header under a freshly generated master key."""
    new_key = RSA.generate(MEK_BITS)
    for document in documents:
        dek = unwrap_dek(old_key, document.wrapped_dek)
        document.wrapped_dek = wrap_dek(new_key, dek)
    LOG.info("re-wrapped %d document headers", len(documents))
    return new_key
