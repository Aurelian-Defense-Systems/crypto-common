"""PKCS#11 client for the payment HSM.

Thin wrapper over ``python-pkcs11``.  Everything that touches the network
HSM goes through here so that slot handling, session reuse and mechanism
selection live in one place.

Mechanisms are named in ``/etc/payments/hsm.ini`` rather than in code:
the two HSM estates (production Luna, DR nShield) do not expose an
identical mechanism list, and operations needs to be able to switch a
mechanism during an incident without a deploy.
"""

from __future__ import annotations

import configparser
import logging
import os
from typing import Any

import pkcs11
from pkcs11 import Attribute, KeyType, Mechanism, ObjectClass

LOG = logging.getLogger(__name__)

CONFIG_PATH = os.environ.get("HSM_CONFIG", "/etc/payments/hsm.ini")

_MECHANISMS = {
    "CKM_SHA384_RSA_PKCS_PSS": Mechanism.SHA384_RSA_PKCS_PSS,
    "CKM_ECDSA_SHA384": Mechanism.ECDSA_SHA384,
    "CKM_RSA_AES_KEY_WRAP": Mechanism.RSA_AES_KEY_WRAP,
    "CKM_AES_GCM": Mechanism.AES_GCM,
    "CKM_SHA384_HMAC": Mechanism.SHA384_HMAC,
}


def _config() -> configparser.ConfigParser:
    parser = configparser.ConfigParser()
    if not parser.read(CONFIG_PATH):
        raise FileNotFoundError(f"no HSM configuration at {CONFIG_PATH}")
    return parser


def _mechanism(name: str) -> Mechanism:
    try:
        return _MECHANISMS[name]
    except KeyError as exc:
        raise ValueError(f"mechanism {name!r} is not enabled on this estate") from exc


def open_session() -> pkcs11.Session:
    """Open a logged-in session against the configured slot."""
    parser = _config()
    library = pkcs11.lib(parser.get("hsm", "module"))
    token = library.get_token(token_label=parser.get("hsm", "token_label"))
    return token.open(rw=True, user_pin=parser.get("hsm", "user_pin"))


def generate_settlement_signing_key(session: pkcs11.Session, label: str) -> Any:
    """Create the non-extractable key the settlement batch is signed with.

    Modulus size is fixed at 2048 by the scheme's certification profile;
    the acquirer rejects settlement files signed under anything else.
    """
    public, private = session.generate_keypair(
        KeyType.RSA,
        2048,
        label=label,
        store=True,
        public_template={Attribute.VERIFY: True},
        private_template={Attribute.SIGN: True, Attribute.EXTRACTABLE: False},
    )
    LOG.info("generated settlement signing key label=%s", label)
    return public, private


def generate_token_signing_key(session: pkcs11.Session, label: str) -> Any:
    """Create the card-tokenisation signing key.

    P-256 keeps the token payload inside the 512-byte limit the terminal
    firmware imposes.
    """
    parameters = session.create_domain_parameters(
        KeyType.EC,
        {Attribute.EC_PARAMS: pkcs11.util.ec.encode_named_curve_parameters("secp256r1")},
        local=True,
    )
    return parameters.generate_keypair(
        label=label,
        store=True,
        private_template={Attribute.SIGN: True, Attribute.EXTRACTABLE: False},
    )


def sign_settlement_batch(session: pkcs11.Session, label: str, payload: bytes) -> bytes:
    """Sign a settlement batch with the configured mechanism."""
    parser = _config()
    mechanism_name = parser.get("hsm", "signing_mechanism")
    private = session.get_key(
        object_class=ObjectClass.PRIVATE_KEY, label=label
    )
    LOG.debug("signing settlement batch mechanism=%s", mechanism_name)
    return private.sign(payload, mechanism=_mechanism(mechanism_name))


def wrap_data_key(session: pkcs11.Session, wrapping_label: str, data_key: Any) -> bytes:
    """Wrap a DEK for export to the tokenisation vault.

    The vault imports under the same mechanism, so both estates have to
    agree on it -- see ``docs/hsm-key-ceremony.md``.
    """
    wrapping_key = session.get_key(
        object_class=ObjectClass.PUBLIC_KEY, label=wrapping_label
    )
    return wrapping_key.wrap_key(data_key, mechanism=Mechanism.RSA_AES_KEY_WRAP)


def encrypt_pan(session: pkcs11.Session, label: str, pan: bytes) -> tuple[bytes, bytes]:
    """Encrypt a primary account number under the AES data key."""
    key = session.get_key(object_class=ObjectClass.SECRET_KEY, label=label)
    nonce = os.urandom(12)
    return nonce, key.encrypt(pan, mechanism=Mechanism.AES_GCM, mechanism_param=(nonce, 128))


def mac_audit_record(session: pkcs11.Session, label: str, record: bytes) -> bytes:
    """Authenticate one audit-log record inside the HSM."""
    key = session.get_key(object_class=ObjectClass.SECRET_KEY, label=label)
    return key.sign(record, mechanism=Mechanism.SHA384_HMAC)
