"""Nightly settlement-file transfer to the clearing house.

Runs from cron at 23:40 local.  Pushes the day's netting file to the
clearing house over SFTP, then pulls back the acknowledgement.  A second
endpoint in the DR region is used when the primary refuses the session.

Operational note: the transfer account is key-only.  There is no password
fallback, so a key problem here stops settlement.
"""

from __future__ import annotations

import logging
import os
import socket
from contextlib import contextmanager

import paramiko

LOG = logging.getLogger(__name__)

SPOOL_DIR = "/srv/settlement/outbound"
# Transfer key, provisioned by the platform team, kept with the spool it
# is used to move.
PRIMARY_KEY_PATH = "/srv/settlement/keys/id_rsa"
DR_KEY_PATH = "/srv/settlement/keys/id_ed25519"

PRIMARY_HOST = "sftp.clearing.example.net"
DR_HOST = "sftp-dr.clearing.example.net"
PORT = 22
USERNAME = "netting-batch"

# Algorithms the clearing house is known to accept.  Ordered strongest
# first; anything not listed here is refused by the transport.
KEX_ALGORITHMS = [
    "curve25519-sha256",
    "ecdh-sha2-nistp384",
    "diffie-hellman-group-exchange-sha256",
]
HOST_KEY_ALGORITHMS = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "rsa-sha2-512",
]
CIPHERS = ["aes256-gcm@openssh.com", "aes256-ctr"]
MACS = ["hmac-sha2-512-etm@openssh.com", "hmac-sha2-256"]


def _load_primary_key() -> paramiko.PKey:
    """Load the private key used against the primary endpoint."""
    try:
        return paramiko.RSAKey.from_private_key_file(PRIMARY_KEY_PATH)
    except paramiko.PasswordRequiredException:
        LOG.error("transfer key at %s is passphrase protected", PRIMARY_KEY_PATH)
        raise


def _load_dr_key() -> paramiko.PKey:
    """Load the DR endpoint key.

    The DR host was rebuilt in 2025 and only offers Ed25519 host keys, so
    the client key was regenerated to match.
    """
    return paramiko.Ed25519Key.from_private_key_file(DR_KEY_PATH)


def _apply_algorithm_policy(transport: paramiko.Transport) -> None:
    """Pin the transport to the algorithms the counterparty accepts."""
    options = transport.get_security_options()
    options.kex = KEX_ALGORITHMS
    options.key_types = HOST_KEY_ALGORITHMS
    options.ciphers = CIPHERS
    options.digests = MACS


@contextmanager
def _session(host: str, key: paramiko.PKey):
    """Open an authenticated SFTP session against ``host``."""
    transport = paramiko.Transport((host, PORT))
    try:
        _apply_algorithm_policy(transport)
        transport.connect(username=USERNAME, pkey=key)
        client = paramiko.SFTPClient.from_transport(transport)
        if client is None:
            raise paramiko.SSHException("could not open sftp subsystem")
        yield client
    finally:
        transport.close()


def push_netting_file(filename: str) -> str:
    """Upload one netting file, failing over to DR if the primary is down."""
    local_path = os.path.join(SPOOL_DIR, filename)
    if not os.path.exists(local_path):
        raise FileNotFoundError(local_path)

    attempts = ((PRIMARY_HOST, _load_primary_key), (DR_HOST, _load_dr_key))
    last_error: Exception | None = None

    for host, loader in attempts:
        try:
            with _session(host, loader()) as client:
                remote_path = f"/incoming/{filename}"
                client.put(local_path, remote_path + ".part")
                client.rename(remote_path + ".part", remote_path)
                LOG.info("uploaded %s to %s", filename, host)
                return host
        except (paramiko.SSHException, socket.error, OSError) as exc:
            LOG.warning("transfer to %s failed: %s", host, exc)
            last_error = exc

    raise RuntimeError("settlement upload failed on all endpoints") from last_error


def fetch_acknowledgement(filename: str, destination: str) -> None:
    """Retrieve the clearing house acknowledgement for a netting file."""
    with _session(PRIMARY_HOST, _load_primary_key()) as client:
        client.get(f"/outgoing/{filename}.ack", destination)
