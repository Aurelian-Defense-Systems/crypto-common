# crypto-common

> ## ⚠️ This code is intentionally vulnerable
>
> It exists solely to demonstrate the [Mithras](https://mithras.omniassist.ai)
> post-quantum cryptography readiness scanner. **Aurelian Defense Systems is a
> fictional company.** Every identifier, contract number, CAGE code, part
> number and person in this repository is invented.
>
> **Do not deploy, copy, or reuse any of this code.** It deliberately contains
> weak cryptography including RSA-1024, MD5, SHA-1, DES, hardcoded keys, and
> TLS configurations with known-broken cipher suites.

**Aurelian Defense Systems** — Shared cryptographic helpers.

Cryptographic helpers shared across Aurelian services. Some routines here
predate the 2019 platform review and some were added after it.

## About this repository

This is one of four repositories that make up the Mithras demonstration
estate. Together with a deliberately misconfigured PostgreSQL database, they
model a mid-market federal subcontractor with the cryptographic posture most
organisations actually have: encryption enabled, and the key sitting next to
the data it protects.

See <https://mithras.omniassist.ai>.
