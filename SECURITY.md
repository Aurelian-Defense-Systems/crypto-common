# Security Policy

**This repository contains deliberately weak cryptography and is not a real
product.** It is a demonstration target for the Mithras PQC readiness scanner.
Aurelian Defense Systems is a fictional company.

Please do not report vulnerabilities found here — they are all intentional and
documented. If you have arrived from a code search and were about to copy
something from this repository, please don't.

The weaknesses present, by design, include:

- RSA-1024 and RSA-2048 key generation and signing
- MD5 and SHA-1 used for hashing and signatures
- DES and 3DES symmetric encryption
- AES-128 in ECB mode with a hardcoded key and a static IV
- Diffie-Hellman with an undersized prime
- TLS 1.1, RC4, and certificate verification disabled
- SSH host keys and key exchange algorithms that are deprecated or disallowed
- Encryption key material committed directly into source

Real advisories for Mithras itself belong at
<https://github.com/Maud-Dib/mithras>.
