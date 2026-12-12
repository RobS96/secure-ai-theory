<!-- locale: en-GB -->

# Post-quantum cryptography

## Why the change is happening

Almost all public-key cryptography in use today (RSA, Diffie-Hellman and elliptic curves)
rests on problems that a large enough quantum computer could solve with Shor's algorithm.
No such computer exists yet. The risk is already real, though, for two reasons:

- **Harvest now, decrypt later.** Traffic recorded today can be decrypted once the
  computer exists. Anything that must stay secret for ten years or more is exposed now.
- **Migration is slow.** Replacing cryptography across protocols, products, hardware and
  certificates takes many years, so it has to start well before the threat arrives.

Symmetric cryptography is affected far less. Grover's algorithm only halves the effective
key length, so AES-256 and SHA-384 or SHA-512 remain strong.

## The new standards

NIST published the first post-quantum standards in August 2024:

| Standard | Algorithm | Purpose | Based on |
|---|---|---|---|
| FIPS 203 | ML-KEM (from CRYSTALS-Kyber) | Key establishment | Module lattices (Module-LWE) |
| FIPS 204 | ML-DSA (from CRYSTALS-Dilithium) | Digital signatures | Module lattices (Module-LWE and Module-SIS) |
| FIPS 205 | SLH-DSA (from SPHINCS+) | Digital signatures | Hash functions only |
| SP 800-208 | LMS and XMSS | Signatures for firmware and software | Hash functions, with state |

NSA's Commercial National Security Algorithm Suite 2.0 (CNSA 2.0) picks the strongest
parameter sets for national security systems:

| Purpose | CNSA 2.0 |
|---|---|
| Key establishment | ML-KEM-1024 |
| Signatures | ML-DSA-87; LMS or XMSS for firmware and software signing |
| Encryption | AES-256 |
| Hashing | SHA-384 or SHA-512 |

## Hybrid key exchange

Until the new algorithms have more years of scrutiny behind them, the common approach is
**hybrid** key exchange. It combines a classical exchange with ML-KEM, so the session
stays safe if either one holds:

| Protocol | Hybrid in use today | Where |
|---|---|---|
| TLS 1.3 | `X25519MLKEM768` | Default in current Chrome, Edge, Firefox and Safari, OpenSSL 3.5+, rustls, Cloudflare, Apple's TLS stack on iOS and macOS 26 |
| TLS 1.3, CNSA 2.0 | `SecP384r1MLKEM1024` or pure `MLKEM1024` | For national security systems, where the peer supports it |
| SSH | `mlkem768x25519-sha256` | OpenSSH 9.9 and later; the default from OpenSSH 10.0 |

## The dates

| Date | Milestone |
|---|---|
| 2024 | FIPS 203, 204 and 205 published |
| 2025 | CNSA 2.0: software and firmware signing, web browsers, servers and cloud services should support and prefer it |
| 1 January 2027 | New national security system acquisitions are to meet CNSA 2.0 |
| 2030 | NIST IR 8547: 112-bit quantum-vulnerable algorithms deprecated; CNSA 2.0 signing and networking equipment exclusive |
| 2033 | CNSA 2.0 exclusive for browsers, servers, cloud services and operating systems |
| 2035 | Quantum-vulnerable public-key algorithms disallowed (NIST IR 8547); goal for all national security systems (NSM-10) |

```mermaid
gantt
    title Post-quantum migration milestones
    dateFormat YYYY-MM-DD
    axisFormat %Y
    section Standards
    FIPS 203, 204, 205 published      :milestone, 2024-08-13, 0d
    section CNSA 2.0
    Support and prefer (signing, web, cloud) :2025-01-01, 2030-01-01
    New NSS acquisitions compliant    :milestone, 2027-01-01, 0d
    Exclusive use (web, cloud, OS)    :2030-01-01, 2033-12-31
    section NIST IR 8547
    Quantum-vulnerable deprecated     :milestone, 2030-12-31, 0d
    Quantum-vulnerable disallowed     :milestone, 2035-12-31, 0d
```

## How to move

1. **Inventory (SAI-U-05).** List where you use public-key cryptography: TLS, SSH, VPNs,
   code signing, document signing, stored encrypted data, hardware tokens. A CycloneDX
   cryptographic bill of materials can record it.
2. **Protect long-lived secrets first.** Turn on hybrid key exchange for anything that
   carries data that must stay confidential for years (SAI-U-02, SAI-U-03).
3. **Update the stack.** OpenSSL 3.5 or later, OpenSSH 9.9 or later, and current operating
   systems and browsers bring hybrid key exchange with no other change.
4. **Plan the signature move.** Post-quantum certificates and signatures are larger and
   the ecosystem is earlier on. Plan for ML-DSA and SLH-DSA, and use LMS or XMSS for
   firmware where your hardware supports it.
5. **Keep agility.** Build so that an algorithm can be swapped by configuration, not by
   rewriting code.

`configs/linux/openssl/` and `configs/linux/sshd_config.d/` contain ready-made settings;
`sait check` and `sait site` show where you stand.
