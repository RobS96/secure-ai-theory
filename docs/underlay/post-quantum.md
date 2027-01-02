<!-- locale: en-GB -->
<!-- reasoning: deductive -->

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

Two more are on the way. NIST is writing a FIPS for FN-DSA, a signature scheme derived
from FALCON, and one for HQC-KEM, which it chose in March 2025 as a second key
establishment scheme built on different mathematics from ML-KEM. Neither standard was
final on 18 December 2026 (NIST IR 8547, October 2026).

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

| Protocol | Hybrid in use today | Where | Specification |
|---|---|---|---|
| TLS 1.3 | `X25519MLKEM768` | Default in current Chrome, Edge, Firefox and Safari, OpenSSL 3.5+, rustls, Cloudflare, Apple's TLS stack on iOS and macOS 26 | RFC 10024 (Proposed Standard, August 2026) |
| TLS 1.3, CNSA 2.0 | `SecP384r1MLKEM1024`, or pure `MLKEM1024` | For national security systems, where the peer supports it | RFC 10024 for the hybrid; pure ML-KEM is still an Internet-Draft (draft-ietf-tls-mlkem) |
| SSH | `mlkem768x25519-sha256` | OpenSSH 9.9 and later; the default from OpenSSH 10.0 | RFC 10042 (August 2026) |

RFC 9954 (July 2026) sets out the general design that the TLS hybrids follow.

## The dates

| Date | Milestone |
|---|---|
| 2024 | FIPS 203, 204 and 205 published |
| 2025 | CNSA 2.0: software and firmware signing, web browsers, servers and cloud services should support and prefer it |
| 1 January 2027 | New national security system acquisitions are to meet CNSA 2.0 |
| 2 January 2030 | US federal agencies are to support TLS 1.3 (Executive Order 14306, OMB M-26-15) |
| 2030 | CNSA 2.0 exclusive for software and firmware signing and for traditional networking equipment |
| 31 December 2030 | US federal high value assets and high-impact systems are to use post-quantum key establishment (Executive Order 14412, OMB M-26-15) |
| After 2030 | NIST IR 8547: all quantum-vulnerable public-key algorithms are deprecated, whatever their key size (RSA, ECDSA, EdDSA, finite-field and elliptic-curve Diffie-Hellman, MQV) |
| 31 December 2031 | The same US federal systems are to use post-quantum signatures (Executive Order 14412, OMB M-26-15) |
| 2033 | CNSA 2.0 exclusive for browsers, servers, cloud services and operating systems |
| After 2035 | Quantum-vulnerable public-key algorithms disallowed under NIST standards (NIST IR 8547); goal for all national security systems (NSM-10) |

The final NIST IR 8547 (October 2026) replaced the 2024 draft's plan, which would have
deprecated only the 112-bit parameter sets in 2030. Deprecated means still allowed while
you migrate; disallowed means no longer acceptable under NIST standards. The earlier
US federal deadlines apply to high value assets, high-impact systems and other systems
that OMB M-26-15 gives the same priority; the 2030 to 2035 window is for lower-risk systems.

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
    section US federal (EO 14412, OMB M-26-15)
    TLS 1.3 supported                 :milestone, 2030-01-02, 0d
    Post-quantum key establishment    :milestone, 2030-12-31, 0d
    Post-quantum signatures           :milestone, 2031-12-31, 0d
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
