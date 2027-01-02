<!-- locale: en-GB -->
<!-- reasoning: deductive -->

# The mathematics

This page explains, without formulas you need to follow, why the underlay's algorithms are
believed to be hard to break. It is background reading, not a specification.

## Lattices: ML-KEM and ML-DSA

Picture a regular grid of points stretching into hundreds of dimensions. Given a point
that lies *near* the grid, finding the closest grid point is easy when you know a good
description of the grid, and very hard when you know only a bad one. No known algorithm,
classical or quantum, solves the hard version efficiently.

**Learning With Errors (LWE)** turns that into cryptography. Take a secret, multiply it
by public random numbers, and add a little noise. Without the noise, ordinary algebra
would recover the secret at once. With it, recovering the secret means solving a hard
lattice problem.

ML-KEM and ML-DSA use **module** lattices. Their numbers are polynomials (256
coefficients, worked modulo a prime: 3,329 for ML-KEM and 8,380,417 for ML-DSA), which
keeps keys and operations reasonably small and fast:

| Parameter set | Public key | Ciphertext or signature | Security category |
|---|---|---|---|
| ML-KEM-768 | 1,184 bytes | 1,088 bytes | 3 (about AES-192) |
| ML-KEM-1024 | 1,568 bytes | 1,568 bytes | 5 (about AES-256) |
| ML-DSA-65 | 1,952 bytes | 3,309 bytes | 3 |
| ML-DSA-87 | 2,592 bytes | 4,627 bytes | 5 |

These are much larger than an X25519 key (32 bytes) or an Ed25519 signature (64 bytes).
That is the main practical cost of the move.

`sait self-test` checks that the binary's ML-KEM-1024 and ML-DSA-87 produce the sizes
above and that encapsulation, decapsulation, signing and verification round-trip.

## Hashes: SHA-2 and SLH-DSA

A cryptographic hash turns any input into a fixed-length fingerprint. Finding two inputs
with the same fingerprint, or an input that matches a given one, should take about as long
as trying every possibility. Quantum computers speed up the second search only by a
square root (Grover's algorithm), so SHA-384 and SHA-512 keep a wide margin.

**SLH-DSA** builds signatures from hashes alone, so its security depends only on the hash
function. The price is size: signatures run from about 8 to 50 kilobytes. That suits
long-lived roots of trust better than everyday TLS.

## Symmetric encryption: AES-256-GCM

AES-256 encrypts with a 256-bit key. Grover's algorithm would reduce the effective
strength to about 128 bits, which is still far beyond reach. GCM mode adds an
authentication tag, so tampering is detected. It requires a nonce that never repeats
under the same key, which is why randomness matters.

## Randomness

Every key, nonce and token must be unpredictable (SAI-U-09). Approved generators follow
NIST SP 800-90A (deterministic generators), seeded from entropy sources assessed under
SP 800-90B. In practice that means using the operating system's generator or the
validated module's, never a home-made one and never a general-purpose random function
from a standard library.

## Privacy-preserving mathematics

**Differential privacy** (SAI-U-08) adds carefully measured noise to results computed
from personal data, so that the output barely changes whether or not any one person's
record is included. The privacy budget, epsilon, bounds that change: smaller is more
private. NIST SP 800-226 explains how to judge a differential-privacy claim. Use it, or
aggregation and secure computation, when training or evaluating models on sensitive data.

## Integrity of artefacts

A checksum proves a file has not changed since the checksum was made. It says nothing about
who made it. A signature binds the file to a key, and a build-provenance attestation binds
it to the source revision and the build that produced it (SAI-U-07). This project's
releases carry all three; see [Verify your download](../verify-downloads.md).
