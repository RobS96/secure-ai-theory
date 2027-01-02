<!-- locale: en-GB -->
<!-- reasoning: deductive -->

# Underlay

The underlay is the mathematics everything else relies on without seeing it: key
exchange, signatures, hashes, random numbers, and the proofs that a file is the one that
was built. When the underlay fails, every control above it fails quietly.

The underlay is written in Cambridge (British) English, with -ise spellings.

## How the underlay reasons

The underlay reasons **deductively**: if the premises are true, the conclusion must be true
as well. That makes it the strictest layer and also a brittle one, because a single false
premise undoes the whole argument, and nothing in the argument gives a warning. Two habits
follow:

- **Write down every premise**, including those that are only presumed. FIPS 203 itself
  says that the security of ML-KEM rests on the "presumed hardness" of a lattice problem.
- **Read a PASS as one premise confirmed.** A self-test shows that the implementation gave
  the right answers to the questions it was asked. It does not show that the algorithm
  cannot be broken.

[Why each control holds](arguments.md) has the premises, the conclusion and the points of
failure for all 11 controls.

## The work

| Control | In one line |
|---|---|
| SAI-U-01 | Use the CNSA 2.0 suite: ML-KEM-1024, ML-DSA-87, AES-256, SHA-384 or SHA-512 |
| SAI-U-02 | Negotiate hybrid post-quantum key exchange for TLS |
| SAI-U-03 | Use post-quantum key exchange for SSH |
| SAI-U-04 | Use FIPS 140-3 validated modules in approved mode where required |
| SAI-U-05 | Keep a cryptographic inventory and design for agility |
| SAI-U-06 | Keep long-term keys in hardware and rotate them |
| SAI-U-07 | Hash, sign and attest every released artefact |
| SAI-U-08 | Use differential privacy or secure computation for sensitive training data |
| SAI-U-09 | Draw keys, nonces and tokens from an approved random source |
| SAI-U-10 | Use TLS 1.3 |
| SAI-U-11 | Plan against the published migration dates |

## Two guides

- [Post-quantum cryptography](post-quantum.md): why the change is happening, the new
  standards, the dates and how to move.
- [The mathematics](mathematics.md): the ideas behind lattices, hashes and randomness,
  in plain terms.

## What `sait` checks

| Check | What it reads | Control |
|---|---|---|
| SAIT-UND-01 | Whether the OpenSSL on `PATH` offers ML-KEM | SAI-U-02 |
| SAIT-UND-02 | Whether the SSH client offers `mlkem768x25519-sha256` | SAI-U-03 |
| SAIT-UND-03 | Whether the operating system reports a validated module or FIPS mode | SAI-U-04 |
| SAIT-UND-04 | A self-test of ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384 and SHA-512 inside `sait` | SAI-U-01 |
| SAIT-UND-05 | Whether the operating system's TLS stack offers hybrid ML-KEM | SAI-U-02 |
| SAIT-SITE-UND-01 | A site's TLS version | SAI-U-10 |
| SAIT-SITE-UND-02 | The key-exchange group a site agrees, optionally as a CNSA 2.0 client | SAI-U-02 |

## How this project follows its own underlay

- One cryptographic module: AWS-LC through `aws-lc-rs`, pinned exactly. The optional
  `fips` feature builds the FIPS 140-3 module instead. `deny.toml` bans a second
  cryptographic stack.
- TLS through `rustls` on that module, offering `X25519MLKEM768` first.
- Releases carry SHA-256 and SHA-512 checksums, CycloneDX bills of materials and a signed
  build-provenance attestation. See [Verify your download](../verify-downloads.md).
