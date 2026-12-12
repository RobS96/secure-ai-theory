//! Known-answer and round-trip tests of the CNSA 2.0 algorithms, run in
//! this binary's own cryptographic module (AWS-LC).
//!
//! CNSA 2.0 (NSA, 2022; FAQ updated since) names ML-KEM-1024 (FIPS 203) for key
//! establishment, ML-DSA-87 (FIPS 204) for signatures, AES-256 for symmetric
//! encryption and SHA-384 / SHA-512 for hashing. A pass here proves the
//! module in hand implements them correctly *on this machine*; it says
//! nothing about other software on the host.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::digest::{SHA384, SHA512, digest};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, ML_KEM_1024};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{
    KeyPair as _, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};

use crate::model::{Outcome, Status};

/// One algorithm test.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlgorithmResult {
    /// Algorithm name.
    pub algorithm: &'static str,
    /// Governing standard.
    pub standard: &'static str,
    /// Whether every assertion held.
    pub ok: bool,
    /// What was checked, or what went wrong.
    pub note: String,
}

/// FIPS 203 sizes for ML-KEM-1024.
const MLKEM1024_EK: usize = 1568;
const MLKEM1024_CT: usize = 1568;
/// FIPS 204 sizes for ML-DSA-87.
const MLDSA87_PK: usize = 2592;
const MLDSA87_SIG: usize = 4627;

const SHA384_ABC: &str = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7";
const SHA512_ABC: &str = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha_kat(
    name: &'static str,
    alg: &'static aws_lc_rs::digest::Algorithm,
    want: &str,
) -> AlgorithmResult {
    let got = hex(digest(alg, b"abc").as_ref());
    AlgorithmResult {
        algorithm: name,
        standard: "FIPS 180-4",
        ok: got == want,
        note: if got == want {
            "known-answer test (\"abc\") matches FIPS 180-4 example".into()
        } else {
            format!("known-answer mismatch: got {got}")
        },
    }
}

fn aes256gcm() -> AlgorithmResult {
    let r = (|| -> Result<(), &'static str> {
        let rng = SystemRandom::new();
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 12];
        rng.fill(&mut key).map_err(|_| "random key")?;
        rng.fill(&mut nonce).map_err(|_| "random nonce")?;
        let k = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).map_err(|_| "key")?);
        let plain = b"secure-ai-theory underlay self-test".to_vec();
        let mut buf = plain.clone();
        k.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(b"aad"),
            &mut buf,
        )
        .map_err(|_| "seal")?;
        let mut tampered = buf.clone();
        let opened = k
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(b"aad"),
                &mut buf,
            )
            .map_err(|_| "open")?;
        if opened != plain.as_slice() {
            return Err("round trip changed the plaintext");
        }
        tampered[0] ^= 1;
        if k.open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(b"aad"),
            &mut tampered,
        )
        .is_ok()
        {
            return Err("a modified ciphertext was accepted");
        }
        Ok(())
    })();
    AlgorithmResult {
        algorithm: "AES-256-GCM",
        standard: "FIPS 197 + SP 800-38D",
        ok: r.is_ok(),
        note: match r {
            Ok(()) => "seal/open round trip; tampered ciphertext rejected".into(),
            Err(e) => format!("failed: {e}"),
        },
    }
}

fn mlkem1024() -> AlgorithmResult {
    let r = (|| -> Result<(), &'static str> {
        let dk = DecapsulationKey::generate(&ML_KEM_1024).map_err(|_| "keygen")?;
        let ek = dk.encapsulation_key().map_err(|_| "encapsulation key")?;
        let ek_len = ek.key_bytes().map_err(|_| "key bytes")?.as_ref().len();
        if ek_len != MLKEM1024_EK {
            return Err("encapsulation key has the wrong size");
        }
        let (ct, ss) = ek.encapsulate().map_err(|_| "encapsulate")?;
        if ct.as_ref().len() != MLKEM1024_CT {
            return Err("ciphertext has the wrong size");
        }
        let ss2 = dk
            .decapsulate(Ciphertext::from(ct.as_ref()))
            .map_err(|_| "decapsulate")?;
        if ss.as_ref() != ss2.as_ref() || ss.as_ref().len() != 32 {
            return Err("shared secrets differ");
        }
        // Implicit rejection: a modified ciphertext must not yield the secret.
        let mut bad = ct.as_ref().to_vec();
        bad[0] ^= 1;
        let ss3 = dk
            .decapsulate(Ciphertext::from(bad.as_slice()))
            .map_err(|_| "decapsulate modified")?;
        if ss3.as_ref() == ss.as_ref() {
            return Err("modified ciphertext produced the same secret");
        }
        Ok(())
    })();
    AlgorithmResult {
        algorithm: "ML-KEM-1024",
        standard: "FIPS 203",
        ok: r.is_ok(),
        note: match r {
            Ok(()) => "keygen, encapsulate/decapsulate, sizes and implicit rejection".into(),
            Err(e) => format!("failed: {e}"),
        },
    }
}

fn mldsa87() -> AlgorithmResult {
    let r = (|| -> Result<(), &'static str> {
        let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(|_| "keygen")?;
        let pk = pair.public_key().as_ref().to_vec();
        if pk.len() != MLDSA87_PK {
            return Err("public key has the wrong size");
        }
        let msg = b"secure-ai-theory underlay self-test";
        let mut sig = vec![0u8; MLDSA87_SIG];
        let n = pair.sign(msg, &mut sig).map_err(|_| "sign")?;
        sig.truncate(n);
        if sig.len() != MLDSA87_SIG {
            return Err("signature has the wrong size");
        }
        let key = UnparsedPublicKey::new(&ML_DSA_87, &pk);
        key.verify(msg, &sig).map_err(|_| "verify")?;
        if key.verify(b"another message", &sig).is_ok() {
            return Err("signature verified for a different message");
        }
        let mut bad = sig.clone();
        bad[10] ^= 1;
        if key.verify(msg, &bad).is_ok() {
            return Err("a modified signature verified");
        }
        Ok(())
    })();
    AlgorithmResult {
        algorithm: "ML-DSA-87",
        standard: "FIPS 204",
        ok: r.is_ok(),
        note: match r {
            Ok(()) => "keygen, sign/verify, sizes, wrong-message and tamper rejection".into(),
            Err(e) => format!("failed: {e}"),
        },
    }
}

/// Run every algorithm test.
#[must_use]
pub fn run() -> Vec<AlgorithmResult> {
    vec![
        mlkem1024(),
        mldsa87(),
        aes256gcm(),
        sha_kat("SHA-384", &SHA384, SHA384_ABC),
        sha_kat("SHA-512", &SHA512, SHA512_ABC),
    ]
}

/// Which AWS-LC build this binary carries.
#[must_use]
pub fn module_description() -> String {
    let fips = cfg!(feature = "fips");
    let mode = if aws_lc_rs::try_fips_mode().is_ok() {
        "FIPS mode active"
    } else {
        "not in FIPS mode"
    };
    format!(
        "AWS-LC via aws-lc-rs ({}; {mode})",
        if fips {
            "FIPS 140-3 module build"
        } else {
            "non-FIPS build of the same code base"
        }
    )
}

/// The self-test as a check outcome.
#[must_use]
pub fn outcome() -> Outcome {
    let results = run();
    let failed: Vec<_> = results.iter().filter(|r| !r.ok).collect();
    let mut o = if failed.is_empty() {
        Outcome::pass("CNSA 2.0 algorithms work in this binary's module")
    } else {
        Outcome::fail(format!("{} algorithm test(s) failed", failed.len()))
    };
    o = o.detail(module_description());
    for r in &results {
        o = o.detail(format!(
            "{} {} ({}): {}",
            if r.ok { "ok  " } else { "FAIL" },
            r.algorithm,
            r.standard,
            r.note
        ));
    }
    if o.status == Status::Pass && !cfg!(feature = "fips") {
        o = o.detail("for a FIPS 140-3 validated build, compile with `--features fips`");
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_algorithm_passes() {
        for r in run() {
            assert!(r.ok, "{} failed: {}", r.algorithm, r.note);
        }
        assert_eq!(outcome().status, Status::Pass);
    }
}
