//! Checksums for "Verify a download", computed with the same AWS-LC module
//! the rest of the project uses.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use aws_lc_rs::digest::{self, Context};

/// Checksums of one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sums {
    pub sha256: String,
    pub sha512: String,
    pub bytes: u64,
}

/// How a published checksum compares with [`Sums`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Match {
    Sha256,
    Sha512,
    Different,
    /// No 64- or 128-character hexadecimal string in the input.
    NotAChecksum,
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

/// Lower-case hexadecimal SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, bytes).as_ref())
}

/// Hash everything `r` yields, in 1 MiB pieces.
pub fn hash_reader(mut r: impl Read) -> io::Result<Sums> {
    let mut a = Context::new(&digest::SHA256);
    let mut b = Context::new(&digest::SHA512);
    let mut buf = vec![0u8; 1 << 20];
    let mut bytes = 0u64;
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        a.update(&buf[..n]);
        b.update(&buf[..n]);
        bytes += n as u64;
    }
    Ok(Sums {
        sha256: hex(a.finish().as_ref()),
        sha512: hex(b.finish().as_ref()),
        bytes,
    })
}

/// Hash a file.
pub fn hash_file(path: &Path) -> io::Result<Sums> {
    if path.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "that is a folder, not a file",
        ));
    }
    hash_reader(File::open(path)?)
}

/// Find the checksums in pasted text: bare hex, lines in `sha256sum` format
/// (`<hex>  name`) or in BSD format (`SHA256 (name) = <hex>`), or a whole list of them.
fn published_checksums(input: &str) -> impl Iterator<Item = &str> {
    input
        .split(|c: char| !c.is_ascii_hexdigit())
        .filter(|t| t.len() == 64 || t.len() == 128)
}

/// Compare pasted checksums with computed sums: one of them has to match.
pub fn compare(sums: &Sums, input: &str) -> Match {
    let mut result = Match::NotAChecksum;
    for published in published_checksums(input) {
        if published.eq_ignore_ascii_case(&sums.sha256) {
            return Match::Sha256;
        }
        if published.eq_ignore_ascii_case(&sums.sha512) {
            return Match::Sha512;
        }
        result = Match::Different;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    // FIPS 180-4 example "abc".
    const ABC_256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const ABC_512: &str = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";

    #[test]
    fn known_answers() {
        let s = hash_reader(&b"abc"[..]).unwrap();
        assert_eq!(s.sha256, ABC_256);
        assert_eq!(s.sha512, ABC_512);
        assert_eq!(s.bytes, 3);
        assert_eq!(sha256_hex(b"abc"), ABC_256);
    }

    #[test]
    fn reads_every_published_format() {
        let s = hash_reader(&b"abc"[..]).unwrap();
        assert_eq!(compare(&s, ABC_256), Match::Sha256);
        assert_eq!(
            compare(&s, &format!("{ABC_256}  sait-gui.zip")),
            Match::Sha256
        );
        assert_eq!(
            compare(
                &s,
                &format!("SHA512 (sait-gui.zip) = {}", ABC_512.to_uppercase())
            ),
            Match::Sha512
        );
        assert_eq!(compare(&s, &"0".repeat(64)), Match::Different);
        assert_eq!(compare(&s, "not a checksum"), Match::NotAChecksum);
    }

    /// Someone who opens SHA256SUMS copies all of it as easily as one line. The page's
    /// single-line field turns the line breaks into spaces.
    #[test]
    fn a_whole_list_of_checksums_is_searched() {
        let s = hash_reader(&b"abc"[..]).unwrap();
        let other = "0".repeat(64);
        let list = format!("{other}  sait-linux.tar.gz\n{ABC_256}  sait-macos.zip\n");
        assert_eq!(compare(&s, &list), Match::Sha256);
        assert_eq!(compare(&s, &list.replace('\n', " ")), Match::Sha256);
        let list = format!("{}  a.zip\n{ABC_512}  b.zip\n", "0".repeat(128));
        assert_eq!(compare(&s, &list), Match::Sha512);
        // A list without this file's checksum is still a mismatch.
        let list = format!("{other}  a.zip\n{}  b.zip\n", "1".repeat(64));
        assert_eq!(compare(&s, &list), Match::Different);
    }

    #[test]
    fn folders_are_refused() {
        assert!(hash_file(&std::env::temp_dir()).is_err());
    }
}
