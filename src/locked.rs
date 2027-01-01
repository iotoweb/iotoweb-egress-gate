//! The owner's own copy of the rules, under a password. The gate never sees this file: it gets the sealed rules.
//!
//! The format is age's (<https://age-encryption.org>), so the file also opens with the `age` program, without us. The
//! form in iotoWeb's Cyber Deck makes such files, and so does `age -p`. Here they are only read, and only the kind with
//! a password. scrypt makes every guess at it slow, and the key behind it has nothing a quantum computer is good at.

use crate::crypto::Result;
use aws_lc_rs::{hkdf, hmac};
use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD as B64};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use zeroize::Zeroizing;

const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;
/// 2^20 takes a gigabyte of memory and a few seconds. A file that asks for more is not an owner's.
const MOST_WORK: u8 = 20;

pub fn is_locked(file: &[u8]) -> bool {
    file.starts_with(b"age-encryption.org/") || file.starts_with(b"-----BEGIN AGE")
}

/// What the file holds, if this is its password and nobody changed it.
pub fn open(file: &[u8], password: &str) -> Result<Zeroizing<Vec<u8>>> {
    if file.starts_with(b"-----BEGIN AGE") {
        return Err("this age file is written as text. Make it without -a (--armor)".into());
    }
    let (header, payload) = Header::read(file).ok_or("not an age file with a password, or a damaged one")?;
    if header.work > MOST_WORK {
        return Err(format!("it asks for 2^{} steps to open, and 2^{MOST_WORK} is the most", header.work));
    }
    let key = header.file_key(password).ok_or("that isn't its password")?;
    if !header.is_whole(&key) {
        return Err("somebody changed this file".into());
    }
    contents(&key, payload).ok_or("somebody changed this file, or a part of it is missing".into())
}

struct Header<'a> {
    salt: [u8; 16],
    work: u8,
    wrapped: [u8; 32],
    /// Everything the last line vouches for, and what it says.
    covered: &'a [u8],
    mac: [u8; 32],
}

impl<'a> Header<'a> {
    /// Four lines and no others. A password must be the only way in, so a file with a second one isn't read at all.
    fn read(file: &'a [u8]) -> Option<(Self, &'a [u8])> {
        let mut rest = file;
        let mut line = || {
            let (line, after) = rest.split_at(rest.iter().position(|b| *b == b'\n')?);
            rest = &after[1..];
            std::str::from_utf8(line).ok()
        };
        let (version, stanza, body, end) = (line()?, line()?, line()?, line()?);
        let (salt, work) = stanza.strip_prefix("-> scrypt ")?.split_once(' ')?;
        let digits = !work.starts_with('0') && !work.is_empty() && work.bytes().all(|b| b.is_ascii_digit());
        if version != "age-encryption.org/v1" || !digits {
            return None;
        }
        Some((
            Header {
                salt: bytes(salt)?,
                work: work.parse().ok()?,
                wrapped: bytes(body)?,
                covered: &file[..version.len() + stanza.len() + body.len() + 3 + 3],
                mac: bytes(end.strip_prefix("--- ")?)?,
            },
            rest,
        ))
    }

    fn file_key(&self, password: &str) -> Option<Zeroizing<Vec<u8>>> {
        let salt = [b"age-encryption.org/v1/scrypt".as_slice(), &self.salt].concat();
        let mut key = Zeroizing::new([0u8; 32]);
        let work = scrypt::Params::new(self.work, 8, 1).ok()?;
        scrypt::scrypt(password.as_bytes(), &salt, &work, key.as_mut_slice()).ok()?;
        let cipher = ChaCha20Poly1305::new_from_slice(key.as_slice()).ok()?;
        cipher.decrypt(&Nonce::from([0; 12]), self.wrapped.as_slice()).ok().map(Zeroizing::new)
    }

    fn is_whole(&self, file_key: &[u8]) -> bool {
        let key = hmac::Key::new(hmac::HMAC_SHA256, derived(file_key, &[], b"header").as_slice());
        hmac::verify(&key, self.covered, &self.mac).is_ok()
    }
}

/// Base64 in its one right spelling, and exactly as long as it has to be.
fn bytes<const N: usize>(text: &str) -> Option<[u8; N]> {
    B64.decode(text).ok()?.try_into().ok()
}

fn derived(file_key: &[u8], salt: &[u8], label: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
        .extract(file_key)
        .expand(&[label], hkdf::HKDF_SHA256)
        .and_then(|okm| okm.fill(out.as_mut_slice()))
        .expect("32 bytes of a 32-byte hash");
    out
}

/// Pieces of 64 KB, each with its number and whether it is the last: none can be left out, moved or cut off.
fn contents(file_key: &[u8], payload: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (salt, mut rest) = payload.split_at_checked(16)?;
    let cipher = ChaCha20Poly1305::new_from_slice(derived(file_key, salt, b"payload").as_slice()).ok()?;
    let mut out = Zeroizing::new(Vec::with_capacity(rest.len()));
    for number in 0u64.. {
        let (piece, after) = rest.split_at(rest.len().min(CHUNK + TAG));
        let last = after.is_empty();
        let mut nonce = [0; 12];
        nonce[3..11].copy_from_slice(&number.to_be_bytes());
        nonce[11] = last.into();
        let plain = Zeroizing::new(cipher.decrypt(&Nonce::from(nonce), piece).ok()?);
        if plain.is_empty() && number > 0 {
            return None;
        }
        out.extend_from_slice(&plain);
        if last {
            return Some(out);
        }
        rest = after;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::io::Read;

    /// age's own test files (C2SP/CCTV, tests/age/README.md): lines that say what has to happen, an empty line, the file.
    fn official() -> Vec<(String, BTreeMap<String, String>, Vec<u8>)> {
        let all = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/age")).unwrap();
        let mut out = Vec::new();
        for f in all.map(|f| f.unwrap().path()).filter(|p| p.extension().is_none()) {
            let raw = std::fs::read(&f).unwrap();
            let cut = raw.windows(2).position(|w| w == b"\n\n").unwrap();
            let says = String::from_utf8(raw[..cut].to_vec()).unwrap();
            let says: BTreeMap<String, String> =
                says.lines().filter_map(|l| l.split_once(": ")).map(|(a, b)| (a.into(), b.into())).collect();
            let mut file = raw[cut + 2..].to_vec();
            if says.contains_key("compressed") {
                let mut whole = Vec::new();
                flate2::read::ZlibDecoder::new(file.as_slice()).read_to_end(&mut whole).unwrap();
                file = whole;
            }
            out.push((f.file_name().unwrap().to_string_lossy().into(), says, file));
        }
        out
    }

    fn sha(b: &[u8]) -> String {
        crate::crypto::hex(&crate::crypto::sha256(b))
    }

    #[test]
    fn ages_own_test_files_open_or_dont_as_they_should() {
        let (mut opened, mut refused) = (0, 0);
        for (name, says, file) in official() {
            // Those without a password are about the pieces: their key is given, and the header is another kind's.
            let got = match says.get("passphrase") {
                Some(p) => open(&file, p).ok(),
                None => {
                    let end = file.windows(4).position(|w| w == b"\n---").unwrap();
                    let start = end + 1 + file[end + 1..].iter().position(|b| *b == b'\n').unwrap() + 1;
                    let key: Vec<u8> = (0..32)
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&says["file key"][i..i + 2], 16).unwrap())
                        .collect();
                    contents(&key, &file[start..])
                }
            };
            if says["expect"] == "success" {
                assert_eq!(sha(&got.unwrap_or_else(|| panic!("{name} has to open"))), says["payload"], "{name}");
                opened += 1;
            } else {
                assert!(got.is_none(), "{name} must not open: {}", says["expect"]);
                refused += 1;
            }
        }
        assert!(opened >= 5 && refused >= 30, "{opened} opened, {refused} refused");
    }

    #[test]
    fn the_reason_is_said() {
        let file = official().into_iter().find(|(n, ..)| n == "scrypt").unwrap().2;
        assert!(open(&file, "password").is_ok());
        assert!(open(&file, "Password").unwrap_err().contains("isn't its password"));
        // Any one letter of the header, and of what follows it, changed: it never opens. Where the letter is still one of
        // base64's, in the header's last line, only that line's own check can notice.
        let end = file.windows(4).position(|w| w == b"\n---").unwrap() + 1;
        let mut noticed = 0;
        for i in (0..end + 60).chain([file.len() - 1]) {
            let mut other = file.clone();
            other[i] ^= 1;
            let e = open(&other, "password").expect_err("changed");
            noticed += usize::from((end + 4..end + 47).contains(&i) && e.contains("somebody changed"));
        }
        assert!(noticed > 20, "{noticed}");
        assert!(open(b"company = \"x\"", "x").unwrap_err().contains("not an age file"));
        assert!(!is_locked(b"company = \"x\"") && is_locked(&file));
    }
}
