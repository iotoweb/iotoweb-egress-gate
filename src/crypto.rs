//! Keys, sealed values and signed statements. Nothing here is our own invention: XChaCha20-Poly1305 and the sealed box
//! are RustCrypto's (`chacha20poly1305` was audited by NCC Group, `crypto_box` by Cure53), the rest is AWS-LC.

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use aws_lc_rs::{digest, hkdf, hmac, rand};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

pub type Result<T> = std::result::Result<T, String>;

/// What a sealed value starts with: the format's version, so a later one can live in the same table.
const MARK: &str = "iow1.";
/// Values are padded to a multiple of this, so a sealed name doesn't tell its length.
const BLOCK: usize = 32;
/// The longest value one field can hold. One record must not be a way to carry a whole table.
pub const MAX_VALUE: usize = 64 * 1024;

pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    rand::fill(&mut out).expect("the system gives random bytes");
    out
}

/// Each part with its length first, so ("ab","c") and ("a","bc") never read the same.
fn joined(parts: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        out.extend_from_slice(&(p.len() as u32).to_be_bytes());
        out.extend_from_slice(p.as_bytes());
    }
    out
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    digest::digest(&digest::SHA256, bytes).as_ref().try_into().expect("32 bytes")
}

/// The name of a record in the counters.
pub fn record_id(table: &str, record: &str) -> u128 {
    u128::from_be_bytes(sha256(&joined(&[table, record]))[..16].try_into().expect("16 bytes"))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The gate's keys, all made from one secret of 32 random bytes that never leaves the gate's computer.
pub struct GateKeys {
    data: Zeroizing<[u8; 32]>,
    journal: XChaCha20Poly1305,
    rules: crypto_box::SecretKey,
}

impl GateKeys {
    pub fn from_secret(secret: &[u8; 32]) -> Self {
        let root = hkdf::Salt::new(hkdf::HKDF_SHA256, b"iotoweb egress gate").extract(secret);
        let derive = |label: &[u8]| -> Zeroizing<[u8; 32]> {
            let mut out = Zeroizing::new([0u8; 32]);
            root.expand(&[label], hkdf::HKDF_SHA256)
                .and_then(|okm| okm.fill(out.as_mut_slice()))
                .expect("32 bytes of a 32-byte hash");
            out
        };
        GateKeys {
            data: derive(b"data"),
            journal: XChaCha20Poly1305::new_from_slice(derive(b"journal").as_slice()).expect("32 bytes"),
            rules: crypto_box::SecretKey::from_bytes(*derive(b"rules")),
        }
    }

    /// The public half the owner encrypts the rules to. It is no secret.
    pub fn public(&self) -> String {
        format!("gate:{}", B64.encode(self.rules.public_key().as_bytes()))
    }

    /// Every table and field has a key of its own.
    fn field_key(&self, table: &str, field: &str) -> XChaCha20Poly1305 {
        let key = hmac::Key::new(hmac::HMAC_SHA256, self.data.as_slice());
        let tag = hmac::sign(&key, &joined(&[table, field]));
        XChaCha20Poly1305::new_from_slice(tag.as_ref()).expect("32 bytes")
    }

    /// Encrypts one value. The table, the record and the field are bound into it: moved to another place, it won't open.
    pub fn seal(&self, table: &str, record: &str, field: &str, value: &str) -> Result<String> {
        if value.len() > MAX_VALUE {
            return Err(format!("{table}.{field}: a value may have {MAX_VALUE} bytes at most"));
        }
        let mut plain = Zeroizing::new(value.as_bytes().to_vec());
        plain.push(0x80);
        while !plain.len().is_multiple_of(BLOCK) {
            plain.push(0);
        }
        let nonce: [u8; 24] = random();
        let aad = joined(&[MARK, table, record, field]);
        let sealed = self
            .field_key(table, field)
            .encrypt(&XNonce::from(nonce), Payload { msg: &plain, aad: &aad })
            .map_err(|_| "could not encrypt".to_string())?;
        Ok(format!("{MARK}{}", B64.encode([nonce.as_slice(), &sealed].concat())))
    }

    /// Opens a value only as what it was sealed as. `None` for anything else, with no word on why.
    pub fn open(&self, table: &str, record: &str, field: &str, sealed: &str) -> Option<Zeroizing<String>> {
        let raw = B64.decode(sealed.strip_prefix(MARK)?).ok()?;
        let (nonce, body) = raw.split_at_checked(24)?;
        let aad = joined(&[MARK, table, record, field]);
        let nonce: [u8; 24] = nonce.try_into().ok()?;
        let mut plain = Zeroizing::new(
            self.field_key(table, field).decrypt(&XNonce::from(nonce), Payload { msg: body, aad: &aad }).ok()?,
        );
        let end = plain.iter().rposition(|b| *b != 0)?;
        if plain[end] != 0x80 {
            return None;
        }
        plain.truncate(end);
        std::str::from_utf8(&plain).ok().map(|s| Zeroizing::new(s.to_string()))
    }

    /// One line of the journal, bound to the line before it. Gives the line and its tag, for the next one.
    pub fn seal_line(&self, before: &[u8; 16], text: &[u8]) -> (String, [u8; 16]) {
        let nonce: [u8; 24] = random();
        let sealed = self
            .journal
            .encrypt(&XNonce::from(nonce), Payload { msg: text, aad: before })
            .expect("a line can be sealed");
        let tag = sealed[sealed.len() - 16..].try_into().expect("16 bytes");
        (B64.encode([nonce.as_slice(), &sealed].concat()), tag)
    }

    pub fn open_line(&self, before: &[u8; 16], line: &str) -> Option<(Vec<u8>, [u8; 16])> {
        let raw = B64.decode(line).ok()?;
        let (nonce, body) = raw.split_at_checked(24)?;
        let nonce: [u8; 24] = nonce.try_into().ok()?;
        let plain = self.journal.decrypt(&XNonce::from(nonce), Payload { msg: body, aad: before }).ok()?;
        Some((plain, body[body.len() - 16..].try_into().ok()?))
    }

    pub fn open_rules(&self, sealed: &str) -> Option<Vec<u8>> {
        self.rules.unseal(&B64.decode(sealed.trim()).ok()?).ok()
    }
}

/// Encrypts to a gate, so only that gate can read it. The owner's computer does this; the file can then lie anywhere.
pub fn seal_to_gate(gate_public: &str, text: &[u8]) -> Result<String> {
    struct System;
    impl crypto_box::aead::rand_core::RngCore for System {
        fn next_u32(&mut self) -> u32 {
            u32::from_le_bytes(random())
        }
        fn next_u64(&mut self) -> u64 {
            u64::from_le_bytes(random())
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            rand::fill(dest).expect("the system gives random bytes");
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), crypto_box::aead::rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl crypto_box::aead::rand_core::CryptoRng for System {}
    let raw = gate_public.strip_prefix("gate:").and_then(|k| B64.decode(k).ok()).unwrap_or_default();
    let key =
        crypto_box::PublicKey::from_slice(&raw).map_err(|_| "that isn't a gate's public key (gate:…)".to_string())?;
    Ok(B64.encode(key.seal(&mut System, text).map_err(|_| "could not encrypt the rules".to_string())?))
}

/// A short name for a gate, in every statement meant for it: one made for another gate is worth nothing here.
pub fn gate_name(gate_public: &str) -> String {
    hex(&sha256(gate_public.as_bytes())[..8])
}

/// A person's or the owner's own key (Ed25519). It stays on their device.
pub struct OwnKey {
    pem: Zeroizing<String>,
    public: String,
}

impl OwnKey {
    pub fn new() -> Self {
        let doc = Ed25519KeyPair::generate_pkcs8v1(&rand::SystemRandom::new()).expect("a new key");
        let body = base64::engine::general_purpose::STANDARD.encode(doc.as_ref());
        Self::from_pem(&format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n"))
            .expect("our own key")
    }

    pub fn from_pem(pem: &str) -> Result<Self> {
        let bad = || "not a key made by `egress-gate key`".to_string();
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let der = Zeroizing::new(base64::engine::general_purpose::STANDARD.decode(body.trim()).map_err(|_| bad())?);
        let pair = Ed25519KeyPair::from_pkcs8(&der).map_err(|_| bad())?;
        let public = format!("ed25519:{}", B64.encode(pair.public_key().as_ref()));
        Ok(OwnKey { pem: Zeroizing::new(pem.to_string()), public })
    }

    pub fn pem(&self) -> &str {
        &self.pem
    }

    pub fn public(&self) -> &str {
        &self.public
    }

    pub fn sign<T: Serialize>(&self, claims: &T) -> Result<String> {
        let key = EncodingKey::from_ed_pem(self.pem.as_bytes()).map_err(|e| e.to_string())?;
        jsonwebtoken::encode(&Header::new(Algorithm::EdDSA), claims, &key).map_err(|e| e.to_string())
    }
}

impl Default for OwnKey {
    fn default() -> Self {
        Self::new()
    }
}

/// The keys a company's sign-in publishes. Those we can't use are left out; `None` if it isn't such a list at all.
pub fn read_key_set(text: &str) -> Option<Vec<PublicKey>> {
    use jsonwebtoken::jwk::{AlgorithmParameters as A, EllipticCurve};
    #[derive(serde::Deserialize)]
    struct Set {
        keys: Vec<serde_json::Value>,
    }
    let set: Set = serde_json::from_str(text).ok()?;
    let read = |v: serde_json::Value| {
        let k: jsonwebtoken::jwk::Jwk = serde_json::from_value(v).ok()?;
        let how = match &k.algorithm {
            A::RSA(_) => Algorithm::RS256,
            A::EllipticCurve(p) if p.curve == EllipticCurve::P256 => Algorithm::ES256,
            A::OctetKeyPair(p) if p.curve == EllipticCurve::Ed25519 => Algorithm::EdDSA,
            // A shared secret in a public list would be everybody's.
            _ => return None,
        };
        Some(PublicKey { key: DecodingKey::from_jwk(&k).ok()?, how })
    };
    Some(set.keys.into_iter().filter_map(read).collect())
}

/// A public key as written in the rules, with the ONE way of signing it is used for. The way never comes from the
/// statement being checked: letting a token say how it wants to be checked is the oldest hole in them.
#[derive(Clone)]
pub struct PublicKey {
    key: DecodingKey,
    how: Algorithm,
}

impl PublicKey {
    /// `ed25519:…` as `egress-gate key` prints it, or a PEM public key: Ed25519, P-256 (what browsers make) or RSA.
    pub fn read(text: &str) -> Result<Self> {
        let text = text.trim();
        if let Some(x) = text.strip_prefix("ed25519:") {
            if B64.decode(x).map(|k| k.len()) != Ok(32) {
                return Err("an ed25519: key has 32 bytes".into());
            }
            let key = DecodingKey::from_ed_components(x).map_err(|e| e.to_string())?;
            return Ok(PublicKey { key, how: Algorithm::EdDSA });
        }
        if text.contains("PRIVATE KEY") {
            return Err("that is a PRIVATE key. Only the public half belongs in the rules".into());
        }
        let pem = text.as_bytes();
        DecodingKey::from_ed_pem(pem)
            .map(|key| PublicKey { key, how: Algorithm::EdDSA })
            .or_else(|_| DecodingKey::from_ec_pem(pem).map(|key| PublicKey { key, how: Algorithm::ES256 }))
            .or_else(|_| DecodingKey::from_rsa_pem(pem).map(|key| PublicKey { key, how: Algorithm::RS256 }))
            .map_err(|_| "not a public key we can use (ed25519:…, or a PEM of Ed25519, P-256 or RSA)".to_string())
    }

    /// The statement's content, if this key signed it. Time, issuer and audience are for the caller to check.
    pub fn check<T: DeserializeOwned + Clone>(&self, signed: &str) -> Option<T> {
        let mut v = Validation::new(self.how);
        v.validate_exp = false;
        v.validate_aud = false;
        v.required_spec_claims.clear();
        jsonwebtoken::decode::<T>(signed, &self.key, &v).ok().map(|d| d.claims)
    }
}

/// What a statement says, before anybody checked who signed it. Only to find out whose key to check it with.
pub fn unchecked<T: DeserializeOwned>(signed: &str) -> Option<T> {
    serde_json::from_slice(&B64.decode(signed.split('.').nth(1)?).ok()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> GateKeys {
        GateKeys::from_secret(&[7; 32])
    }

    #[test]
    fn a_value_opens_only_as_what_it_was_sealed_as() {
        let k = keys();
        for value in ["", "Ada", "4111 1111 1111 1111", "ends in a mark \u{80}", &"ä".repeat(900)] {
            let s = k.seal("customers", "42", "card", value).unwrap();
            assert_eq!(k.open("customers", "42", "card", &s).unwrap().as_str(), value);
            assert!(k.open("customers", "42", "name", &s).is_none(), "another field");
            assert!(k.open("customers", "43", "card", &s).is_none(), "another record");
            assert!(k.open("tickets", "42", "card", &s).is_none(), "another table");
            assert!(GateKeys::from_secret(&[8; 32]).open("customers", "42", "card", &s).is_none(), "another gate");
        }
    }

    #[test]
    fn a_changed_value_does_not_open() {
        let k = keys();
        let s = k.seal("customers", "42", "card", "secret").unwrap();
        let raw = B64.decode(&s[5..]).unwrap();
        for i in 0..raw.len() {
            let mut other = raw.clone();
            other[i] ^= 1;
            assert!(k.open("customers", "42", "card", &format!("iow1.{}", B64.encode(other))).is_none());
        }
        for bad in ["", "iow1.", "iow1.AAAA", "secret", "iow2.AAAA"] {
            assert!(k.open("customers", "42", "card", bad).is_none());
        }
    }

    #[test]
    fn the_same_value_never_looks_the_same_and_hides_its_length() {
        let k = keys();
        let a = k.seal("customers", "1", "name", "Jo").unwrap();
        let b = k.seal("customers", "1", "name", "Jo").unwrap();
        let c = k.seal("customers", "1", "name", "Maximiliane Oberhuber").unwrap();
        assert_ne!(a, b);
        assert_eq!(a.len(), c.len());
    }

    #[test]
    fn rules_open_only_at_their_gate() {
        let k = keys();
        let s = seal_to_gate(&k.public(), b"the rules").unwrap();
        assert_eq!(k.open_rules(&s).unwrap(), b"the rules");
        assert!(GateKeys::from_secret(&[8; 32]).open_rules(&s).is_none());
        assert!(!s.contains("rules"));
    }

    #[test]
    fn a_statement_is_checked_with_the_keys_own_way_only() {
        let (a, b) = (OwnKey::new(), OwnKey::new());
        let signed = a.sign(&serde_json::json!({"sub": "mia"})).unwrap();
        let read = |k: &OwnKey, s: &str| PublicKey::read(k.public()).unwrap().check::<serde_json::Value>(s);
        assert_eq!(read(&a, &signed).unwrap()["sub"], "mia");
        assert!(read(&b, &signed).is_none());
        // "none", and an HMAC made with the public key as its secret: the two classic forgeries.
        let body = signed.split('.').nth(1).unwrap();
        let none = format!("{}.{body}.", B64.encode(r#"{"alg":"none","typ":"JWT"}"#));
        assert!(read(&a, &none).is_none());
        let raw = B64.decode(a.public().strip_prefix("ed25519:").unwrap()).unwrap();
        for secret in [raw.as_slice(), a.public().as_bytes()] {
            let forged = jsonwebtoken::encode(
                &Header::new(Algorithm::HS256),
                &serde_json::json!({"sub": "mia"}),
                &EncodingKey::from_secret(secret).unwrap(),
            );
            assert!(forged.is_err() || read(&a, &forged.unwrap()).is_none());
        }
    }
}
