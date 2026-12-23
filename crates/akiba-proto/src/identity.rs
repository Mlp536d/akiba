//! Long-term identity: Ed25519 keys, short fingerprint and nick rules.

use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use unicode_security::{GeneralSecurityProfile, MixedScript, confusable_detection::skeleton};
use zeroize::Zeroizing;

const FINGERPRINT_DOMAIN: &[u8] = b"akiba/fingerprint/v1";
const MAX_NICK_CHARS: usize = 24;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum IdentityError {
    #[error("invalid public key")]
    InvalidKey,
    #[error("weak (small order) public key")]
    WeakKey,
    #[error("bad signature")]
    BadSignature,
    #[error("not an MLS signature payload")]
    NotMlsPayload,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FingerprintError {
    #[error("fingerprint prefix must be 4 to 8 characters")]
    BadLength,
    #[error("fingerprint prefix must be hexadecimal")]
    NotHex,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum NickError {
    #[error("nick is empty")]
    Empty,
    #[error("nick is longer than 24 characters")]
    TooLong,
    #[error("forbidden character {0:?} in nick")]
    ForbiddenChar(char),
    /// An invisible or discouraged character, or letters of several alphabets.
    #[error("misleading nick")]
    Misleading,
}

/// Bytes covered by a signature: `[len(domain)] || domain || message`.
fn signed_bytes(domain: &[u8], message: &[u8]) -> Vec<u8> {
    assert!(
        domain.len() <= 255,
        "signature domain longer than 255 bytes"
    );
    let mut out = Vec::with_capacity(1 + domain.len() + message.len());
    out.push(domain.len() as u8);
    out.extend_from_slice(domain);
    out.extend_from_slice(message);
    out
}

/// Secret identity. Not `Clone`; the key is zeroized on drop.
pub struct Identity {
    key: SigningKey,
}

impl Identity {
    pub fn generate() -> Identity {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed).expect("system randomness unavailable");
        Identity::from_secret_bytes(&seed)
    }

    pub fn from_secret_bytes(bytes: &[u8; 32]) -> Identity {
        Identity {
            key: SigningKey::from_bytes(bytes),
        }
    }

    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.key.to_bytes())
    }

    pub fn public(&self) -> PublicIdentity {
        PublicIdentity {
            key: self.key.verifying_key(),
        }
    }

    pub fn sign(&self, domain: &[u8], message: &[u8]) -> [u8; 64] {
        self.key.sign(&signed_bytes(domain, message)).to_bytes()
    }

    /// Raw Ed25519 signature for MLS, only over an MLS `SignContent`: a label
    /// of 8 to 63 bytes (one-byte length) starting with `MLS 1.0 `. Akiba's own
    /// signatures start with `[len] || "akiba/"`, so the two domains never meet.
    pub fn sign_mls(&self, payload: &[u8]) -> Result<[u8; 64], IdentityError> {
        let label_len = *payload.first().ok_or(IdentityError::NotMlsPayload)?;
        if !(8..=63).contains(&label_len) || payload.get(1..9) != Some(MLS_LABEL_PREFIX) {
            return Err(IdentityError::NotMlsPayload);
        }
        Ok(self.key.sign(payload).to_bytes())
    }
}

/// Start of every MLS signature label (RFC 9420, `SignContent`).
const MLS_LABEL_PREFIX: &[u8] = b"MLS 1.0 ";

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Identity({})", self.public().fingerprint())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicIdentity {
    key: VerifyingKey,
}

impl PublicIdentity {
    pub fn to_bytes(&self) -> [u8; 32] {
        self.key.to_bytes()
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Result<PublicIdentity, IdentityError> {
        let key = VerifyingKey::from_bytes(bytes).map_err(|_| IdentityError::InvalidKey)?;
        if key.is_weak() {
            return Err(IdentityError::WeakKey);
        }
        Ok(PublicIdentity { key })
    }

    pub fn fingerprint(&self) -> Fingerprint {
        let mut h = Sha256::new();
        h.update(FINGERPRINT_DOMAIN);
        h.update(self.to_bytes());
        let digest = h.finalize();
        let mut out = [0u8; 4];
        out.copy_from_slice(&digest[..4]);
        Fingerprint(out)
    }

    pub fn verify(
        &self,
        domain: &[u8],
        message: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), IdentityError> {
        let sig = Signature::from_bytes(signature);
        self.key
            .verify_strict(&signed_bytes(domain, message), &sig)
            .map_err(|_| IdentityError::BadSignature)
    }
}

impl fmt::Debug for PublicIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicIdentity({})", self.fingerprint())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Fingerprint([u8; 4]);

impl Fingerprint {
    /// True if `prefix` (4 to 8 hex characters, any case) starts this fingerprint.
    pub fn matches_prefix(&self, prefix: &str) -> Result<bool, FingerprintError> {
        if !(4..=8).contains(&prefix.len()) {
            return Err(FingerprintError::BadLength);
        }
        if !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(FingerprintError::NotHex);
        }
        Ok(self.to_string().starts_with(&prefix.to_ascii_lowercase()))
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

/// Letters, digits, `_` and `-`, 1 to `max` characters.
fn saved_rules(s: &str, max: usize) -> Result<(), NickError> {
    if s.is_empty() {
        return Err(NickError::Empty);
    }
    if s.chars().count() > max {
        return Err(NickError::TooLong);
    }
    if let Some(c) = s
        .chars()
        .find(|c| !(c.is_alphanumeric() || *c == '_' || *c == '-'))
    {
        return Err(NickError::ForbiddenChar(c));
    }
    Ok(())
}

/// Rules of a new name (nick or room name): composed (NFC), then the rules of
/// plan 2, then refused if it could pass for another (UTS 39).
pub(crate) fn name_rules(s: &str, max: usize) -> Result<String, NickError> {
    let name: String = s.nfc().collect();
    saved_rules(&name, max)?;
    let allowed = name.chars().all(GeneralSecurityProfile::identifier_allowed);
    if !allowed || !name.as_str().is_single_script() {
        return Err(NickError::Misleading);
    }
    Ok(name)
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Nick(String);

impl Nick {
    /// A new nick, typed or received: composed (NFC), then refused if it could
    /// pass for another (UTS 39: an identifier character not allowed, such as
    /// an invisible letter, or letters of more than one alphabet).
    pub fn parse(s: &str) -> Result<Nick, NickError> {
        name_rules(s, MAX_NICK_CHARS).map(Nick)
    }

    /// The rules of plan 2, only to read back what the profile saved: a contact
    /// or a profile named then never becomes unreadable.
    pub fn from_saved(s: &str) -> Result<Nick, NickError> {
        saved_rules(s, MAX_NICK_CHARS)?;
        Ok(Nick(s.to_owned()))
    }

    /// Whether a person could take one nick for the other: same UTS 39
    /// skeleton, case ignored (`сор` in Cyrillic looks like `cop`, `Il` like `ll`).
    pub fn looks_like(&self, other: &Nick) -> bool {
        self.0.to_lowercase() == other.0.to_lowercase() || self.look() == other.look()
    }

    /// Skeleton, lower case, skeleton again: `M`, `m` and `rn` all meet.
    fn look(&self) -> String {
        let once: String = skeleton(&self.0).collect();
        skeleton(&once.to_lowercase()).collect()
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Nick {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl serde::Serialize for PublicIdentity {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde::Serialize::serialize(&self.to_bytes(), serializer)
    }
}

impl<'de> serde::Deserialize<'de> for PublicIdentity {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = <[u8; 32] as serde::Deserialize>::deserialize(deserializer)?;
        PublicIdentity::from_bytes(&bytes).map_err(serde::de::Error::custom)
    }
}

impl serde::Serialize for Nick {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

/// Same rules as [`Nick::parse`]: a received nick is no freer than a typed one.
impl<'de> serde::Deserialize<'de> for Nick {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <String as serde::Deserialize>::deserialize(deserializer)?;
        Nick::parse(&text).map_err(serde::de::Error::custom)
    }
}
