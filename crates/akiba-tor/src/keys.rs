//! Onion service identities, addresses, client authorization keys and stream
//! isolation tokens. Secrets are never `Clone` and never shown by `Debug`.

use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use safelog::DisplayRedacted;
use tor_hscrypto::pk::{HsId, HsIdKey, HsIdKeypair};
use tor_llcrypto::pk::{curve25519, ed25519};
use zeroize::Zeroizing;

const SUFFIX: &str = ".onion";
/// 56 base32 characters and the suffix.
const ADDRESS_LEN: usize = 56 + SUFFIX.len();
/// Characters shown by `Debug`, as arti redacts an address: 3 base32
/// characters (7 bits of the key, the rest is the version) and the suffix.
const SHOWN_TAIL: usize = 3 + SUFFIX.len();

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AddressError {
    #[error("not a valid onion address or client key")]
    Invalid,
}

fn random_32() -> Zeroizing<[u8; 32]> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    // As for the profile identity: without system randomness nothing can be done.
    #[allow(clippy::expect_used)]
    getrandom::fill(&mut *bytes).expect("system randomness unavailable");
    bytes
}

/// The key of an onion service: an Ed25519 seed.
pub struct OnionIdentity {
    seed: Zeroizing<[u8; 32]>,
}

impl OnionIdentity {
    pub fn from_seed(seed: &[u8; 32]) -> OnionIdentity {
        OnionIdentity {
            seed: Zeroizing::new(*seed),
        }
    }

    pub fn generate() -> OnionIdentity {
        OnionIdentity { seed: random_32() }
    }

    pub fn seed(&self) -> Zeroizing<[u8; 32]> {
        self.seed.clone()
    }

    /// The keypair arti launches the service with.
    #[allow(dead_code)]
    pub(crate) fn keypair(&self) -> HsIdKeypair {
        HsIdKeypair::from(ed25519::ExpandedKeypair::from(
            &ed25519::Keypair::from_bytes(&self.seed),
        ))
    }

    pub fn address(&self) -> OnionAddress {
        OnionAddress(
            ed25519::Keypair::from_bytes(&self.seed)
                .verifying_key()
                .to_bytes(),
        )
    }
}

impl fmt::Debug for OnionIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OnionIdentity({:?})", self.address())
    }
}

/// A v3 onion address: an Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct OnionAddress([u8; 32]);

impl OnionAddress {
    /// The canonical form only: `<56 lowercase base32 characters>.onion`.
    pub fn parse(s: &str) -> Result<OnionAddress, AddressError> {
        let canonical = s.len() == ADDRESS_LEN
            && s.ends_with(SUFFIX)
            && s[..ADDRESS_LEN - SUFFIX.len()]
                .bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b));
        if !canonical {
            return Err(AddressError::Invalid);
        }
        let id = HsId::from_str(s).map_err(|_| AddressError::Invalid)?;
        let key = HsIdKey::try_from(id).map_err(|_| AddressError::Invalid)?;
        OnionAddress::from_bytes(&key.to_bytes())
    }

    /// Refuses bytes that are not an Ed25519 point.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<OnionAddress, AddressError> {
        ed25519::PublicKey::from_bytes(bytes).map_err(|_| AddressError::Invalid)?;
        Ok(OnionAddress(*bytes))
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    pub(crate) fn hs_id(&self) -> HsId {
        HsId::from(self.0)
    }
}

impl fmt::Display for OnionAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.hs_id().display_unredacted())
    }
}

impl fmt::Debug for OnionAddress {
    /// Only the end of the address, as arti logs it: a contact's address is
    /// part of the social graph, and the start can be a chosen (vanity) prefix.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let full = self.to_string();
        let tail = full
            .get(full.len().saturating_sub(SHOWN_TAIL)..)
            .unwrap_or("");
        write!(f, "OnionAddress([…]{tail})")
    }
}

/// The x25519 secret a client uses to reach a restricted onion service.
/// Boxed: moving it (in a growing list of contacts) leaves no copy behind.
pub struct ClientAuthSecret(Box<curve25519::StaticSecret>);

impl ClientAuthSecret {
    pub fn generate() -> ClientAuthSecret {
        ClientAuthSecret::from_bytes(&random_32())
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> ClientAuthSecret {
        ClientAuthSecret(Box::new(curve25519::StaticSecret::from(*bytes)))
    }

    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }

    pub fn public(&self) -> ClientAuthPublic {
        ClientAuthPublic(curve25519::PublicKey::from(&*self.0).to_bytes())
    }

    #[allow(dead_code)]
    pub(crate) fn secret(&self) -> &curve25519::StaticSecret {
        &self.0
    }
}

impl fmt::Debug for ClientAuthSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientAuthSecret(..)")
    }
}

/// The public part of a client authorization key, as an onion service lists it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientAuthPublic([u8; 32]);

impl ClientAuthPublic {
    /// A key received from someone else. Refuses low-order points: an exchange
    /// with one gives a result anyone can compute. Refuses a set top bit, which
    /// X25519 ignores: it would be a second way to write the same key.
    pub fn from_untrusted(bytes: &[u8; 32]) -> Result<ClientAuthPublic, AddressError> {
        if bytes[31] & 0x80 != 0 {
            return Err(AddressError::Invalid);
        }
        let shared = curve25519::StaticSecret::from([1; 32])
            .diffie_hellman(&curve25519::PublicKey::from(*bytes));
        if !shared.was_contributory() {
            return Err(AddressError::Invalid);
        }
        Ok(ClientAuthPublic(*bytes))
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> ClientAuthPublic {
        ClientAuthPublic(*bytes)
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }
}

impl fmt::Debug for ClientAuthPublic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientAuthPublic(..)")
    }
}

/// A stream isolation group: two connections with different tokens never
/// share a circuit. Never the same twice in a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IsolationToken(u64);

static NEXT_TOKEN: AtomicU64 = AtomicU64::new(1);

impl IsolationToken {
    pub fn fresh() -> IsolationToken {
        IsolationToken(NEXT_TOKEN.fetch_add(1, Ordering::Relaxed))
    }
}
