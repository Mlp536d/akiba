//! The six-word contact passphrase, the keys both sides derive from it, and the
//! code they compare. The words are read aloud or written down by people, so
//! they never appear in an error, a log or a `Debug`.

use std::fmt::{self, Write as _};
use std::sync::LazyLock;
use std::time::Duration;

use akiba_store::kdf::{KdfError, KdfParams, argon2id_32};
use akiba_tor::{ClientAuthSecret, OnionIdentity};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

const WORDS_PER_PHRASE: usize = 6;
const LIST_LEN: u16 = 7_776;
/// Largest multiple of `LIST_LEN` that fits in a `u16`: a draw below it is
/// uniform modulo `LIST_LEN`.
const DRAW_LIMIT: u16 = 8 * LIST_LEN;
/// Six words of at most 9 letters and five spaces.
const MAX_PHRASE_LEN: usize = 6 * 9 + 5;

const SALT_LABEL: &[u8] = b"akiba/phrase/v1/salt";
const ONION_INFO: &[u8] = b"akiba/phrase/v1/onion";
const CLIENT_AUTH_INFO: &[u8] = b"akiba/phrase/v1/client-auth";
const HANDSHAKE_INFO: &[u8] = b"akiba/phrase/v1/handshake";
const CODE_SALT: &[u8] = b"akiba/phrase/v1/code";

/// Cost of turning a phrase into keys: the same as a profile password.
pub const PHRASE_KDF: KdfParams = KdfParams::PROFILE_DEFAULT;
/// How long a phrase can be used.
pub const PHRASE_TTL: Duration = Duration::from_secs(60 * 60);

/// The EFF large word list, in file order (see `data/README.md`).
pub static WORDS: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
    include_str!("../data/eff_large_wordlist.txt")
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .map(|(_, word)| word)
        .collect()
});

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PhraseError {
    #[error("a phrase has 6 words, found {found}")]
    WordCount { found: usize },
    /// Position from 1 to 6; the word itself is never reported.
    #[error("word {position} is not in the list")]
    UnknownWord { position: usize },
}

/// Six words, as their positions in [`WORDS`]. Wiped on drop.
pub struct Phrase(Zeroizing<[u16; WORDS_PER_PHRASE]>);

impl Phrase {
    /// Six independent uniform draws: about 77 bits.
    pub fn generate() -> Phrase {
        let mut words = Zeroizing::new([0u16; WORDS_PER_PHRASE]);
        for word in words.iter_mut() {
            *word = random_index();
        }
        Phrase(words)
    }

    /// Any case, any white space between words. Hyphens belong to words
    /// ("yo-yo") and do not separate them.
    pub fn parse(text: &str) -> Result<Phrase, PhraseError> {
        let found = text.split_whitespace().count();
        if found != WORDS_PER_PHRASE {
            return Err(PhraseError::WordCount { found });
        }
        let mut words = Zeroizing::new([0u16; WORDS_PER_PHRASE]);
        for (i, (slot, typed)) in words.iter_mut().zip(text.split_whitespace()).enumerate() {
            *slot = (0u16..)
                .zip(WORDS.iter())
                .find(|(_, word)| word.eq_ignore_ascii_case(typed))
                .map(|(index, _)| index)
                .ok_or(PhraseError::UnknownWord { position: i + 1 })?;
        }
        Ok(Phrase(words))
    }

    /// The words in lowercase, one space between them.
    fn canonical(&self) -> Zeroizing<String> {
        // Full capacity at once: growing would leave unwiped copies behind.
        let mut text = Zeroizing::new(String::with_capacity(MAX_PHRASE_LEN));
        // Writing to a String cannot fail.
        let _ = write!(text, "{self}");
        text
    }
}

fn random_index() -> u16 {
    let mut bytes = [0u8; 2];
    loop {
        // As for every key: without system randomness nothing can be done.
        #[allow(clippy::expect_used)]
        getrandom::fill(&mut bytes).expect("system randomness unavailable");
        let mut draw = u16::from_be_bytes(bytes);
        bytes.zeroize();
        if draw < DRAW_LIMIT {
            let index = draw % LIST_LEN;
            draw.zeroize();
            return index;
        }
    }
}

impl fmt::Display for Phrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, &index) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_char(' ')?;
            }
            f.write_str(WORDS.get(usize::from(index)).ok_or(fmt::Error)?)?;
        }
        Ok(())
    }
}

impl fmt::Debug for Phrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Phrase(..)")
    }
}

/// Everything both sides derive from a phrase. Wiped on drop.
pub struct PhraseKeys {
    onion_seed: Zeroizing<[u8; 32]>,
    client_auth: Zeroizing<[u8; 32]>,
    handshake: Zeroizing<[u8; 32]>,
}

impl PhraseKeys {
    /// Slow on purpose ([`PHRASE_KDF`]): not on the interface thread.
    pub fn derive(phrase: &Phrase) -> Result<PhraseKeys, KdfError> {
        PhraseKeys::derive_with(phrase, &PHRASE_KDF)
    }

    /// For tests: any other cost gives keys the other side will not find.
    pub fn derive_with(phrase: &Phrase, params: &KdfParams) -> Result<PhraseKeys, KdfError> {
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&Sha256::digest(SALT_LABEL)[..16]);
        let seed = argon2id_32(phrase.canonical().as_bytes(), &salt, params)?;
        let hkdf = Hkdf::<Sha256>::new(None, &*seed);
        Ok(PhraseKeys {
            onion_seed: expand(&hkdf, ONION_INFO),
            client_auth: expand(&hkdf, CLIENT_AUTH_INFO),
            handshake: expand(&hkdf, HANDSHAKE_INFO),
        })
    }

    /// The temporary onion service where both sides meet.
    pub fn onion(&self) -> OnionIdentity {
        OnionIdentity::from_seed(&self.onion_seed)
    }

    /// The client key without which that service does not answer.
    pub fn client_auth(&self) -> ClientAuthSecret {
        ClientAuthSecret::from_bytes(&self.client_auth)
    }

    pub fn handshake_key(&self) -> &[u8; 32] {
        &self.handshake
    }
}

fn expand<const N: usize>(hkdf: &Hkdf<Sha256>, info: &[u8]) -> Zeroizing<[u8; N]> {
    let mut out = Zeroizing::new([0u8; N]);
    // HKDF-SHA256 gives up to 255 * 32 bytes; this module asks for 32 at most.
    #[allow(clippy::expect_used)]
    hkdf.expand(info, &mut *out)
        .expect("valid HKDF output length");
    out
}

impl fmt::Debug for PhraseKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PhraseKeys(..)")
    }
}

/// Eight digits both people compare, out of band, to rule out an interception.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VerificationCode(pub u32);

impl VerificationCode {
    pub fn derive(handshake_key: &[u8; 32], transcript: &[u8; 32]) -> VerificationCode {
        let hkdf = Hkdf::<Sha256>::new(Some(CODE_SALT), handshake_key);
        let n = u64::from_be_bytes(*expand::<8>(&hkdf, transcript));
        // Below 10^8, so it fits in a u32.
        VerificationCode((n % 100_000_000) as u32)
    }
}

impl fmt::Display for VerificationCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04} · {:04}", self.0 / 10_000, self.0 % 10_000)
    }
}

impl fmt::Debug for VerificationCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerificationCode(..)")
    }
}
