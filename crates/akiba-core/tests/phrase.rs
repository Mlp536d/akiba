use std::collections::HashSet;
use std::time::Duration;

use akiba_core::phrase::{
    PHRASE_KDF, PHRASE_TTL, Phrase, PhraseError, PhraseKeys, VerificationCode, WORDS,
};
use akiba_store::kdf::KdfParams;
use sha2::{Digest, Sha256};

const FAST: KdfParams = KdfParams {
    m_cost_kib: 64,
    t_cost: 1,
    p_cost: 1,
};

fn first_six() -> Phrase {
    Phrase::parse(&WORDS[..6].join(" ")).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn wordlist_has_7776_unique_lowercase_words() {
    assert_eq!(WORDS.len(), 7_776);
    assert_eq!(WORDS.iter().collect::<HashSet<_>>().len(), 7_776);
    assert!(WORDS.iter().all(|w| {
        (3..=9).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
    }));
    assert_eq!((WORDS[0], WORDS[7_775]), ("abacus", "zoom"));
}

#[test]
fn wordlist_file_matches_pinned_sha256() {
    let file = include_bytes!("../data/eff_large_wordlist.txt");
    assert_eq!(
        hex(&Sha256::digest(file)),
        "addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e"
    );
}

#[test]
fn generated_phrases_use_the_list() {
    let list: HashSet<&str> = WORDS.iter().copied().collect();
    let mut seen = HashSet::new();
    for _ in 0..10_000 {
        let phrase = Phrase::generate().to_string();
        let words: Vec<&str> = phrase.split(' ').collect();
        assert_eq!(words.len(), 6);
        assert!(words.iter().all(|w| list.contains(w)));
        assert!(seen.insert(phrase));
    }
}

#[test]
fn every_word_is_parsed_back() {
    for chunk in WORDS.chunks(6) {
        let text = chunk.join(" ");
        assert_eq!(Phrase::parse(&text).unwrap().to_string(), text);
    }
}

#[test]
fn parse_normalizes_case_and_whitespace() {
    let phrase = Phrase::parse("  Ozone\tVELCRO\n yo-yo  zoom\r\nAbacus T-Shirt ").unwrap();
    assert_eq!(phrase.to_string(), "ozone velcro yo-yo zoom abacus t-shirt");
}

#[test]
fn parse_reports_the_unknown_word_position() {
    let error = Phrase::parse("ozone velcro secretword zoom abacus notaword").unwrap_err();
    assert_eq!(error, PhraseError::UnknownWord { position: 3 });
    assert!(error.to_string().contains('3'));
    assert!(!format!("{error} {error:?}").contains("secretword"));
    // A hyphen does not separate words.
    assert_eq!(
        Phrase::parse("ozone-velcro zoom zoom zoom zoom zoom").unwrap_err(),
        PhraseError::UnknownWord { position: 1 }
    );
}

#[test]
fn parse_refuses_5_or_7_words() {
    for found in [0, 1, 5, 7] {
        assert_eq!(
            Phrase::parse(&vec!["zoom"; found].join(" ")).unwrap_err(),
            PhraseError::WordCount { found }
        );
    }
}

/// Everything after Argon2id was recomputed with an independent implementation
/// (Python). A change here breaks the exchange with older versions.
#[test]
fn derivation_vector_is_stable() {
    let keys = PhraseKeys::derive_with(&first_six(), &FAST).unwrap();
    let code = VerificationCode::derive(keys.handshake_key(), &[7; 32]);
    assert_eq!(
        hex(&*keys.client_auth().to_bytes()),
        "7bab86d466507a9a82219b0d752bf4d3e3c7d948ccbc774cccaa7d04eceea272"
    );
    assert_eq!(
        (keys.onion().address().to_string(), code.to_string()),
        (
            "ixr2umc7s27fcrel7j526mexwhcytjk7zpgkozdavrhtgljaesabszyd.onion".to_owned(),
            "0554 · 0754".to_owned()
        )
    );
}

#[test]
fn same_phrase_same_keys_other_phrase_other_keys() {
    let all = |phrase: &Phrase| {
        let keys = PhraseKeys::derive_with(phrase, &FAST).unwrap();
        [
            *keys.onion().seed(),
            *keys.client_auth().to_bytes(),
            *keys.handshake_key(),
        ]
    };
    let a = all(&first_six());
    assert_eq!(a, all(&first_six()));
    // The order of the words counts.
    let b = all(&Phrase::parse(
        &[WORDS[1], WORDS[0], WORDS[2], WORDS[3], WORDS[4], WORDS[5]].join(" "),
    )
    .unwrap());
    assert_eq!(a.iter().chain(&b).collect::<HashSet<_>>().len(), 6);
}

#[test]
fn phrase_kdf_is_the_profile_cost() {
    assert_eq!(PHRASE_KDF, KdfParams::PROFILE_DEFAULT);
    assert_eq!(PHRASE_TTL, Duration::from_secs(3_600));
    let phrase = first_six();
    let default = PhraseKeys::derive(&phrase).unwrap();
    let explicit = PhraseKeys::derive_with(&phrase, &PHRASE_KDF).unwrap();
    assert_eq!(default.handshake_key(), explicit.handshake_key());
}

#[test]
fn code_is_two_groups_of_four_digits() {
    assert_eq!(VerificationCode(48_210_736).to_string(), "4821 · 0736");
    assert_eq!(VerificationCode(7).to_string(), "0000 · 0007");
}

#[test]
fn code_depends_on_the_transcript() {
    let code = VerificationCode::derive(&[1; 32], &[2; 32]);
    assert_eq!(code, VerificationCode::derive(&[1; 32], &[2; 32]));
    assert_ne!(code, VerificationCode::derive(&[1; 32], &[3; 32]));
    assert_ne!(code, VerificationCode::derive(&[4; 32], &[2; 32]));
}

#[test]
fn debug_never_prints_words_or_keys() {
    let phrase = first_six();
    let keys = PhraseKeys::derive_with(&phrase, &FAST).unwrap();
    assert_eq!(format!("{phrase:?}"), "Phrase(..)");
    assert_eq!(format!("{keys:?}"), "PhraseKeys(..)");
    assert_eq!(
        format!("{:?}", VerificationCode(48_210_736)),
        "VerificationCode(..)"
    );
}
