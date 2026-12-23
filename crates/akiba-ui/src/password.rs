//! How strong a new password looks, in words.

use std::collections::HashSet;

use akiba_store::profile::{MIN_PASSWORD_CHARS, password_chars};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strength {
    /// Refused by the profile.
    TooShort,
    Weak,
    Fair,
    Strong,
}

/// Weak below, for Argon2id with the profile's costs.
const FAIR_BITS: f64 = 50.0;
const STRONG_BITS: f64 = 80.0;

impl Strength {
    /// A rough estimate: length and variety, less what repeats or follows ("aaa",
    /// "123"). It knows no dictionary: a common sentence looks better than it is.
    pub fn of(password: &str) -> Strength {
        if password_chars(password) < MIN_PASSWORD_CHARS {
            return Strength::TooShort;
        }
        let mut distinct = HashSet::new();
        let mut counted = 0;
        let mut last = None::<char>;
        for c in password.chars() {
            distinct.insert(c);
            if last.is_none_or(|l| u32::from(l).abs_diff(u32::from(c)) > 1) {
                counted += 1;
            }
            last = Some(c);
        }
        /// Whether a character is of a kind, and how many there are.
        type Kind = (fn(&char) -> bool, u32);
        let kinds: [Kind; 5] = [
            (char::is_ascii_lowercase, 26),
            (char::is_ascii_uppercase, 26),
            (char::is_ascii_digit, 10),
            (|c| c.is_ascii() && !c.is_ascii_alphanumeric(), 33),
            (|c| !c.is_ascii(), 100),
        ];
        let choices: u32 = kinds
            .iter()
            .filter(|(is, _)| password.chars().any(|c| is(&c)))
            .map(|(_, count)| count)
            .sum();
        let bits = counted.min(2 * distinct.len()) as f64 * f64::from(choices).log2();
        match bits {
            b if b < FAIR_BITS => Strength::Weak,
            b if b < STRONG_BITS => Strength::Fair,
            _ => Strength::Strong,
        }
    }

    pub fn text(self) -> &'static str {
        match self {
            Strength::TooShort => "weak (8 characters at least)",
            Strength::Weak => "weak",
            Strength::Fair => "fair",
            Strength::Strong => "strong",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_counts_after_nfc() {
        // Eight letters with their accents apart: 16 characters typed, 8 counted.
        assert_ne!(Strength::of(&"e\u{301}".repeat(8)), Strength::TooShort);
        assert_eq!(Strength::of(&"e\u{301}".repeat(7)), Strength::TooShort);
        assert_eq!(Strength::of(""), Strength::TooShort);
        assert!(
            Strength::TooShort
                .text()
                .contains(&MIN_PASSWORD_CHARS.to_string())
        );
    }

    #[test]
    fn repeats_and_sequences_are_weak() {
        for weak in [
            "aaaaaaaaaaaaaaaaaaaa",
            "123456789012345",
            "abcdefghijkl",
            "ahahahahahahahah",
            "password1",
        ] {
            assert_eq!(Strength::of(weak), Strength::Weak, "{weak}");
        }
        assert_eq!(Strength::of("Tr0ub4dor&3"), Strength::Fair);
        assert_eq!(
            Strength::of("correct horse battery staple"),
            Strength::Strong
        );
    }
}
