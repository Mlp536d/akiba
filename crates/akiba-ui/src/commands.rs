//! What the person types where the messages are written: a message, or a command
//! that starts with `/`.

use std::fmt;

use akiba_core::rooms::RoomKind;
use akiba_proto::message::{Lifetime, MessageMode};

/// What `/eph` takes after it.
pub const LIFETIME_HINT: &str = "Use 1h, 4h, 8h, 12h or 24h";
/// For an option `/create` does not have.
pub const CREATE_HINT: &str = "Unknown option: use -private or -listed";

#[derive(Clone, PartialEq, Eq)]
pub enum ParsedInput {
    Text(String),
    /// `/me waves`
    Action(String),
    /// `/msg lina hi`; `to` can be `lina#a3f9`. Either is empty when it is missing.
    Msg {
        to: String,
        text: String,
    },
    Nick(String),
    /// `/eph 4h`, `/eph` alone for 12 h, or `/perm`.
    SetMode(MessageMode),
    /// Typed wrong: what to write instead.
    Wrong(&'static str),
    /// `/clear`: asks whether to erase the conversation.
    Clear,
    /// `/create #x` (public), `/create -listed #x`, `/create -private #x`.
    Create {
        kind: RoomKind,
        name: String,
    },
    /// The lobby.
    List,
    /// `/join #general a3f9`; `key` is the start of the owner's fingerprint, often empty.
    Join {
        name: String,
        key: String,
    },
    /// `/knock`, as `/join`, for a listed private room.
    Knock {
        name: String,
        key: String,
    },
    /// `/admit sam`, or `/admit sam a3f9` when two ask under that nickname.
    Admit {
        who: String,
        key: String,
    },
    Deny {
        who: String,
        key: String,
    },
    Ignore(String),
    Unignore(String),
    Part,
    /// `/invite sam`, or `/invite` alone for a passphrase.
    Invite(Option<String>),
    // Each with the nickname as typed, `sam` or `sam#a3f9`; empty when missing.
    Op(String),
    Deop(String),
    Kick(String),
    Ban(String),
    Unban(String),
    Owner(String),
    /// `/mute sam`: for 12 h.
    Mute(String),
    /// Empty: no topic any more.
    Topic(String),
    Unknown(String),
}

/// Without what the person writes.
impl fmt::Debug for ParsedInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParsedInput::Text(text) => write!(f, "Text({} bytes)", text.len()),
            ParsedInput::Action(text) => write!(f, "Action({} bytes)", text.len()),
            ParsedInput::Msg { text, .. } => write!(f, "Msg(.., {} bytes)", text.len()),
            ParsedInput::Nick(_) => f.write_str("Nick(..)"),
            ParsedInput::SetMode(mode) => write!(f, "SetMode({mode:?})"),
            ParsedInput::Wrong(hint) => write!(f, "Wrong({hint:?})"),
            ParsedInput::Clear => f.write_str("Clear"),
            ParsedInput::Create { kind, .. } => write!(f, "Create {{ kind: {kind:?}, .. }}"),
            ParsedInput::List => f.write_str("List"),
            ParsedInput::Join { .. } => f.write_str("Join(..)"),
            ParsedInput::Knock { .. } => f.write_str("Knock(..)"),
            ParsedInput::Admit { .. } => f.write_str("Admit(..)"),
            ParsedInput::Deny { .. } => f.write_str("Deny(..)"),
            ParsedInput::Ignore(_) => f.write_str("Ignore(..)"),
            ParsedInput::Unignore(_) => f.write_str("Unignore(..)"),
            ParsedInput::Part => f.write_str("Part"),
            ParsedInput::Invite(who) => {
                write!(f, "Invite({})", if who.is_some() { ".." } else { "" })
            }
            ParsedInput::Op(_) => f.write_str("Op(..)"),
            ParsedInput::Deop(_) => f.write_str("Deop(..)"),
            ParsedInput::Kick(_) => f.write_str("Kick(..)"),
            ParsedInput::Ban(_) => f.write_str("Ban(..)"),
            ParsedInput::Unban(_) => f.write_str("Unban(..)"),
            ParsedInput::Owner(_) => f.write_str("Owner(..)"),
            ParsedInput::Mute(_) => f.write_str("Mute(..)"),
            ParsedInput::Topic(_) => f.write_str("Topic(..)"),
            ParsedInput::Unknown(_) => f.write_str("Unknown(..)"),
        }
    }
}

/// Only a line that starts with `/` is a command: a space first makes it a message.
pub fn parse(input: &str) -> ParsedInput {
    if !input.starts_with('/') {
        return ParsedInput::Text(input.to_owned());
    }
    let (name, rest) = split_word(input);
    let rest = rest.to_owned();
    match name.to_ascii_lowercase().as_str() {
        "/me" => ParsedInput::Action(rest),
        "/msg" => {
            let (to, text) = split_word(&rest);
            ParsedInput::Msg {
                to: to.to_owned(),
                text: text.to_owned(),
            }
        }
        "/nick" => ParsedInput::Nick(rest),
        "/eph" if rest.is_empty() => ParsedInput::SetMode(MessageMode::default()),
        "/eph" => match Lifetime::parse(&rest.to_ascii_lowercase()) {
            Some(lifetime) => ParsedInput::SetMode(MessageMode::Ephemeral(lifetime)),
            None => ParsedInput::Wrong(LIFETIME_HINT),
        },
        "/perm" => ParsedInput::SetMode(MessageMode::Permanent),
        "/clear" => ParsedInput::Clear,
        "/create" => {
            let (flag, name) = split_word(&rest);
            let (kind, name) = match flag.to_ascii_lowercase().as_str() {
                "-private" => (RoomKind::Unlisted, name),
                "-listed" => (RoomKind::Listed, name),
                // A mistyped option would otherwise list a public room.
                _ if flag.starts_with('-') => return ParsedInput::Wrong(CREATE_HINT),
                _ => (RoomKind::Public, rest.as_str()),
            };
            let name = name.to_owned();
            ParsedInput::Create { kind, name }
        }
        "/list" => ParsedInput::List,
        "/join" => {
            let (name, key) = pair(&rest);
            ParsedInput::Join { name, key }
        }
        "/knock" => {
            let (name, key) = pair(&rest);
            ParsedInput::Knock { name, key }
        }
        "/admit" => {
            let (who, key) = pair(&rest);
            ParsedInput::Admit { who, key }
        }
        "/deny" => {
            let (who, key) = pair(&rest);
            ParsedInput::Deny { who, key }
        }
        "/ignore" => ParsedInput::Ignore(rest),
        "/unignore" => ParsedInput::Unignore(rest),
        "/part" => ParsedInput::Part,
        "/invite" => ParsedInput::Invite(Some(rest).filter(|who| !who.is_empty())),
        "/op" => ParsedInput::Op(rest),
        "/deop" => ParsedInput::Deop(rest),
        "/kick" => ParsedInput::Kick(rest),
        "/ban" => ParsedInput::Ban(rest),
        "/unban" => ParsedInput::Unban(rest),
        "/owner" => ParsedInput::Owner(rest),
        "/mute" => ParsedInput::Mute(rest),
        "/topic" => ParsedInput::Topic(rest),
        _ => ParsedInput::Unknown(name.to_owned()),
    }
}

/// A name and the fingerprint that may follow it.
fn pair(text: &str) -> (String, String) {
    let (word, rest) = split_word(text);
    (word.to_owned(), rest.to_owned())
}

/// The first word, and what follows it.
fn split_word(text: &str) -> (&str, &str) {
    let (word, rest) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
    (word, rest.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The table of section 5.11 of the design, for the rooms.
    #[test]
    fn every_room_command_is_parsed() {
        use ParsedInput::*;
        let some = |s: &str| Some(s.to_owned());
        let named = |name: &str, key: &str| (name.to_owned(), key.to_owned());
        let join = |(name, key)| Join { name, key };
        let knock = |(name, key)| Knock { name, key };
        let admit = |(who, key)| Admit { who, key };
        let deny = |(who, key)| Deny { who, key };
        for (input, parsed) in [
            (
                "/create -private #x",
                Create {
                    kind: RoomKind::Unlisted,
                    name: "#x".into(),
                },
            ),
            (
                "/create  -PRIVATE  #x ",
                Create {
                    kind: RoomKind::Unlisted,
                    name: "#x".into(),
                },
            ),
            (
                "/create #x",
                Create {
                    kind: RoomKind::Public,
                    name: "#x".into(),
                },
            ),
            (
                "/create",
                Create {
                    kind: RoomKind::Public,
                    name: "".into(),
                },
            ),
            ("/part", Part),
            ("/PART", Part),
            ("/invite", Invite(None)),
            ("/invite sam", Invite(some("sam"))),
            ("/invite sam#a3f9", Invite(some("sam#a3f9"))),
            ("/op lina", Op("lina".into())),
            ("/deop lina", Deop("lina".into())),
            ("/kick sam#a3f9", Kick("sam#a3f9".into())),
            ("/ban sam", Ban("sam".into())),
            ("/unban sam", Unban("sam".into())),
            ("/kick", Kick("".into())),
            ("/topic spike results", Topic("spike results".into())),
            ("/topic", Topic("".into())),
            ("/owner lina", Owner("lina".into())),
            ("/mute sam", Mute("sam".into())),
            ("/MUTE sam#a3f9", Mute("sam#a3f9".into())),
            ("/mute", Mute("".into())),
            ("/clear", Clear),
            ("/list", List),
            ("/join #x", join(named("#x", ""))),
            ("/join #x a3f9", join(named("#x", "a3f9"))),
            ("/knock #x", knock(named("#x", ""))),
            ("/admit sam", admit(named("sam", ""))),
            ("/deny sam a3f9", deny(named("sam", "a3f9"))),
            ("/ignore sam", Ignore("sam".into())),
            ("/unignore sam#a3f9", Unignore("sam#a3f9".into())),
        ] {
            assert_eq!(parse(input), parsed, "{input:?}");
        }
    }

    #[test]
    fn eph_with_a_lifetime_parses() {
        let ephemeral = |lifetime| ParsedInput::SetMode(MessageMode::Ephemeral(lifetime));
        for (input, parsed) in [
            ("/eph", ephemeral(Lifetime::H12)),
            ("/eph 1h", ephemeral(Lifetime::H1)),
            ("/eph 4h", ephemeral(Lifetime::H4)),
            ("/eph  8H ", ephemeral(Lifetime::H8)),
            ("/eph 12h", ephemeral(Lifetime::H12)),
            ("/EPH 24h", ephemeral(Lifetime::H24)),
            ("/perm", ParsedInput::SetMode(MessageMode::Permanent)),
        ] {
            assert_eq!(parse(input), parsed, "{input:?}");
        }
        for input in [
            "/eph 3h",
            "/eph 4",
            "/eph 4 h",
            "/eph 48h",
            "/eph -1h",
            "/eph 4h now",
        ] {
            assert_eq!(parse(input), ParsedInput::Wrong(LIFETIME_HINT), "{input:?}");
        }
        assert_eq!(LIFETIME_HINT, "Use 1h, 4h, 8h, 12h or 24h");
    }

    #[test]
    fn what_is_typed_stays_out_of_debug() {
        let shown = format!("{:?}", parse("/topic secret plans"));
        assert!(!shown.contains("secret"), "{shown}");
        let shown = format!("{:?}", parse("/kick secretnick"));
        assert!(!shown.contains("secretnick"), "{shown}");
        let shown = format!("{:?}", parse("/mute secretnick"));
        assert!(!shown.contains("secretnick"), "{shown}");
    }

    #[test]
    fn create_parses_the_three_kinds() {
        for (input, kind) in [
            ("/create #x", RoomKind::Public),
            ("/create -listed #x", RoomKind::Listed),
            ("/create -private #x", RoomKind::Unlisted),
        ] {
            let name = "#x".to_owned();
            assert_eq!(parse(input), ParsedInput::Create { kind, name });
        }
    }

    #[test]
    fn create_refuses_an_unknown_option() {
        for input in ["/create -privatefamily", "/create -secret #x", "/create -"] {
            let parsed = parse(input);
            assert!(
                matches!(parsed, ParsedInput::Wrong(_)),
                "{input}: {parsed:?}"
            );
        }
    }
}
