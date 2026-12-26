//! What the person types where the messages are written: a message, or a command
//! that starts with `/`.

use std::fmt;

use akiba_proto::message::{Lifetime, MessageMode};

/// What `/eph` takes after it.
pub const LIFETIME_HINT: &str = "Use 1h, 4h, 8h, 12h or 24h";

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
    /// `/create -private #x`; without `-private`, a public room, which comes later.
    Create {
        private: bool,
        name: String,
    },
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
    /// A command of the public rooms or of `/ignore`, still to come.
    NotAvailableYet(String),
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
            ParsedInput::Create { private, .. } => write!(f, "Create {{ private: {private}, .. }}"),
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
            ParsedInput::NotAvailableYet(name) => write!(f, "NotAvailableYet({name})"),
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
            match flag.eq_ignore_ascii_case("-private") {
                true => ParsedInput::Create {
                    private: true,
                    name: name.to_owned(),
                },
                false => ParsedInput::Create {
                    private: false,
                    name: rest,
                },
            }
        }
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
        later @ ("/list" | "/join" | "/ignore" | "/unignore") => {
            ParsedInput::NotAvailableYet(later.to_owned())
        }
        _ => ParsedInput::Unknown(name.to_owned()),
    }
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
        for (input, parsed) in [
            (
                "/create -private #x",
                Create {
                    private: true,
                    name: "#x".into(),
                },
            ),
            (
                "/create  -PRIVATE  #x ",
                Create {
                    private: true,
                    name: "#x".into(),
                },
            ),
            (
                "/create #x",
                Create {
                    private: false,
                    name: "#x".into(),
                },
            ),
            (
                "/create",
                Create {
                    private: false,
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
            ("/list", NotAvailableYet("/list".into())),
            ("/join #x", NotAvailableYet("/join".into())),
            ("/ignore sam", NotAvailableYet("/ignore".into())),
            ("/unignore sam", NotAvailableYet("/unignore".into())),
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
}
