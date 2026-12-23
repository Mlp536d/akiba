//! What the person types where the messages are written: a message, or a command
//! that starts with `/`.

use std::fmt;

use akiba_proto::message::MessageMode;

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
    SetMode(MessageMode),
    /// `/clear`: asks whether to erase the conversation.
    Clear,
    /// A command of the rooms, still to come.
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
            ParsedInput::Clear => f.write_str("Clear"),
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
        "/eph" => ParsedInput::SetMode(MessageMode::Ephemeral),
        "/perm" => ParsedInput::SetMode(MessageMode::Permanent),
        "/clear" => ParsedInput::Clear,
        room @ ("/list" | "/join" | "/create" | "/part" | "/invite" | "/op" | "/deop" | "/kick"
        | "/ban" | "/unban" | "/topic" | "/owner" | "/ignore" | "/unignore") => {
            ParsedInput::NotAvailableYet(room.to_owned())
        }
        _ => ParsedInput::Unknown(name.to_owned()),
    }
}

/// The first word, and what follows it.
fn split_word(text: &str) -> (&str, &str) {
    let (word, rest) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
    (word, rest.trim())
}
