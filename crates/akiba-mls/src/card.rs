//! The member card of a private room: nickname, onion address and access key,
//! carried by the member's own MLS leaf (extension `0xF1A1`). A newcomer knows
//! every member from the Welcome, and changing one's card is a key renewal.
//! The KeyPackage a newcomer sends names the room it is for (`0xF1A2`): a
//! KeyPackage given for one room cannot be added to another.

use akiba_proto::PROTOCOL_VERSION;
use akiba_proto::identity::Nick;
use akiba_proto::message::RoomId;
use akiba_proto::room::RoomState;
use akiba_proto::wire::{WireError, peek_version};
use openmls::prelude::*;

use crate::CIPHERSUITE;
use crate::checks::Refusal;

/// Leaf extension holding the card.
pub const CARD_EXTENSION: u16 = 0xF1A1;
/// Group context extension holding the room state.
pub const STATE_EXTENSION: u16 = 0xF1A0;
/// KeyPackage extension naming the room the KeyPackage is for.
pub const BINDING_EXTENSION: u16 = 0xF1A2;
/// Version and room id.
const MAX_BINDING_BYTES: usize = 40;
/// Largest encoded card: version, a nick of 32 characters (4 bytes each at
/// most), two keys.
pub const MAX_CARD_BYTES: usize = 256;

/// Versions of cards this build reads: they appeared with version 2.
const CARD_VERSIONS: std::ops::RangeInclusive<u16> = 2..=PROTOCOL_VERSION;
/// Versions of room bindings this build reads: they appeared with version 3.
const BINDING_VERSIONS: std::ops::RangeInclusive<u16> = 3..=PROTOCOL_VERSION;

#[derive(Clone, PartialEq, Eq)]
pub struct MemberCard {
    pub nick: Nick,
    /// Public key of the member's onion service for this room.
    pub onion: [u8; 32],
    /// Key the member's client uses to reach the others' services.
    pub client_key: [u8; 32],
}

/// Nothing of it: a nick and an onion address are never logged.
impl std::fmt::Debug for MemberCard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MemberCard { .. }")
    }
}

impl MemberCard {
    /// Version, then the card.
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(&(PROTOCOL_VERSION, &self.nick, self.onion, self.client_key))
            .unwrap_or_default()
    }

    /// Strict parse: bounded size, known version read first, nick under the rules
    /// of [`Nick::parse`], no trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<MemberCard, WireError> {
        if bytes.len() > MAX_CARD_BYTES {
            return Err(WireError::TooLarge);
        }
        let version = peek_version(bytes)?;
        if !CARD_VERSIONS.contains(&version) {
            return Err(WireError::UnsupportedVersion(version));
        }
        let ((_, nick, onion, client_key), rest) =
            postcard::take_from_bytes::<(u16, Nick, [u8; 32], [u8; 32])>(bytes)
                .map_err(|_| WireError::Malformed)?;
        if !rest.is_empty() {
            return Err(WireError::TrailingBytes);
        }
        Ok(MemberCard {
            nick,
            onion,
            client_key,
        })
    }
}

/// What every leaf of a room supports: the X-Wing suite, basic credentials,
/// the state, card and binding extensions.
pub fn capabilities() -> Capabilities {
    Capabilities::builder()
        .ciphersuites(vec![CIPHERSUITE])
        .credentials(vec![CredentialType::Basic])
        .extensions(vec![
            ExtensionType::Unknown(STATE_EXTENSION),
            ExtensionType::Unknown(CARD_EXTENSION),
            ExtensionType::Unknown(BINDING_EXTENSION),
        ])
        .build()
}

/// The KeyPackage extensions of a newcomer to `room`: its binding, nothing else.
pub fn key_package_extensions(room: RoomId) -> Result<Extensions<KeyPackage>, Refusal> {
    let bytes =
        postcard::to_allocvec(&(PROTOCOL_VERSION, room.0)).map_err(|_| Refusal::OtherRoom)?;
    Extensions::single(Extension::Unknown(
        BINDING_EXTENSION,
        UnknownExtension(bytes),
    ))
    .map_err(|_| Refusal::OtherRoom)
}

/// The room a KeyPackage is for: its only extension, a binding of a version
/// this build reads, with no trailing bytes.
pub fn key_package_room(key_package: &KeyPackage) -> Result<RoomId, Refusal> {
    let mut all = key_package.extensions().iter();
    let (Some(Extension::Unknown(BINDING_EXTENSION, UnknownExtension(bytes))), None) =
        (all.next(), all.next())
    else {
        return Err(Refusal::OtherRoom);
    };
    if bytes.len() > MAX_BINDING_BYTES {
        return Err(Refusal::OtherRoom);
    }
    let version = peek_version(bytes).map_err(|_| Refusal::OtherRoom)?;
    if !BINDING_VERSIONS.contains(&version) {
        return Err(Refusal::OtherRoom);
    }
    let ((_, room), rest) =
        postcard::take_from_bytes::<(u16, [u8; 32])>(bytes).map_err(|_| Refusal::OtherRoom)?;
    if !rest.is_empty() {
        return Err(Refusal::OtherRoom);
    }
    Ok(RoomId(room))
}

/// The KeyPackage is for `room`.
pub fn check_binding(key_package: &KeyPackage, room: RoomId) -> Result<(), Refusal> {
    if key_package_room(key_package)? != room {
        return Err(Refusal::OtherRoom);
    }
    Ok(())
}

/// The KeyPackage is for `room`, or, for a listed private room, for the
/// listing its `state` carries: what a knock binds it to (plan 5, decision
/// 21), the knocker not knowing the group.
pub fn check_binding_in(
    key_package: &KeyPackage,
    room: RoomId,
    state: &RoomState,
) -> Result<(), Refusal> {
    let bound = key_package_room(key_package)?;
    let listed = state.settings.listed.map(|l| RoomId::listed(&l));
    if bound != room && Some(bound) != listed {
        return Err(Refusal::OtherRoom);
    }
    Ok(())
}

/// The leaf extensions of a room member: the card, nothing else.
pub fn leaf_extensions(card: &MemberCard) -> Result<Extensions<LeafNode>, Refusal> {
    Extensions::single(Extension::Unknown(
        CARD_EXTENSION,
        UnknownExtension(card.encode()),
    ))
    .map_err(|_| Refusal::BadCard)
}

/// The card of a leaf: its only extension, well formed.
pub fn leaf_card(leaf: &LeafNode) -> Result<MemberCard, Refusal> {
    let extensions = leaf.extensions();
    let mut all = extensions.iter();
    let (Some(Extension::Unknown(CARD_EXTENSION, UnknownExtension(bytes))), None) =
        (all.next(), all.next())
    else {
        return Err(Refusal::BadCard);
    };
    MemberCard::decode(bytes).map_err(|_| Refusal::BadCard)
}
