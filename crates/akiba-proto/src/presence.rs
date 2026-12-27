//! Signed presence of a room's owner and moderators (ADR 0017, section 4).
//!
//! The owner and each moderator online sign one every [`PRESENCE_PERIOD`]; a
//! room that needs one is closed after [`PRESENCE_TIMEOUT`] without any. In a
//! private room it travels as [`crate::room_link::RoomBody::Presence`] over the
//! links of the members, relayed like a message. A presence only proves who
//! signed it, for which room and when: whether its author is the owner or a
//! moderator, and whether it is new enough, is checked by the reader before it
//! is used or relayed.

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::PROTOCOL_VERSION;
use crate::identity::{Identity, Nick, PublicIdentity};
use crate::listing::ListingId;
use crate::message::{RoomId, Timestamp, sig_bytes};
use crate::pow::ProfileWork;
use crate::public::{MAX_ATTENDANCE_BYTES, OnionKey, XWingPublic};
use crate::wire::{WireError, peek_version};

const PRESENCE_DOMAIN: &[u8] = b"akiba/presence/v1";

/// How often the owner and each moderator online sign a presence.
pub const PRESENCE_PERIOD: Duration = Duration::from_secs(60);
/// Without a presence for this long, a room that needs one is closed.
pub const PRESENCE_TIMEOUT: Duration = Duration::from_secs(180);
/// Largest accepted encoded presence. One takes about 140 bytes.
pub const MAX_PRESENCE_BYTES: usize = 160;

/// Versions of presences this build reads: they appeared with version 4.
const PRESENCE_VERSIONS: std::ops::RangeInclusive<u16> = 4..=PROTOCOL_VERSION;

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone, Copy)]
pub enum PresenceError {
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u16),
    #[error("bad signature")]
    BadSignature,
}

/// `by` is online for `room`, at `at` by its own clock.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Presence {
    pub room: RoomId,
    pub by: PublicIdentity,
    pub at: Timestamp,
}

/// Neither the room nor who: a presence says who is online.
impl fmt::Debug for Presence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Presence(..)")
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPresence {
    pub version: u16,
    pub presence: Presence,
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

impl fmt::Debug for SignedPresence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SignedPresence(v{}, ..)", self.version)
    }
}

impl SignedPresence {
    pub fn sign(by: &Identity, room: RoomId, at: Timestamp) -> SignedPresence {
        let mut presence = SignedPresence {
            version: PROTOCOL_VERSION,
            presence: Presence {
                room,
                by: by.public(),
                at,
            },
            signature: [0u8; 64],
        };
        presence.signature = by.sign(PRESENCE_DOMAIN, &presence.signing_bytes());
        presence
    }

    /// Postcard of every field but the signature.
    fn signing_bytes(&self) -> Vec<u8> {
        let p = &self.presence;
        postcard::to_allocvec(&(self.version, p.room, p.by.to_bytes(), p.at))
            .expect("tuple encoding cannot fail")
    }

    /// Checks the version, then the signature of `by`.
    pub fn verify(&self) -> Result<(), PresenceError> {
        if !PRESENCE_VERSIONS.contains(&self.version) {
            return Err(PresenceError::UnsupportedVersion(self.version));
        }
        self.presence
            .by
            .verify(PRESENCE_DOMAIN, &self.signing_bytes(), &self.signature)
            .map_err(|_| PresenceError::BadSignature)
    }

    /// Whether it still counts at `now`: dated at most `skew` ahead of this
    /// clock, and less than [`PRESENCE_TIMEOUT`] before it.
    pub fn is_current(&self, now: Timestamp, skew: Duration) -> bool {
        let millis = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        let at = self.presence.at.0;
        at <= now.0.saturating_add(millis(skew))
            && now.0.saturating_sub(at) < millis(PRESENCE_TIMEOUT)
    }

    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(self).expect("presence encoding cannot fail")
    }

    /// Strict parse: bounded size, known version read first, no trailing bytes.
    /// Does not check the signature: see [`SignedPresence::verify`].
    pub fn decode(bytes: &[u8]) -> Result<SignedPresence, WireError> {
        if bytes.len() > MAX_PRESENCE_BYTES {
            return Err(WireError::TooLarge);
        }
        let version = peek_version(bytes)?;
        if !PRESENCE_VERSIONS.contains(&version) {
            return Err(WireError::UnsupportedVersion(version));
        }
        let (presence, rest) =
            postcard::take_from_bytes::<SignedPresence>(bytes).map_err(|_| WireError::Malformed)?;
        if !rest.is_empty() {
            return Err(WireError::TrailingBytes);
        }
        Ok(presence)
    }
}

const ATTENDANCE_DOMAIN: &[u8] = b"akiba/attendance/v1";

/// How often a participant of a public room signs its attendance.
pub const ATTENDANCE_PERIOD: Duration = Duration::from_secs(5 * 60);
/// Without a new attendance for this long, a participant is no longer present.
pub const ATTENDANCE_TIMEOUT: Duration = Duration::from_secs(12 * 60);

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone, Copy)]
pub enum AttendanceError {
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u16),
    #[error("bad signature")]
    BadSignature,
    #[error("no work of the profile")]
    NoProfileWork,
}

/// `by` takes part in the public room `room`, at `at` by its own clock (plan
/// 5, decision 18): under `nick`, called at `address`, sealed to with
/// `contact_key`, with the work of its profile.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attendance {
    pub room: ListingId,
    pub by: PublicIdentity,
    pub nick: Nick,
    pub address: OnionKey,
    pub contact_key: XWingPublic,
    pub profile_work: ProfileWork,
    pub at: Timestamp,
}

/// Neither the room, who, nor where.
impl fmt::Debug for Attendance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Attendance(..)")
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAttendance {
    pub version: u16,
    pub attendance: Attendance,
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

impl fmt::Debug for SignedAttendance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SignedAttendance(v{}, ..)", self.version)
    }
}

impl SignedAttendance {
    /// Signs `attendance` as `by`, who must be its author.
    pub fn sign(by: &Identity, attendance: Attendance) -> SignedAttendance {
        let mut signed = SignedAttendance {
            version: PROTOCOL_VERSION,
            attendance,
            signature: [0u8; 64],
        };
        signed.signature = by.sign(ATTENDANCE_DOMAIN, &signed.signing_bytes());
        signed
    }

    /// Postcard of every field but the signature.
    fn signing_bytes(&self) -> Vec<u8> {
        postcard::to_allocvec(&(self.version, &self.attendance))
            .expect("tuple encoding cannot fail")
    }

    /// Checks the version and the signature of `by` only: for a node that
    /// checked the work of this profile already (plan 5, decision 13).
    pub fn verify_signature(&self) -> Result<(), AttendanceError> {
        if !PRESENCE_VERSIONS.contains(&self.version) {
            return Err(AttendanceError::UnsupportedVersion(self.version));
        }
        let a = &self.attendance;
        a.by.verify(ATTENDANCE_DOMAIN, &self.signing_bytes(), &self.signature)
            .map_err(|_| AttendanceError::BadSignature)
    }

    /// Checks the version, the signature of `by`, then the work of its profile.
    pub fn verify(&self) -> Result<(), AttendanceError> {
        self.verify_signature()?;
        let a = &self.attendance;
        if !a.profile_work.verify(&a.by) {
            return Err(AttendanceError::NoProfileWork);
        }
        Ok(())
    }

    /// Whether it still counts at `now`: dated at most `skew` ahead of this
    /// clock, and less than [`ATTENDANCE_TIMEOUT`] before it.
    pub fn is_current(&self, now: Timestamp, skew: Duration) -> bool {
        let millis = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        let at = self.attendance.at.0;
        at <= now.0.saturating_add(millis(skew))
            && now.0.saturating_sub(at) < millis(ATTENDANCE_TIMEOUT)
    }

    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(self).expect("attendance encoding cannot fail")
    }

    pub fn is_bounded(&self) -> bool {
        self.encode().len() <= MAX_ATTENDANCE_BYTES
    }

    /// Strict parse: bounded size, known version read first, no trailing bytes.
    /// Does not check the signature nor the work: see [`SignedAttendance::verify`].
    pub fn decode(bytes: &[u8]) -> Result<SignedAttendance, WireError> {
        if bytes.len() > MAX_ATTENDANCE_BYTES {
            return Err(WireError::TooLarge);
        }
        let version = peek_version(bytes)?;
        if !PRESENCE_VERSIONS.contains(&version) {
            return Err(WireError::UnsupportedVersion(version));
        }
        let (attendance, rest) = postcard::take_from_bytes::<SignedAttendance>(bytes)
            .map_err(|_| WireError::Malformed)?;
        if !rest.is_empty() {
            return Err(WireError::TrailingBytes);
        }
        Ok(attendance)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use crate::room_link::{Parts, RoomBody, decode_body};
    use proptest::prelude::*;

    const ROOM: RoomId = RoomId([9u8; 32]);
    const T: Timestamp = Timestamp(1_800_000_000_000);
    const SKEW: Duration = Duration::from_secs(5 * 60);

    fn kenji() -> Identity {
        Identity::from_secret_bytes(&[1u8; 32])
    }

    fn lina() -> Identity {
        Identity::from_secret_bytes(&[2u8; 32])
    }

    fn ms(d: Duration) -> u64 {
        u64::try_from(d.as_millis()).unwrap()
    }

    #[test]
    fn a_presence_is_signed_by_its_author_for_its_room() {
        let presence = SignedPresence::sign(&kenji(), ROOM, T);
        assert_eq!(presence.presence.by, kenji().public());
        assert_eq!(presence.presence.room, ROOM);
        assert_eq!(presence.presence.at, T);
        assert_eq!(presence.verify(), Ok(()));

        let mut moved = presence.clone();
        moved.presence.at = Timestamp(T.0 + 1);
        assert_eq!(moved.verify(), Err(PresenceError::BadSignature));
        let mut other_room = presence.clone();
        other_room.presence.room = RoomId([8u8; 32]);
        assert_eq!(other_room.verify(), Err(PresenceError::BadSignature));
        let mut claimed = presence.clone();
        claimed.presence.by = lina().public();
        assert_eq!(claimed.verify(), Err(PresenceError::BadSignature));
        let mut old = presence;
        old.version = 3;
        assert_eq!(old.verify(), Err(PresenceError::UnsupportedVersion(3)));
    }

    #[test]
    fn a_presence_signature_is_of_its_own_domain() {
        let presence = SignedPresence::sign(&kenji(), ROOM, T);
        let other = kenji().sign(b"akiba/delete/v1", &presence.signing_bytes());
        let forged = SignedPresence {
            signature: other,
            ..presence
        };
        assert_eq!(forged.verify(), Err(PresenceError::BadSignature));
    }

    #[test]
    fn a_presence_counts_for_3_min_and_not_from_the_future() {
        assert_eq!(PRESENCE_PERIOD, Duration::from_secs(60));
        assert_eq!(PRESENCE_TIMEOUT, Duration::from_secs(180));
        let presence = SignedPresence::sign(&kenji(), ROOM, T);
        let at = |ms: u64| Timestamp(T.0 + ms);
        assert!(presence.is_current(T, SKEW));
        assert!(presence.is_current(at(ms(PRESENCE_TIMEOUT) - 1), SKEW));
        assert!(!presence.is_current(at(ms(PRESENCE_TIMEOUT)), SKEW));
        // Dated ahead of this clock: within the skew only.
        let ahead = |by: u64| SignedPresence::sign(&kenji(), ROOM, Timestamp(T.0 + by));
        assert!(ahead(ms(SKEW)).is_current(T, SKEW));
        assert!(!ahead(ms(SKEW) + 1).is_current(T, SKEW));
        // Near the end of time, nothing overflows.
        let last = SignedPresence::sign(&kenji(), ROOM, Timestamp(u64::MAX));
        assert!(last.is_current(Timestamp(u64::MAX), SKEW));
        assert!(!last.is_current(Timestamp(0), SKEW));
    }

    #[test]
    fn a_presence_decodes_strictly() {
        let presence = SignedPresence::sign(&kenji(), ROOM, T);
        let bytes = presence.encode();
        assert!(bytes.len() <= MAX_PRESENCE_BYTES);
        assert_eq!(SignedPresence::decode(&bytes), Ok(presence.clone()));
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(
            SignedPresence::decode(&longer),
            Err(WireError::TrailingBytes)
        );
        assert_eq!(
            SignedPresence::decode(&bytes[..bytes.len() - 1]),
            Err(WireError::Malformed)
        );
        let mut old = presence.clone();
        old.version = 3;
        assert_eq!(
            SignedPresence::decode(&old.encode()),
            Err(WireError::UnsupportedVersion(3))
        );
        assert_eq!(
            SignedPresence::decode(&[4; MAX_PRESENCE_BYTES + 1]),
            Err(WireError::TooLarge)
        );
    }

    #[test]
    fn a_presence_travels_in_a_room_frame() {
        let presence = SignedPresence::sign(&kenji(), ROOM, T);
        let body = RoomBody::Presence(presence);
        let frames = Parts::split(&body).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(decode_body(&frames[0]), Ok(body));
    }

    #[test]
    fn a_presence_never_shows_who_or_where_in_debug() {
        let presence = SignedPresence::sign(&kenji(), ROOM, T);
        let shown = [
            format!("{presence:?}"),
            format!("{:?}", presence.presence),
            format!("{:?}", RoomBody::Presence(presence.clone())),
        ];
        let fingerprint = kenji().public().fingerprint().to_string();
        for text in &shown {
            assert!(!text.contains(&fingerprint), "{text}");
            assert!(!text.contains("RoomId") && !text.contains("9, 9"), "{text}");
        }
    }

    fn attendance(work: ProfileWork) -> SignedAttendance {
        SignedAttendance::sign(
            &kenji(),
            Attendance {
                room: ListingId([9; 32]),
                by: kenji().public(),
                nick: Nick::parse("kenji").unwrap(),
                address: crate::public::OnionKey::from_bytes(&lina().public().to_bytes()).unwrap(),
                contact_key: XWingPublic([3; crate::public::XWING_PUBLIC_LEN]),
                profile_work: work,
                at: T,
            },
        )
    }

    #[test]
    fn an_attendance_needs_its_signature_and_the_work_of_its_profile() {
        crate::pow::fast_profile_work_for_tests();
        let signed = attendance(ProfileWork::solve(&kenji().public()));
        assert_eq!(signed.verify(), Ok(()));
        assert_eq!(
            SignedAttendance::decode(&signed.encode()),
            Ok(signed.clone())
        );
        assert!(signed.is_bounded());
        assert_eq!(
            format!("{signed:?}"),
            format!("SignedAttendance(v{PROTOCOL_VERSION}, ..)")
        );
        assert!(signed.is_current(T, SKEW));
        assert!(!signed.is_current(Timestamp(T.0 + 12 * 60 * 1000), SKEW));

        let without = attendance(ProfileWork::from_bytes(&[0; 24]));
        assert_eq!(without.verify(), Err(AttendanceError::NoProfileWork));
        let mut forged = signed.clone();
        forged.attendance.at = Timestamp(T.0 + 1);
        assert_eq!(forged.verify(), Err(AttendanceError::BadSignature));
    }

    proptest! {
        #[test]
        fn attendance_decode_never_panics(
            bytes in proptest::collection::vec(any::<u8>(), 0..2100)
        ) {
            if let Ok(attendance) = SignedAttendance::decode(&bytes) {
                prop_assert_eq!(SignedAttendance::decode(&attendance.encode()), Ok(attendance.clone()));
                let _ = attendance.verify();
            }
        }

        #[test]
        fn presence_decode_never_panics(
            bytes in proptest::collection::vec(any::<u8>(), 0..256)
        ) {
            if let Ok(presence) = SignedPresence::decode(&bytes) {
                prop_assert_eq!(SignedPresence::decode(&presence.encode()), Ok(presence.clone()));
                let _ = presence.verify();
                let _ = presence.is_current(T, SKEW);
            }
        }

        #[test]
        fn a_presence_with_changed_bytes_never_panics_nor_verifies(
            flips in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..6)
        ) {
            let presence = SignedPresence::sign(&kenji(), ROOM, T);
            let mut bytes = presence.encode();
            for (at, value) in flips {
                let i = at.index(bytes.len());
                bytes[i] = value;
            }
            if let Ok(changed) = SignedPresence::decode(&bytes)
                && changed != presence
            {
                prop_assert!(changed.verify().is_err());
            }
            let mut frame = vec![4u8, 22];
            frame.extend_from_slice(&bytes);
            let _ = decode_body(&frame);
        }
    }
}
