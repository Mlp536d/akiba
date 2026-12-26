//! Length-prefixed frames on a stream, and the encryption of the phrase
//! exchange and of a room link: one key per direction, every frame bound to its
//! position.

use std::fmt;

use akiba_proto::PROTOCOL_VERSION;
use akiba_proto::phrase::{
    MAX_FRAME_BYTES, MAX_MSG_BYTES, PhraseFrame, PhraseMsg, decode_frame, decode_msg, encode_frame,
    encode_msg,
};
use akiba_proto::wire::WireError;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::{expand, random};

/// Largest frame read or written, length prefix excluded.
pub const MAX_FRAME: usize = MAX_FRAME_BYTES;

const ISSUER_TO_JOINER: &[u8] = b"akiba/phrase/v1/i2j";
const JOINER_TO_ISSUER: &[u8] = b"akiba/phrase/v1/j2i";
const FRAME_AD: &[u8] = b"akiba/phrase/v1/frame";

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("frame too large")]
    TooLarge,
    /// The stream ended, possibly in the middle of a frame.
    #[error("connection closed")]
    Closed,
    #[error("connection failed: {0}")]
    Io(std::io::ErrorKind),
}

impl From<std::io::Error> for FrameError {
    fn from(e: std::io::Error) -> FrameError {
        match e.kind() {
            std::io::ErrorKind::UnexpectedEof => FrameError::Closed,
            kind => FrameError::Io(kind),
        }
    }
}

/// Writes the length (4 bytes, big-endian) and the frame.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &[u8],
) -> Result<(), FrameError> {
    let len = u32::try_from(frame.len()).map_err(|_| FrameError::TooLarge)?;
    if frame.len() > MAX_FRAME {
        return Err(FrameError::TooLarge);
    }
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(frame).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads one frame. A length over the limit is refused before reading the rest;
/// the stream must then be closed.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, FrameError> {
    read_frame_within(reader, MAX_FRAME).await
}

/// As [`read_frame`], with a lower limit: that of a public link
/// ([`akiba_proto::public::MAX_PUBLIC_FRAME_BYTES`]).
pub async fn read_frame_within<R: AsyncRead + Unpin>(
    reader: &mut R,
    max: usize,
) -> Result<Vec<u8>, FrameError> {
    let mut len = [0; 4];
    reader.read_exact(&mut len).await?;
    let len = usize::try_from(u32::from_be_bytes(len)).map_err(|_| FrameError::TooLarge)?;
    if len > max.min(MAX_FRAME) {
        return Err(FrameError::TooLarge);
    }
    let mut frame = vec![0; len];
    reader.read_exact(&mut frame).await?;
    Ok(frame)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FrameCryptoError {
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error("frame out of order")]
    Sequence,
    #[error("frame does not decrypt")]
    Decrypt,
    #[error("message too large")]
    TooLarge,
}

/// The two frame keys of one side of a phrase exchange, or of a room link.
pub struct FrameKeys {
    outgoing: Zeroizing<[u8; 32]>,
    incoming: Zeroizing<[u8; 32]>,
}

impl FrameKeys {
    pub fn issuer(handshake_key: &[u8; 32]) -> FrameKeys {
        FrameKeys::from_secret(handshake_key, ISSUER_TO_JOINER, JOINER_TO_ISSUER)
    }

    pub fn joiner(handshake_key: &[u8; 32]) -> FrameKeys {
        FrameKeys::from_secret(handshake_key, JOINER_TO_ISSUER, ISSUER_TO_JOINER)
    }

    /// Both keys of one side, from a secret the two sides share: one label per
    /// direction.
    pub(crate) fn from_secret(secret: &[u8; 32], outgoing: &[u8], incoming: &[u8]) -> FrameKeys {
        let hkdf = Hkdf::<Sha256>::new(None, secret);
        FrameKeys {
            outgoing: expand(&hkdf, outgoing),
            incoming: expand(&hkdf, incoming),
        }
    }

    /// Both directions, starting at sequence number 0: once per connection.
    pub fn split(self) -> (FrameSealer, FrameOpener) {
        (
            FrameSealer {
                cipher: XChaCha20Poly1305::new((&*self.outgoing).into()),
                next: 0,
            },
            FrameOpener {
                cipher: XChaCha20Poly1305::new((&*self.incoming).into()),
                next: 0,
            },
        )
    }
}

impl fmt::Debug for FrameKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FrameKeys(..)")
    }
}

fn associated_data(version: u16, seq: u32) -> Vec<u8> {
    [FRAME_AD, &version.to_be_bytes(), &seq.to_be_bytes()].concat()
}

pub struct FrameSealer {
    cipher: XChaCha20Poly1305,
    next: u32,
}

impl FrameSealer {
    /// The encoded frame, ready for [`write_frame`].
    pub fn seal(&mut self, msg: &PhraseMsg) -> Result<Vec<u8>, FrameCryptoError> {
        self.seal_bytes(&encode_msg(msg))
    }

    /// Any bytes up to [`MAX_MSG_BYTES`]: once the exchange is over, the frames of the
    /// session it becomes.
    pub fn seal_bytes(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, FrameCryptoError> {
        if plaintext.len() > MAX_MSG_BYTES {
            return Err(FrameCryptoError::TooLarge);
        }
        let seq = self.next;
        let next = seq.checked_add(1).ok_or(FrameCryptoError::Sequence)?;
        let nonce: [u8; 24] = *random();
        let ciphertext = self
            .cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: &associated_data(PROTOCOL_VERSION, seq),
                },
            )
            .map_err(|_| FrameCryptoError::TooLarge)?;
        self.next = next;
        Ok(encode_frame(&PhraseFrame {
            version: PROTOCOL_VERSION,
            seq,
            nonce,
            ciphertext,
        }))
    }
}

pub struct FrameOpener {
    cipher: XChaCha20Poly1305,
    next: u32,
}

impl FrameOpener {
    /// Accepts only the next frame of the other side. After an error the
    /// connection must be closed.
    pub fn open(&mut self, bytes: &[u8]) -> Result<PhraseMsg, FrameCryptoError> {
        Ok(decode_msg(&self.open_bytes(bytes)?)?)
    }

    /// As [`FrameSealer::seal_bytes`] sealed them.
    pub fn open_bytes(&mut self, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, FrameCryptoError> {
        let frame = decode_frame(bytes)?;
        let next = self.next.checked_add(1).ok_or(FrameCryptoError::Sequence)?;
        if frame.seq != self.next {
            return Err(FrameCryptoError::Sequence);
        }
        let plaintext = self
            .cipher
            .decrypt(
                &XNonce::from(frame.nonce),
                Payload {
                    msg: &frame.ciphertext,
                    aad: &associated_data(frame.version, frame.seq),
                },
            )
            .map_err(|_| FrameCryptoError::Decrypt)?;
        self.next = next;
        Ok(Zeroizing::new(plaintext))
    }
}

impl fmt::Debug for FrameSealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FrameSealer(next {})", self.next)
    }
}

impl fmt::Debug for FrameOpener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FrameOpener(next {})", self.next)
    }
}
