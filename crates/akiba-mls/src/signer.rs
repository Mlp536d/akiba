use std::fmt;

use akiba_proto::identity::{Identity, PublicIdentity};
use openmls::prelude::{BasicCredential, CredentialWithKey};
use openmls_traits::signatures::{Signer, SignerError};
use openmls_traits::types::SignatureScheme;

/// OpenMLS signer backed by the profile identity. It borrows the identity and
/// never copies its secret; it signs MLS payloads only ([`Identity::sign_mls`]).
pub struct IdentitySigner<'a> {
    identity: &'a Identity,
}

impl<'a> IdentitySigner<'a> {
    pub fn new(identity: &'a Identity) -> IdentitySigner<'a> {
        IdentitySigner { identity }
    }
}

impl Signer for IdentitySigner<'_> {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.identity
            .sign_mls(payload)
            .map(|signature| signature.to_vec())
            .map_err(|_| SignerError::SigningError)
    }

    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

impl fmt::Debug for IdentitySigner<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "IdentitySigner({})",
            self.identity.public().fingerprint()
        )
    }
}

/// Basic credential naming the 32 bytes of the identity key, which is also the
/// leaf's signature key.
pub fn credential(identity: &PublicIdentity) -> CredentialWithKey {
    let key = identity.to_bytes().to_vec();
    CredentialWithKey {
        credential: BasicCredential::new(key.clone()).into(),
        signature_key: key.into(),
    }
}
