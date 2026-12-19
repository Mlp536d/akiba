//! Two members talking through bytes, as they would over Tor.
#![allow(dead_code)]

use akiba_mls::{CIPHERSUITE, IdentitySigner, Provider, credential};
use akiba_proto::identity::Identity;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;

pub struct Member {
    pub identity: Identity,
    pub provider: Provider,
    pub group: Option<MlsGroup>,
}

impl Member {
    pub fn new() -> Member {
        Member {
            identity: Identity::generate(),
            provider: Provider::new().unwrap(),
            group: None,
        }
    }

    pub fn key_package(&self) -> KeyPackage {
        KeyPackage::builder()
            .build(
                CIPHERSUITE,
                &self.provider,
                &IdentitySigner::new(&self.identity),
                credential(&self.identity.public()),
            )
            .unwrap()
            .key_package()
            .clone()
    }

    pub fn create_group(&mut self) {
        let group = MlsGroup::builder()
            .ciphersuite(CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .build(
                &self.provider,
                &IdentitySigner::new(&self.identity),
                credential(&self.identity.public()),
            )
            .unwrap();
        self.group = Some(group);
    }

    /// Adds the owner of `key_package`, merges the commit, returns the Welcome.
    pub fn add(&mut self, key_package: KeyPackage) -> Vec<u8> {
        let Member {
            identity,
            provider,
            group,
        } = self;
        let group = group.as_mut().unwrap();
        let (_commit, welcome, _) = group
            .add_members(provider, &IdentitySigner::new(identity), &[key_package])
            .unwrap();
        group.merge_pending_commit(provider).unwrap();
        welcome.tls_serialize_detached().unwrap()
    }

    pub fn join(&mut self, welcome: &[u8]) {
        let welcome = match MlsMessageIn::tls_deserialize_exact(welcome)
            .unwrap()
            .extract()
        {
            MlsMessageBodyIn::Welcome(welcome) => welcome,
            _ => panic!("expected a Welcome"),
        };
        let config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();
        let group = StagedWelcome::new_from_welcome(&self.provider, &config, welcome, None)
            .unwrap()
            .into_group(&self.provider)
            .unwrap();
        self.group = Some(group);
    }

    pub fn send(&mut self, text: &[u8]) -> Vec<u8> {
        let Member {
            identity,
            provider,
            group,
        } = self;
        group
            .as_mut()
            .unwrap()
            .create_message(provider, &IdentitySigner::new(identity), text)
            .unwrap()
            .tls_serialize_detached()
            .unwrap()
    }

    pub fn receive(&mut self, bytes: &[u8]) -> Vec<u8> {
        let message = MlsMessageIn::tls_deserialize_exact(bytes)
            .unwrap()
            .try_into_protocol_message()
            .unwrap();
        let processed = self
            .group
            .as_mut()
            .unwrap()
            .process_message(&self.provider, message)
            .unwrap();
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(m) => m.into_bytes(),
            _ => panic!("expected an application message"),
        }
    }
}

/// kenji creates the group and adds lina.
pub fn kenji_and_lina() -> (Member, Member) {
    let mut kenji = Member::new();
    let mut lina = Member::new();
    kenji.create_group();
    let welcome = kenji.add(lina.key_package());
    lina.join(&welcome);
    (kenji, lina)
}
