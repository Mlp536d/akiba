//! Two members talking through bytes, as they would over Tor.
#![allow(dead_code)]

pub mod forge;
pub mod room;

use akiba_mls::checks::DmPair;
use akiba_mls::{CIPHERSUITE, IdentitySigner, Provider, credential};
use akiba_proto::identity::Identity;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;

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
        self.create_group_with(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY);
    }

    pub fn create_group_with(&mut self, policy: WireFormatPolicy) {
        let group = MlsGroup::builder()
            .ciphersuite(CIPHERSUITE)
            .with_wire_format_policy(policy)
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
        self.join_with(welcome, PURE_CIPHERTEXT_WIRE_FORMAT_POLICY);
    }

    pub fn join_with(&mut self, welcome: &[u8], policy: WireFormatPolicy) {
        let welcome = match MlsMessageIn::tls_deserialize_exact(welcome)
            .unwrap()
            .extract()
        {
            MlsMessageBodyIn::Welcome(welcome) => welcome,
            _ => panic!("expected a Welcome"),
        };
        let config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .wire_format_policy(policy)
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

    pub fn group(&self) -> &MlsGroup {
        self.group.as_ref().unwrap()
    }

    /// The pair as this member sees it.
    pub fn pair_with(&self, peer: &Member) -> DmPair {
        DmPair {
            me: self.identity.public(),
            peer: peer.identity.public(),
        }
    }

    /// Processes any message from the wire; nothing is merged or stored.
    pub fn process(&mut self, bytes: &[u8]) -> ProcessedMessage {
        let message = MlsMessageIn::tls_deserialize_exact(bytes)
            .unwrap()
            .try_into_protocol_message()
            .unwrap();
        self.group
            .as_mut()
            .unwrap()
            .process_message(&self.provider, message)
            .unwrap()
    }

    /// Commit renewing the own leaf with `params`, left pending.
    pub fn self_update(&mut self, params: LeafNodeParameters) -> Vec<u8> {
        let Member {
            identity,
            provider,
            group,
        } = self;
        let bundle = group
            .as_mut()
            .unwrap()
            .self_update(provider, &IdentitySigner::new(identity), params)
            .unwrap();
        bundle.commit().tls_serialize_detached().unwrap()
    }

    /// Standalone Update proposal for the own leaf.
    pub fn propose_update(&mut self, params: LeafNodeParameters) -> Vec<u8> {
        let Member {
            identity,
            provider,
            group,
        } = self;
        let (proposal, _) = group
            .as_mut()
            .unwrap()
            .propose_self_update(provider, &IdentitySigner::new(identity), params)
            .unwrap();
        proposal.tls_serialize_detached().unwrap()
    }

    /// Commit built with `f` on the commit builder, left pending.
    pub fn commit_with(
        &mut self,
        f: impl FnOnce(CommitBuilder<'_, Initial>) -> CommitBuilder<'_, Initial>,
    ) -> Vec<u8> {
        let Member {
            identity,
            provider,
            group,
        } = self;
        let bundle = f(group.as_mut().unwrap().commit_builder())
            .load_psks(provider.storage())
            .unwrap()
            .build(
                provider.rand(),
                provider.crypto(),
                &IdentitySigner::new(identity),
                |_| true,
            )
            .unwrap()
            .stage_commit(provider)
            .unwrap();
        bundle.commit().tls_serialize_detached().unwrap()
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
    kenji_and_lina_with(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
}

pub fn kenji_and_lina_with(policy: WireFormatPolicy) -> (Member, Member) {
    let mut kenji = Member::new();
    let mut lina = Member::new();
    kenji.create_group_with(policy);
    let welcome = kenji.add(lina.key_package());
    lina.join_with(&welcome, policy);
    (kenji, lina)
}
