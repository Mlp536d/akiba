//! Choices kept in the encrypted profile.

use akiba_store::record::Table;
use akiba_store::store::EncryptedStore;
use akiba_tor::{BridgeConfig, BridgeError, BridgeKind, bridges};

use crate::events::UserError;

/// The kind on the first line, then the bridges, one per line; none for the
/// built-in ones, which change with the application.
const BRIDGES_KEY: &[u8] = b"bridges";

/// Bridges that cannot be read are an error, never `None`: a direct connection
/// would show the network what the person wants to hide.
pub(crate) fn load_bridges(store: &EncryptedStore) -> Result<Option<BridgeConfig>, UserError> {
    let Some(stored) = store.get(Table::Settings, BRIDGES_KEY)? else {
        return Ok(None);
    };
    let (kind, lines) = std::str::from_utf8(&stored)
        .ok()
        .and_then(|text| text.split_once('\n'))
        .and_then(|(name, lines)| Some((BridgeKind::from_name(name)?, lines)))
        .ok_or(UserError::ProfileDamaged)?;
    let bridges = if lines.is_empty() {
        BridgeConfig::builtin(kind).ok_or(BridgeError::Empty)
    } else {
        BridgeConfig::pasted(kind, lines)
    };
    Ok(Some(bridges?))
}

pub(crate) fn save_bridges(
    store: &EncryptedStore,
    bridges: Option<&BridgeConfig>,
) -> Result<(), UserError> {
    let Some(config) = bridges else {
        store.delete(Table::Settings, BRIDGES_KEY)?;
        return Ok(());
    };
    let mut text = format!("{}\n", config.kind().name());
    if config.lines() != bridges::builtin(config.kind()) {
        text.push_str(&config.lines().join("\n"));
    }
    store.put(Table::Settings, BRIDGES_KEY, text.as_bytes())?;
    Ok(())
}

/// Keeps the choice, then applies it: bridges in use but not kept would mean a direct
/// connection at the next start, without a word. Refused, the previous choice is kept.
pub(crate) fn change_bridges(
    store: &EncryptedStore,
    bridges: Option<&BridgeConfig>,
    apply: impl FnOnce() -> Result<(), UserError>,
) -> Result<(), UserError> {
    let previous = load_bridges(store)?;
    save_bridges(store, bridges)?;
    apply().inspect_err(|_| {
        // At worst the next start tries the new choice, and says if it fails.
        let _ = save_bridges(store, previous.as_ref());
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use akiba_store::kdf::KdfParams;

    fn bridges(kind: BridgeKind) -> BridgeConfig {
        let line = format!("{} 192.0.2.1:443 {:040X}", kind.name(), 7);
        BridgeConfig::pasted(kind, &line).unwrap()
    }

    #[test]
    fn bridges_are_kept_before_they_are_used() {
        let dir = tempfile::tempdir().unwrap();
        let fast = KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        let store = EncryptedStore::create(dir.path(), b"password", fast).unwrap();
        let (first, second) = (bridges(BridgeKind::Obfs4), bridges(BridgeKind::Snowflake));
        for chosen in [Some(&first), None, Some(&first)] {
            let apply = || {
                // Whatever happens from here on, the next start makes the same choice.
                assert_eq!(load_bridges(&store), Ok(chosen.cloned()));
                Ok(())
            };
            change_bridges(&store, chosen, apply).unwrap();
        }
        // Refused: the previous ones stay.
        for chosen in [Some(&second), None] {
            let refused = change_bridges(&store, chosen, || Err(UserError::OnionService));
            assert_eq!(refused, Err(UserError::OnionService));
            assert_eq!(load_bridges(&store), Ok(Some(first.clone())));
        }
    }
}
