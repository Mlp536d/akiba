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
