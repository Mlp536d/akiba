//! Choices kept in the encrypted profile.

use akiba_store::record::Table;
use akiba_store::store::EncryptedStore;
use akiba_tor::{BridgeConfig, BridgeError, BridgeKind, bridges};

use crate::events::UserError;

/// How Tor is reached, as the person chose it before the first connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Connection {
    Direct,
    Bridges(BridgeConfig),
}

impl Connection {
    pub fn bridges(&self) -> Option<&BridgeConfig> {
        match self {
            Connection::Direct => None,
            Connection::Bridges(config) => Some(config),
        }
    }

    pub fn from_bridges(bridges: Option<BridgeConfig>) -> Connection {
        bridges.map_or(Connection::Direct, Connection::Bridges)
    }
}

/// [`DIRECT`], or the kind on the first line, then the bridges, one per line; none for
/// the built-in ones, which change with the application. One record, so the choice
/// changes at once. The key of plan 2, which only kept bridges: none meant direct then,
/// and means "never asked" now.
const CONNECTION_KEY: &[u8] = b"bridges";
const DIRECT: &[u8] = b"direct";

/// A choice that cannot be read is an error, never `Direct`: a direct connection would
/// show the network what the person wants to hide.
pub(crate) fn load_connection(store: &EncryptedStore) -> Result<Option<Connection>, UserError> {
    let Some(stored) = store.get(Table::Settings, CONNECTION_KEY)? else {
        return Ok(None);
    };
    if stored.as_slice() == DIRECT {
        return Ok(Some(Connection::Direct));
    }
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
    Ok(Some(Connection::Bridges(bridges?)))
}

pub(crate) fn save_connection(
    store: &EncryptedStore,
    connection: &Connection,
) -> Result<(), UserError> {
    let text = match connection {
        Connection::Direct => DIRECT.to_vec(),
        Connection::Bridges(config) => {
            let mut text = format!("{}\n", config.kind().name());
            if config.lines() != bridges::builtin(config.kind()) {
                text.push_str(&config.lines().join("\n"));
            }
            text.into_bytes()
        }
    };
    store.put(Table::Settings, CONNECTION_KEY, &text)?;
    Ok(())
}

/// Keeps the choice, then applies it: bridges in use but not kept would mean a direct
/// connection at the next start, without a word. Refused, the previous choice is kept.
pub(crate) fn change_connection(
    store: &EncryptedStore,
    connection: &Connection,
    apply: impl FnOnce() -> Result<(), UserError>,
) -> Result<(), UserError> {
    let previous = load_connection(store)?;
    save_connection(store, connection)?;
    apply().inspect_err(|_| {
        // At worst the next start tries the new choice, and says if it fails.
        let _ = match &previous {
            Some(previous) => save_connection(store, previous),
            None => store
                .delete(Table::Settings, CONNECTION_KEY)
                .map(drop)
                .map_err(Into::into),
        };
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

    fn store(dir: &tempfile::TempDir) -> EncryptedStore {
        let fast = KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        EncryptedStore::create(dir.path(), b"password", fast).unwrap()
    }

    #[test]
    fn bridges_are_kept_before_they_are_used() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir);
        let first = Connection::Bridges(bridges(BridgeKind::Obfs4));
        let second = Connection::Bridges(bridges(BridgeKind::Snowflake));
        for chosen in [&first, &Connection::Direct, &first] {
            let apply = || {
                // Whatever happens from here on, the next start makes the same choice.
                assert_eq!(load_connection(&store), Ok(Some(chosen.clone())));
                Ok(())
            };
            change_connection(&store, chosen, apply).unwrap();
        }
        // Refused: the previous ones stay.
        for chosen in [&second, &Connection::Direct] {
            let refused = change_connection(&store, chosen, || Err(UserError::OnionService));
            assert_eq!(refused, Err(UserError::OnionService));
            assert_eq!(load_connection(&store), Ok(Some(first.clone())));
        }
    }

    #[test]
    fn a_refused_first_choice_stays_unanswered() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir);
        let refused =
            change_connection(&store, &Connection::Direct, || Err(UserError::OnionService));
        assert_eq!(refused, Err(UserError::OnionService));
        assert_eq!(load_connection(&store), Ok(None));
    }

    #[test]
    fn an_unreadable_choice_is_an_error_not_direct() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir);
        for stored in [&b"Direct"[..], b"direct\n", b"directly", b"", b"\xff\n"] {
            store.put(Table::Settings, CONNECTION_KEY, stored).unwrap();
            let read = load_connection(&store);
            assert_eq!(read, Err(UserError::ProfileDamaged), "{stored:?}");
        }
        // The built-in bridges chosen, but the application has none of this kind.
        store
            .put(Table::Settings, CONNECTION_KEY, b"webtunnel\n")
            .unwrap();
        let read = load_connection(&store);
        assert_eq!(read, Err(UserError::Bridge(BridgeError::Empty)));
    }

    #[test]
    fn bridges_saved_by_plan_2_are_read() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir);
        assert_eq!(load_connection(&store), Ok(None));
        let config = bridges(BridgeKind::WebTunnel);
        // As plan 2 wrote them.
        let stored = format!("webtunnel\n{}", config.lines().join("\n"));
        store
            .put(Table::Settings, b"bridges", stored.as_bytes())
            .unwrap();
        assert_eq!(
            load_connection(&store),
            Ok(Some(Connection::Bridges(config)))
        );
    }
}
