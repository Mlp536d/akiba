use akiba_store::record::Table;
use akiba_store::store::{EncryptedStore, StoreTxn};
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;
use zeroize::Zeroizing;

use crate::MlsError;

/// Snapshot entries, borrowed from the provider or from the saved bytes.
type Entries<'a> = Vec<(&'a [u8], &'a [u8])>;

/// Length of `n` as a postcard varint.
fn varint_len(n: usize) -> usize {
    let bits = usize::BITS - n.leading_zeros();
    (bits.max(1) as usize).div_ceil(7)
}

/// The provider's whole storage (group secrets included), postcard-encoded as
/// entries sorted by key. Written into a buffer of the exact size, so no
/// unwiped copy is left behind by a reallocation.
pub fn snapshot(provider: &Provider) -> Result<Zeroizing<Vec<u8>>, MlsError> {
    // A lock poisoned by a panic in OpenMLS means a half-written state.
    let values = provider
        .storage()
        .values
        .read()
        .map_err(|_| MlsError::Broken)?;
    let mut entries: Entries<'_> = values
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();
    entries.sort_unstable_by(|a, b| a.0.cmp(b.0));
    let size = varint_len(entries.len())
        + entries
            .iter()
            .map(|(k, v)| varint_len(k.len()) + k.len() + varint_len(v.len()) + v.len())
            .sum::<usize>();
    let mut out = Zeroizing::new(vec![0u8; size]);
    let used = postcard::to_slice(&entries, out.as_mut_slice())
        .map_err(|_| MlsError::Internal)?
        .len();
    if used != size {
        return Err(MlsError::Internal);
    }
    Ok(out)
}

/// A provider holding the storage of `bytes`, as written by [`snapshot`].
/// Strict: trailing bytes, or keys not strictly increasing, are `Damaged`.
pub fn restore(bytes: &[u8]) -> Result<Provider, MlsError> {
    let (entries, rest): (Entries<'_>, &[u8]) =
        postcard::take_from_bytes(bytes).map_err(|_| MlsError::Damaged)?;
    if !rest.is_empty() || !entries.windows(2).all(|w| w[0].0 < w[1].0) {
        return Err(MlsError::Damaged);
    }
    let provider = Provider::new().map_err(|_| MlsError::Internal)?;
    {
        let mut values = provider
            .storage()
            .values
            .write()
            .map_err(|_| MlsError::Internal)?;
        values.reserve(entries.len());
        for (key, value) in entries {
            values.insert(key.to_vec(), value.to_vec());
        }
    }
    Ok(provider)
}

/// Seals the provider's storage as one record of table `MlsState`.
pub fn save_group(
    txn: &mut StoreTxn<'_>,
    key: &[u8; 32],
    provider: &Provider,
) -> Result<(), MlsError> {
    txn.put(Table::MlsState, key, &snapshot(provider)?)?;
    Ok(())
}

/// The provider saved under `key`, if any.
pub fn load_group(store: &EncryptedStore, key: &[u8; 32]) -> Result<Option<Provider>, MlsError> {
    store
        .get(Table::MlsState, key)?
        .map(|bytes| restore(&bytes))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::varint_len;

    #[test]
    fn varint_lengths_match_postcard() {
        for n in [
            0usize,
            1,
            127,
            128,
            16_383,
            16_384,
            2_097_151,
            2_097_152,
            u32::MAX as usize,
        ] {
            let encoded = postcard::to_allocvec(&(n as u64)).unwrap();
            assert_eq!(varint_len(n), encoded.len(), "n = {n}");
        }
    }
}
