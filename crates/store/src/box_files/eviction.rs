//! Temporary, image-owned removal decisions. The canonical path stays live
//! until the owner installs, then becomes the ordinary R1 tombstone.

use super::*;

pub(super) const SUFFIX: &str = ".evict";
pub(super) const FRAME_BYTES: usize = REMOVAL_BYTES + 8 + 32;

pub(super) fn path_name(key: BoxKey) -> String {
    format!("{}{SUFFIX}", hex_digest(key.digest))
}

pub(super) fn encode(file: BoxFile, removed: BoxSequence, owner: Transaction) -> [u8; FRAME_BYTES] {
    let mut bytes = [0; FRAME_BYTES];
    let (data, checksum) = bytes.split_at_mut(REMOVAL_BYTES + 8);
    data[..REMOVAL_BYTES].copy_from_slice(&Record::removal_bytes(file, removed));
    data[REMOVAL_BYTES..].copy_from_slice(&owner.0.to_be_bytes());
    checksum.copy_from_slice(&record_checksum(file.key, data));
    bytes
}

pub(super) fn decode(bytes: &[u8], key: BoxKey) -> Result<(Transaction, BoxReference), StoreError> {
    if bytes.len() != FRAME_BYTES {
        return Err(corrupt("eviction frame"));
    }
    let (data, checksum) = bytes.split_at(REMOVAL_BYTES + 8);
    if checksum != record_checksum(key, data) {
        return Err(corrupt("eviction integrity"));
    }
    let owner = Transaction(u64::from_be_bytes(
        data[REMOVAL_BYTES..].try_into().expect("owner width"),
    ));
    if owner.0 == 0 {
        return Err(corrupt("zero eviction owner"));
    }
    match Record::decode(&data[..REMOVAL_BYTES], key)? {
        Record::Reference(reference) if reference.removal.is_some() => Ok((owner, *reference)),
        _ => Err(corrupt("eviction without removal")),
    }
}

impl BoxFiles {
    pub(super) fn finalize_eviction(
        &self,
        removed: BoxReference,
        cut: &mut impl FnMut(CutPoint) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let point = |boundary| CutPoint {
            operation: Operation::BoxEvictionRetire,
            boundary,
        };
        let bucket = self.bucket(removed.key.expires);
        cut(point(Boundary::Before))?;
        let file = BoxFile {
            key: removed.key,
            header: removed.header,
            body: removed.body,
            admission: removed.admission,
            file_bytes: 0,
        };
        publish_file(
            &self.refs,
            &bucket,
            &hex_digest(removed.key.digest),
            &Record::removal_bytes(file, removed.removal.expect("eviction ordinal")),
            || Ok(()),
        )?;
        // Retirement now has the ordinary canonical tombstone, independent
        // of the temporary owner's record. This also covers retry on reopen.
        cut(point(Boundary::During))?;
        let marker = bucket.join(path_name(removed.key));
        Self::discard_inactive(&[marker], &[bucket])?;
        cut(point(Boundary::After))
    }
}
