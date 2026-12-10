//! Store-owned proof of intentionally discarded archive ordinals, not custody.

use std::{fs, io, path::Path};

use crate::{
    Boundary, BoxReference, BoxSequence, ErrorKind, FaultInjector, Operation, StoreError,
    box_files::{
        BOXES_DIR, TEMP, ensure_directory, publish_file_with_cut, reach, read_data, unlink_synced,
    },
    platform,
};

const MAGIC: &[u8; 8] = b"AGRETIR1";
const FIXED_BYTES: usize = MAGIC.len() + 32;
const RANGE_BYTES: usize = 16;
const DIRECTORY: &str = "retired";
const RECORD: &str = "ordinals";

#[derive(Default)]
pub(crate) struct OrdinalProof {
    ranges: Vec<(u64, u64)>,
    covered: u64,
}

impl OrdinalProof {
    pub(crate) fn open(store: &Path) -> Result<Self, StoreError> {
        let path = store.join(BOXES_DIR).join(DIRECTORY);
        platform::open_directory(&path).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                corrupt()
            } else {
                StoreError::io("open ordinal proof directory", err)
            }
        })?;
        for entry in fs::read_dir(&path).map_err(|err| StoreError::io("list ordinal proof", err))? {
            let name = entry
                .map_err(|err| StoreError::io("inspect ordinal proof entry", err))?
                .file_name();
            if name != RECORD && name != TEMP {
                return Err(corrupt());
            }
        }
        Self::decode(&read_data(&path.join(RECORD), None)?)
    }

    pub(crate) fn create(store: &Path) -> Result<Self, StoreError> {
        let boxes = store.join(BOXES_DIR);
        ensure_directory(&boxes, store)?;
        let proof = Self::default();
        proof.publish(&boxes, |_| Ok(()))?;
        Ok(proof)
    }

    pub(crate) fn remove_staging(boxes: &Path) -> Result<(), StoreError> {
        let path = boxes.join(DIRECTORY).join(TEMP);
        match platform::open_file(&path, false) {
            Ok(file) => {
                drop(file);
                unlink_synced(&path)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(StoreError::io("inspect ordinal proof staging", err)),
        }
    }

    pub(crate) fn sync_installed(boxes: &Path) -> Result<(), StoreError> {
        let path = boxes.join(DIRECTORY);
        let dir = platform::open_directory(&path)
            .map_err(|err| StoreError::io("open ordinal proof directory for sync", err))?;
        platform::sync_publication(&dir, &path.join(RECORD))
            .map_err(|err| StoreError::io("sync ordinal proof authority", err))
    }

    pub(crate) fn high_water(&self) -> BoxSequence {
        BoxSequence(self.ranges.last().map_or(0, |&(_, end)| end))
    }

    pub(crate) fn contains(&self, sequence: BoxSequence) -> bool {
        let i = self.ranges.partition_point(|&(_, end)| end < sequence.0);
        self.ranges
            .get(i)
            .is_some_and(|&(start, _)| start <= sequence.0)
    }

    pub(crate) fn completes(&self, observed: usize, high_water: BoxSequence) -> bool {
        // The caller counted only unique, verified ordinals outside proof.
        // All belong to [1, high_water], so cardinality establishes coverage
        // without iterating even a huge range or inventing a missing suffix.
        u64::try_from(observed)
            .ok()
            .and_then(|n| n.checked_add(self.covered))
            == Some(high_water.0)
    }

    pub(crate) fn bytes(&self) -> u64 {
        // Every constructed proof has passed frame-length validation.
        (FIXED_BYTES + self.ranges.len() * RANGE_BYTES) as u64
    }

    pub(crate) fn publish_selected(
        &self,
        boxes: &Path,
        selected: &[BoxReference],
        faults: &mut dyn FaultInjector,
    ) -> Result<Self, StoreError> {
        let next = self.extend(selected)?;
        reach(faults, Operation::BoxCompact, Boundary::Before)?;
        next.publish(boxes, |boundary| match boundary {
            Boundary::During => reach(faults, Operation::BoxCompact, boundary),
            Boundary::After => reach(faults, Operation::BoxCompactReplace, boundary),
            Boundary::Before => unreachable!("publication uses partial write and rename cuts"),
        })?;
        reach(faults, Operation::BoxCompact, Boundary::After)?;
        Ok(next)
    }

    fn publish(
        &self,
        boxes: &Path,
        cut: impl FnMut(Boundary) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        publish_file_with_cut(boxes, &boxes.join(DIRECTORY), RECORD, &self.encode()?, cut)
    }

    fn extend(&self, selected: &[BoxReference]) -> Result<Self, StoreError> {
        let count = selected
            .len()
            .checked_mul(2)
            .and_then(|n| self.ranges.len().checked_add(n))
            .ok_or_else(corrupt)?;
        let mut ranges = Vec::new();
        ranges.try_reserve_exact(count).map_err(|_| allocation())?;
        ranges.extend_from_slice(&self.ranges);
        for reference in selected {
            let admission = reference.admission.0;
            let removal = reference.removal.ok_or_else(corrupt)?.0;
            ranges.extend([(admission, admission), (removal, removal)]);
        }
        ranges.sort_unstable();
        let mut written = 0;
        for read in 0..ranges.len() {
            let (start, end) = ranges[read];
            if written > 0 {
                let (_, last) = &mut ranges[written - 1];
                if start <= *last {
                    return Err(corrupt()); // An ordinal may be retired only once.
                }
                if last.checked_add(1) == Some(start) {
                    *last = end;
                    continue;
                }
            }
            ranges[written] = (start, end);
            written += 1;
        }
        ranges.truncate(written);
        Self::checked(ranges)
    }

    fn checked(ranges: Vec<(u64, u64)>) -> Result<Self, StoreError> {
        Self::frame_len(ranges.len())?;
        let mut previous: Option<u64> = None;
        let mut covered = 0u64;
        for &(start, end) in &ranges {
            if start == 0
                || start > end
                || previous.is_some_and(|last| {
                    last.checked_add(1).is_none_or(|adjacent| start <= adjacent)
                })
            {
                return Err(corrupt());
            }
            covered = covered.checked_add(end - start + 1).ok_or_else(corrupt)?;
            previous = Some(end);
        }
        Ok(Self { ranges, covered })
    }

    fn frame_len(count: usize) -> Result<usize, StoreError> {
        count
            .checked_mul(RANGE_BYTES)
            .and_then(|n| n.checked_add(FIXED_BYTES))
            .ok_or_else(corrupt)
    }

    fn encode(&self) -> Result<Vec<u8>, StoreError> {
        let mut frame = Vec::new();
        frame
            .try_reserve_exact(Self::frame_len(self.ranges.len())?)
            .map_err(|_| allocation())?;
        frame.extend_from_slice(MAGIC);
        for (start, end) in &self.ranges {
            frame.extend_from_slice(&start.to_be_bytes());
            frame.extend_from_slice(&end.to_be_bytes());
        }
        frame.extend_from_slice(&checksum(&frame));
        Ok(frame)
    }

    fn decode(frame: &[u8]) -> Result<Self, StoreError> {
        if frame.len() < FIXED_BYTES
            || !frame.starts_with(MAGIC)
            || !(frame.len() - FIXED_BYTES).is_multiple_of(RANGE_BYTES)
        {
            return Err(corrupt());
        }
        let (data, digest) = frame.split_at(frame.len() - 32);
        if digest != checksum(data) {
            return Err(corrupt());
        }
        let ranges = data[MAGIC.len()..].chunks_exact(RANGE_BYTES);
        let mut decoded = Vec::new();
        decoded
            .try_reserve_exact(ranges.len())
            .map_err(|_| allocation())?;
        for range in ranges {
            decoded.push((
                u64::from_be_bytes(range[..8].try_into().expect("range start width")),
                u64::from_be_bytes(range[8..].try_into().expect("range end width")),
            ));
        }
        Self::checked(decoded)
    }
}

fn checksum(data: &[u8]) -> [u8; 32] {
    blake2b_simd::Params::new()
        .hash_length(32)
        .personal(b"ag retired v1")
        .hash(data)
        .as_bytes()
        .try_into()
        .expect("32-byte digest")
}

fn corrupt() -> StoreError {
    StoreError::new(ErrorKind::Corrupt, "ordinal proof format")
}

fn allocation() -> StoreError {
    StoreError::new(ErrorKind::Io, "allocate ordinal proof")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r1_bounds_are_canonical_with_no_overflow_at_maximum() {
        for ranges in [
            vec![(0, 1)],
            vec![(3, 2)],
            vec![(1, 2), (3, 4)],
            vec![(3, 4), (1, 2)],
            vec![(1, 2), (2, 4)],
            vec![(1, u64::MAX), (u64::MAX, u64::MAX)],
        ] {
            // Check the actual decoder with correctly checksummed malformed bounds.
            let frame = OrdinalProof { ranges, covered: 0 }.encode().unwrap();
            assert_eq!(
                OrdinalProof::decode(&frame).err().unwrap().kind(),
                ErrorKind::Corrupt
            );
        }
        let proof = OrdinalProof::checked(vec![(1, u64::MAX - 1)]).unwrap();
        let proof = OrdinalProof::decode(&proof.encode().unwrap()).unwrap();
        assert!(proof.completes(1, BoxSequence(u64::MAX)));
        assert!(!proof.completes(2, BoxSequence(u64::MAX)));
        assert!(proof.contains(BoxSequence(u64::MAX - 1)));
        assert!(!proof.contains(BoxSequence(u64::MAX)));
    }
}
