//! A durable calendar decision reserves the exact removal ordinals before any
//! canonical reference changes. The admission fence is local, not a wall floor.
use super::*;

pub(super) const DIRECTORY: &str = "expiry";
const MAGIC: &[u8; 8] = b"AGEXPIR1";
const WIDTH: usize = 96;

#[derive(Clone, Copy)]
struct Wave {
    through: u64,
    fence: BoxSequence,
    count: u64,
    membership: [u8; 32],
}

impl Wave {
    fn end(self) -> Result<u64, StoreError> {
        self.fence
            .0
            .checked_add(self.count)
            .filter(|_| self.count != 0)
            .ok_or_else(|| corrupt("expiry ordinal range"))
    }

    fn encode(self) -> [u8; WIDTH] {
        let mut frame = [0; WIDTH];
        frame[..8].copy_from_slice(MAGIC);
        frame[8..16].copy_from_slice(&self.through.to_be_bytes());
        frame[16..24].copy_from_slice(&self.fence.0.to_be_bytes());
        frame[24..32].copy_from_slice(&self.count.to_be_bytes());
        frame[32..64].copy_from_slice(&self.membership);
        let checksum = box_body_hash(&frame[..64]);
        frame[64..].copy_from_slice(&checksum);
        frame
    }

    fn decode(bytes: &[u8], fence: u64) -> Result<Self, StoreError> {
        if bytes.len() != WIDTH
            || &bytes[..8] != MAGIC
            || bytes[64..] != box_body_hash(&bytes[..64])
        {
            return Err(corrupt("expiry watermark integrity"));
        }
        let number =
            |at| u64::from_be_bytes(bytes[at..at + 8].try_into().expect("watermark width"));
        let wave = Self {
            through: number(8),
            fence: BoxSequence(number(16)),
            count: number(24),
            membership: bytes[32..64].try_into().expect("watermark width"),
        };
        wave.end()?;
        if wave.fence.0 != fence {
            return Err(corrupt("expiry watermark filename"));
        }
        Ok(wave)
    }

    fn covers(self, reference: &BoxReference) -> bool {
        reference.key.expires <= self.through && reference.admission <= self.fence
    }
}

fn membership(references: impl IntoIterator<Item = BoxReference>) -> [u8; 32] {
    let mut hash = blake2b_simd::Params::new().hash_length(32).to_state();
    for reference in references {
        hash.update(&reference.key.expires.to_be_bytes());
        hash.update(&reference.key.digest);
        hash.update(&reference.admission.0.to_be_bytes());
    }
    hash.finalize().as_bytes().try_into().expect("digest width")
}

#[derive(Default)]
pub(super) struct Expiry {
    waves: BTreeMap<u64, VecDeque<BoxReference>>,
    staging: bool,
}
use std::collections::VecDeque;

impl Expiry {
    pub(super) fn has_cleanup(&self) -> bool {
        !self.waves.is_empty()
    }

    pub(super) fn recover(
        &mut self,
        refs: &Path,
        records: &mut [ScanRecord],
    ) -> Result<(), StoreError> {
        let path = refs.join(DIRECTORY);
        if !inspect_optional_directory(&path)? {
            return Ok(());
        }
        let mut waves = BTreeMap::new();
        for entry in read_directory(&path)? {
            let entry = entry.map_err(|err| io_error("read expiry watermark name", err))?;
            let name = entry.file_name();
            if name == TEMP {
                self.staging = true;
                continue;
            }
            let fence = name
                .to_str()
                .and_then(|name| name.parse::<u64>().ok().filter(|n| n.to_string() == name))
                .ok_or_else(|| corrupt("expiry watermark filename"))?;
            let wave = Wave::decode(&read_data(&entry.path(), Some(WIDTH))?, fence)?;
            waves.insert(fence, wave);
        }
        let mut previous = 0;
        for (&fence, &wave) in &waves {
            if fence < previous {
                return Err(corrupt("overlapping expiry waves"));
            }
            let last = wave.end()?;
            previous = last;
            let mut covered: Vec<_> = records
                .iter_mut()
                .filter_map(|slot| {
                    let reference = match slot {
                        ScanRecord::Live(reference, _) if wave.covers(reference) => *reference,
                        ScanRecord::Removed(reference)
                            if reference
                                .removal
                                .is_some_and(|n| n.0 > fence && n.0 <= last) =>
                        {
                            *reference
                        }
                        _ => return None,
                    };
                    Some((reference, slot))
                })
                .collect();
            covered.sort_unstable_by_key(|(reference, _)| reference.key);
            if covered.len() as u64 != wave.count
                || membership(covered.iter().map(|(reference, _)| *reference)) != wave.membership
            {
                return Err(corrupt("expiry watermark membership"));
            }
            let mut pending = VecDeque::new();
            for (i, (mut reference, slot)) in covered.into_iter().enumerate() {
                let removal = BoxSequence(fence + 1 + i as u64);
                if !wave.covers(&reference) || reference.removal.is_some_and(|old| old != removal) {
                    return Err(corrupt("expiry watermark ordinal"));
                }
                if reference.removal.is_none() {
                    reference.header.own_commit = None;
                    reference.removal = Some(removal);
                    pending.push_back(reference);
                    *slot = ScanRecord::Removed(reference);
                }
            }
            self.waves.insert(fence, pending);
        }
        Ok(())
    }

    pub(super) fn sync_recovered(&mut self, refs: &Path) -> Result<(), StoreError> {
        // Reassert a replacement visible after process exit but before its
        // publication barrier. Body recovery may use it as authority.
        if self.has_cleanup() || self.staging {
            let path = refs.join(DIRECTORY);
            let directory = open_directory(&path)?;
            #[cfg(unix)]
            platform::sync_directory(&directory)
                .map_err(|e| io_error("sync expiry authority", e))?;
            #[cfg(windows)]
            for fence in self.waves.keys() {
                platform::sync_publication(&directory, &path.join(fence.to_string()))
                    .map_err(|e| io_error("sync expiry authority", e))?;
            }
            if self.staging {
                unlink_synced(&path.join(TEMP))?;
                self.staging = false;
            }
        }
        Ok(())
    }
}

/// Exact metadata from one published watermark, in removal ordinal order.
#[doc(hidden)]
pub struct ExpiryDecision {
    pub through: u64,
    pub fence: BoxSequence,
    pub retired: Vec<BoxFile>,
}

impl BoxFiles {
    pub(crate) fn has_expiry_cleanup(&self) -> bool {
        self.expiry.has_cleanup()
    }

    pub(crate) fn decide_expiry(
        &mut self,
        now: u64,
        faults: &mut dyn FaultInjector,
    ) -> Result<Option<ExpiryDecision>, StoreError> {
        let due: Vec<_> = self
            .index
            .values()
            .take_while(|file| file.key.expires <= now)
            .copied()
            .collect();
        if due.is_empty() {
            return Ok(None);
        }
        let wave = Wave {
            through: now,
            fence: self.high_water,
            count: due.len() as u64,
            membership: membership(due.iter().copied().map(BoxReference::from)),
        };
        wave.end()?;
        let operation = Operation::BoxRemove;
        reach(faults, operation, Boundary::Before)?;
        publish_file(
            &self.refs,
            &self.refs.join(DIRECTORY),
            &wave.fence.0.to_string(),
            &wave.encode(),
            || reach(faults, operation, Boundary::During),
        )?;
        reach(faults, operation, Boundary::After)?;
        let mut pending = VecDeque::new();
        for (i, file) in due.iter().copied().enumerate() {
            let mut reference = BoxReference {
                removal: Some(BoxSequence(wave.fence.0 + 1 + i as u64)),
                ..file.into()
            };
            reference.header.own_commit = None;
            self.detach_reference(file, reference);
            self.queue_unused_body(file.body, false);
            pending.push_back(reference);
        }
        self.expiry.waves.insert(wave.fence.0, pending);
        Ok(Some(ExpiryDecision {
            through: wave.through,
            fence: wave.fence,
            retired: due,
        }))
    }

    pub(crate) fn sweep_expiry(
        &mut self,
        budget: usize,
        faults: &mut dyn FaultInjector,
    ) -> Result<(), StoreError> {
        self.sweep_expiry_at_barrier(budget, faults, &mut |_| Ok(()))
    }

    fn sweep_expiry_at_barrier(
        &mut self,
        budget: usize,
        faults: &mut dyn FaultInjector,
        observe: &mut impl FnMut(group::GroupCut<'_>) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let mut phase = group::Phase::new(group::GroupPhase::References);
        let operation = Operation::ExpiryMaterialize;
        let mut work = 0;
        let mut complete = Vec::new();
        for (&fence, pending) in &mut self.expiry.waves {
            while work < budget {
                let Some(reference) = pending.pop_front() else {
                    break;
                };
                if work == 0 {
                    reach(faults, operation, Boundary::Before)?;
                }
                let file = BoxFile {
                    key: reference.key,
                    header: reference.header,
                    body: reference.body,
                    admission: reference.admission,
                    file_bytes: 0,
                };
                phase.publish(
                    &reference_bucket(&self.refs, file.key.expires),
                    &hex_digest(file.key.digest),
                    &Record::removal_bytes(file, reference.removal.expect("expiry ordinal")),
                    operation,
                    &mut |cut| {
                        if work == 0 && matches!(cut, group::GroupCut::Replaced(..)) {
                            reach(faults, operation, Boundary::During)?;
                        }
                        Ok(())
                    },
                )?;
                work += 1;
            }
            if pending.is_empty() {
                complete.push(fence);
            }
            if work == budget {
                break;
            }
        }
        phase.finish(&self.refs, observe)?;
        if work > 0 {
            reach(faults, operation, Boundary::After)?;
        }
        // Loss or reappearance of a watermark now gives the same canonical
        // history. Do not permit R1 proof compaction until this barrier.
        let mut batch = crate::cleanup::UnlinkBatch::default();
        for fence in complete {
            batch.unlink(&self.refs.join(DIRECTORY).join(fence.to_string()))?;
            self.expiry.waves.remove(&fence);
        }
        batch.sync()
    }
}

#[cfg(all(test, unix))]
#[test]
fn r3_a_same_hour_expiry_wave_syncs_one_reference_bucket() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("store");
    platform::create_directory(&root).unwrap();
    let (mut boxes, _) = BoxFiles::open(&root, None, []).unwrap();
    let bytes = b"one body with separate exact receipt expiries";
    let hash = box_body_hash(bytes);
    boxes.put_body(hash, bytes, || Ok(())).unwrap();
    for n in 0..200u64 {
        boxes
            .put_reference(
                BoxHeader {
                    own_commit: None,
                    role: BoxRole::Tenant,
                    protocol_id: [n as u8; 32],
                    shelf: [2; 34],
                    placement: [3; 34],
                    expires: REF_BUCKET_SECS + n,
                    conversation: None,
                    ring: [0; 9],
                },
                hash,
            )
            .unwrap();
    }
    let mut faults = |_| Ok(());
    let decision = boxes
        .decide_expiry(REF_BUCKET_SECS + 199, &mut faults)
        .unwrap()
        .unwrap();
    assert_eq!(decision.retired.len(), 200);
    let mut synced = Vec::new();
    boxes
        .sweep_expiry_at_barrier(usize::MAX, &mut faults, &mut |event| {
            if let group::GroupCut::DirectorySynced(group::GroupPhase::References, path) = event {
                synced.push(path.to_owned());
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(synced, [boxes.bucket(REF_BUCKET_SECS)]);
}
