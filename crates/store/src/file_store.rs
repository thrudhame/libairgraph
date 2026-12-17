//! Exclusive file-store ownership and fail-closed recovery.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
};
use zeroize::Zeroizing;

use crate::{
    Boundary, BoxFile, BoxHeader, BoxKey, BoxReference, BoxSequence, BoxWarning, BoxWrite,
    Committed, CommittedRef, CutPoint, DurableBytes, DurableReceipt, ErrorKind, FactRoot,
    FactUpdate, FaultInjector, Operation, OwnCommit, Position, ReceiptCheckpoint, Recovery,
    RecoveryMetadata, Reservation, StoreError, StoreLimits, StoreUsage, Transaction, box_body_hash,
    box_files::{
        BOXES_DIR, BoxFiles, VerifyOpenBody,
        group::{GroupCut, GroupPhase},
    },
    fact_files::{FactFiles, PreparedFacts},
    journal::{self, Image, ImageLengths, Pending},
    ordinal_proof::OrdinalProof,
    platform,
    receipt_files::{Patch, ReceiptFiles},
};

const CURRENT: &str = "current.agstore";
const STAGING: &str = "current.next";
const LOCK: &str = "store.lock";

/// Existing never creates state. Create requires an absent directory, including
/// after a failed/incomplete creation; the caller must not silently mint again.
pub enum OpenMode {
    Existing,
    Create(DurableBytes),
    /// Fresh format-5 store with a required receipt authority. No migration.
    CreateWithReceipts(DurableBytes),
    /// Fresh runtime format with both receipt and ordinal proof authorities.
    CreateWithOrdinalProof(DurableBytes),
}

/// One opaque checkpoint and the archive inputs owned by its image install.
pub struct ArchiveCheckpoint<'a> {
    pub state: DurableBytes,
    pub facts: FactUpdate<'a>,
    pub writes: &'a [BoxWrite<'a>],
    /// Existing reference keys, ascending by admission, activated only by this image.
    pub removals: &'a [BoxKey],
}

#[derive(Clone, Copy)]
pub enum CheckpointLimit {
    /// Logical bytes across the installed store after sweeping.
    Logical(u64),
    /// Available bytes for staging the admission and one more image.
    Staging(u64),
}

impl From<u64> for CheckpointLimit {
    fn from(bytes: u64) -> Self {
        Self::Logical(bytes)
    }
}

impl ArchiveCheckpoint<'_> {
    fn without_writes(state: DurableBytes, facts: FactUpdate<'_>) -> ArchiveCheckpoint<'_> {
        ArchiveCheckpoint {
            state,
            facts,
            writes: &[],
            removals: &[],
        }
    }
}

pub struct FileStore {
    root: PathBuf,
    directory: File,
    image: Option<Image>,
    lengths: ImageLengths,
    boxes: Option<BoxFiles>,
    facts: FactFiles,
    receipts: Option<ReceiptFiles>,
    image_synced: bool,
    box_warnings: Vec<BoxWarning>,
    faults: Box<dyn FaultInjector>,
    lock: Arc<platform::StoreLock>,
}

impl FileStore {
    /// Install a cutpoint after startup so tests can isolate a live write group.
    #[cfg(feature = "test-store-faults")]
    #[doc(hidden)]
    pub fn set_test_faults(&mut self, faults: Box<dyn FaultInjector>) {
        self.faults = faults;
    }

    pub fn open(path: impl AsRef<Path>, mode: OpenMode) -> Result<Self, StoreError> {
        Self::open_with_faults(path, mode, Box::new(no_fault))
    }

    /// Check the caller-owned runtime schema under the exclusive lock before
    /// repairing the archive, removing scratch, or cancelling a reservation.
    pub fn open_for_schema(
        path: impl AsRef<Path>,
        mode: OpenMode,
        schema: u32,
    ) -> Result<Self, StoreError> {
        Self::open_checked(
            path.as_ref(),
            mode,
            Some(schema),
            Box::new(no_fault),
            |_| None::<fn(Vec<u8>, &[BoxFile])>,
        )
    }

    /// As `open_for_schema`, also lend each hash-checked body with its candidate
    /// references to a caller verifier. Prepare may inspect the installed image
    /// and facts (not the not-yet-open catalog); return one verdict per input
    /// reference, in input order. Verdicts never change catalog repair or custody.
    /// Both callbacks must defer external effects until open succeeds and the
    /// caller applies the verdicts to its live references in its own order.
    pub fn open_for_schema_with_box_verifier<V, F>(
        path: impl AsRef<Path>,
        mode: OpenMode,
        schema: u32,
        prepare: impl FnOnce(&Self) -> F,
    ) -> Result<(Self, BTreeMap<BoxKey, V>), StoreError>
    where
        F: FnMut(Vec<u8>, &[BoxFile]) -> Vec<V>,
    {
        let mut verdicts = BTreeMap::new();
        let output = &mut verdicts;
        let store = Self::open_checked(
            path.as_ref(),
            mode,
            Some(schema),
            Box::new(no_fault),
            |store| {
                let mut verify = prepare(store);
                Some(move |body: Vec<u8>, refs: &[BoxFile]| {
                    let answers = verify(body, refs);
                    assert_eq!(
                        answers.len(),
                        refs.len(),
                        "one verifier verdict per reference"
                    );
                    output.extend(refs.iter().map(|file| file.key).zip(answers));
                })
            },
        )?;
        Ok((store, verdicts))
    }

    /// Compatibility entry point; legacy limits are not applied.
    pub fn open_exclusive(
        path: impl AsRef<Path>,
        mode: OpenMode,
        _limits: StoreLimits,
    ) -> Result<Self, StoreError> {
        Self::open(path, mode)
    }

    /// Compatibility entry point; legacy limits are not applied.
    pub fn open_exclusive_with_faults(
        path: impl AsRef<Path>,
        mode: OpenMode,
        _limits: StoreLimits,
        faults: Box<dyn FaultInjector>,
    ) -> Result<Self, StoreError> {
        Self::open_with_faults(path, mode, faults)
    }

    /// Explicit diagnostic hook, not a production environment-variable switch.
    pub fn open_with_faults(
        path: impl AsRef<Path>,
        mode: OpenMode,
        faults: Box<dyn FaultInjector>,
    ) -> Result<Self, StoreError> {
        Self::open_checked(path.as_ref(), mode, None, faults, |_| {
            None::<fn(Vec<u8>, &[BoxFile])>
        })
    }

    fn open_checked<F>(
        path: &Path,
        mode: OpenMode,
        schema: Option<u32>,
        faults: Box<dyn FaultInjector>,
        prepare: impl FnOnce(&Self) -> Option<F>,
    ) -> Result<Self, StoreError>
    where
        F: FnMut(Vec<u8>, &[BoxFile]),
    {
        fn check_schema(state: &DurableBytes, schema: Option<u32>) -> Result<(), StoreError> {
            if schema.is_some_and(|expected| state.schema() != expected) {
                return Err(StoreError::new(
                    ErrorKind::UnsupportedVersion,
                    "runtime schema",
                ));
            }
            Ok(())
        }
        let root = path.to_path_buf();
        let with_proof = matches!(&mode, OpenMode::CreateWithOrdinalProof(_));
        let with_receipts = with_proof || matches!(&mode, OpenMode::CreateWithReceipts(_));
        let initial = match mode {
            OpenMode::Create(state)
            | OpenMode::CreateWithReceipts(state)
            | OpenMode::CreateWithOrdinalProof(state) => {
                check_schema(&state, schema)?;
                let mut image = Image::initial(state);
                image.receipt_core = with_receipts.then_some(0);
                image.ordinal_proof = with_proof;
                journal::validate(&image)?;
                platform::create_directory(&root).map_err(|e| path_error("create directory", e))?;
                Some(image)
            }
            OpenMode::Existing => None,
        };
        let directory =
            platform::open_directory(&root).map_err(|e| path_error("open directory", e))?;
        let lock = platform::StoreLock::acquire(
            platform::open_file(&root.join(LOCK), initial.is_some())
                .map_err(|error| path_error("open lock", error))?,
        )?;
        inspect_layout(&root)?;
        if initial.is_some() {
            lock.sync()?;
        }
        let creating = initial.is_some();
        let (mut image, lengths) = match initial {
            Some(image) => (image, ImageLengths::default()),
            None => read_image(&root)?,
        };
        check_schema(&image.current.state, schema)?;
        let installed = image.current.transaction_high_water;
        // Validate the required authority before recovery can mutate anything.
        let proof = if image.ordinal_proof {
            Some(if creating {
                OrdinalProof::create(&root)?
            } else {
                OrdinalProof::open(&root)?
            })
        } else {
            None
        };
        let mut facts = FactFiles::open(&root, image.fact_root)?;
        let receipts = if let Some(core) = image.receipt_core {
            let base = ReceiptCheckpoint {
                image: lengths.checksum,
                store: installed,
            };
            let (files, transaction, core) =
                ReceiptFiles::open(&root, creating, base, core, &mut facts)?;
            image.current.transaction_high_water = transaction;
            image.receipt_core = Some(core);
            Some(files)
        } else {
            None
        };
        let mut store = Self {
            root,
            directory,
            lock: Arc::new(lock),
            image: Some(image),
            lengths,
            boxes: None,
            facts,
            receipts,
            image_synced: false,
            box_warnings: Vec::new(),
            faults,
        };
        if creating {
            let initial = store.active()?.clone();
            store.persist(initial, None, None)?;
            #[cfg(unix)]
            platform::sync_created_parent(&store.root)
                .map_err(|e| StoreError::io("sync created parent", e))?;
        } else {
            // A process can leave the new current visible before its parent
            // sync. Make that physical choice durable before archive recovery
            // removes dependencies or another image can advance the fence.
            store.sync_image_authority()?;
        }
        let mut verify = prepare(&store);
        let (boxes, warnings) = BoxFiles::open_with_verifier(
            &store.root,
            proof,
            store
                .active()?
                .current
                .outbox
                .iter()
                .map(|record| record.body),
            installed,
            verify.as_mut().map(|f| f as &mut VerifyOpenBody<'_>),
        )?;
        if !creating {
            // A staged image is NEVER read or promoted. Reject incompatible
            // installed images or references before unlinking stale scratch.
            store.remove_staging()?;
            store.facts.remove_staging()?;
            if let Some(receipts) = &store.receipts {
                receipts.remove_staging()?;
            }
        }
        store.boxes = Some(boxes);
        store.box_warnings = warnings;
        if let Some(pending) = &store.active()?.pending {
            store.cancel_reserved(pending.reservation)?;
        }
        Ok(store)
    }

    /// Compatibility entry point; legacy limits are not applied.
    pub fn open_boxes(
        &mut self,
        _disk_cap: u64,
        _max_box_bytes: usize,
        now: u64,
    ) -> Result<Vec<BoxWarning>, StoreError> {
        self.recover_boxes(now)
    }

    /// Expire ordinary holdings at the caller's time and drain archive
    /// recovery warnings. Live journal hashes are protected independently.
    pub fn recover_boxes(&mut self, now: u64) -> Result<Vec<BoxWarning>, StoreError> {
        self.expire_boxes(now)?;
        Ok(std::mem::take(&mut self.box_warnings))
    }

    /// Startup selects the calendar decision but leaves canonical reference
    /// materialization to the existing exclusive owner's service turns.
    pub fn recover_boxes_sliced(&mut self, now: u64) -> Result<Vec<BoxWarning>, StoreError> {
        self.decide_box_expiry(now)?;
        Ok(std::mem::take(&mut self.box_warnings))
    }

    pub fn box_files(&self) -> Result<impl Iterator<Item = BoxFile> + '_, StoreError> {
        Ok(self.boxes()?.files())
    }

    /// Distinct bodies held only for external owners, without walking references.
    pub fn external_holding_body_count(&self) -> Result<usize, StoreError> {
        Ok(self.boxes()?.external_holding_body_count())
    }

    /// Earliest live reference deadline, without inspecting bodies or disk.
    #[doc(hidden)]
    pub fn next_box_expiry(&self) -> Result<Option<u64>, StoreError> {
        Ok(self.box_files()?.next().map(|file| file.key.expires))
    }

    /// Verified local reference facts in admission order. A removed reference
    /// cannot be read via its key and does not keep a body available.
    pub fn box_reference_history(&self) -> Result<Vec<BoxReference>, StoreError> {
        Ok(self.boxes()?.history())
    }

    pub fn box_reference_high_water(&self) -> Result<BoxSequence, StoreError> {
        Ok(self.boxes()?.high_water())
    }

    /// Whether this local format requires proof-backed history, even if
    /// damage prevents the store from returning a complete timeline.
    pub fn requires_ordinal_proof(&self) -> Result<bool, StoreError> {
        Ok(self.boxes()?.has_proof())
    }

    /// Legacy formats only. Reclaim removals at or before the caller's oldest retained cut. The
    /// caller proves that no earlier cut is still needed. A cut at the removal
    /// already excludes that reference. Compaction cannot lower high-water.
    pub fn compact_box_references(&mut self, oldest_cut: BoxSequence) -> Result<(), StoreError> {
        if self.boxes()?.has_proof() {
            return Err(invalid("ordinal proof requires exact removal selection"));
        }
        if oldest_cut > self.box_reference_high_water()? {
            return Err(invalid("reference compaction cut beyond high-water"));
        }
        let boxes = self.boxes.as_mut().expect("open boxes");
        let result = boxes.compact(oldest_cut, self.faults.as_mut());
        self.retire_on_error(result)
    }

    /// Verified high-water and surviving lifetimes, ordered by admission.
    /// `None` means the format has no proof, or observed damage makes an exact
    /// timeline unavailable. This makes no claim about an unobserved lost suffix.
    pub fn complete_box_reference_history(
        &self,
    ) -> Result<Option<(BoxSequence, Vec<BoxReference>)>, StoreError> {
        Ok(self.boxes()?.complete_history())
    }

    #[doc(hidden)]
    pub fn track_box_reference_deltas(&mut self, enabled: bool) -> Result<(), StoreError> {
        self.active()?;
        self.boxes_mut().track_reference_deltas(enabled);
        Ok(())
    }

    #[doc(hidden)]
    pub fn take_box_reference_delta(
        &mut self,
        from: BoxSequence,
    ) -> Result<Option<crate::BoxReferenceDelta>, StoreError> {
        self.active()?;
        Ok(self.boxes_mut().take_reference_delta(from))
    }

    #[doc(hidden)]
    pub fn retired_box_references(
        &self,
    ) -> Result<impl Iterator<Item = &BoxReference>, StoreError> {
        Ok(self.boxes()?.removed_references())
    }

    /// Publish the discard proof before reclaiming these complete lifetimes.
    /// The caller selects distinct removal ordinals and proves their
    /// eligibility. Already-discarded ordinals are a no-op. Legacy formats and
    /// incomplete timelines cannot compact. Live references and bodies are
    /// unchanged by this call.
    pub fn compact_retired_box_references(
        &mut self,
        removals: &[BoxSequence],
    ) -> Result<(), StoreError> {
        self.retire_proved_box_references(removals)?;
        let boxes = self.boxes.as_mut().expect("open boxes");
        let result = boxes.sweep_tombstones(usize::MAX, self.faults.as_mut());
        self.retire_on_error(result)
    }

    /// Install the verified proof now; the owner can reclaim the superseded
    /// tombstones on its ordinary bounded cleanup turns.
    pub fn retire_proved_box_references(
        &mut self,
        removals: &[BoxSequence],
    ) -> Result<(), StoreError> {
        let selected = self.boxes()?.select_retired(removals)?;
        let boxes = self.boxes.as_mut().expect("open boxes");
        let result = boxes.compact_selected(&selected, self.faults.as_mut());
        self.retire_on_error(result)
    }

    pub fn used_box_bytes(&self) -> Result<u64, StoreError> {
        let usage = self.usage()?;
        Ok(usage.body_bytes + usage.reference_bytes)
    }

    pub fn usage(&self) -> Result<StoreUsage, StoreError> {
        self.usage_with_group_bytes(
            self.facts.bytes,
            self.receipts.as_ref().map_or(0, |r| r.bytes),
        )
    }

    /// The exact measuring line excludes already unreachable files. Their
    /// deletion may take later service turns and cannot change an admission.
    pub fn post_sweep_usage(&self) -> Result<StoreUsage, StoreError> {
        let facts = self.facts.bytes_after(None).ok_or_else(usage_overflow)?;
        let receipts = self.receipts.as_ref().map_or(0, ReceiptFiles::live_bytes);
        self.usage_with_group_bytes(facts, receipts)
    }

    fn usage_with_group_bytes(&self, facts: u64, receipts: u64) -> Result<StoreUsage, StoreError> {
        let (body_bytes, body_count, reference_count, reference_bytes) = self.boxes()?.counts()?;
        let reference_bytes = reference_bytes
            .checked_add(facts)
            .and_then(|n| n.checked_add(receipts))
            .ok_or_else(usage_overflow)?;
        let total_bytes = self
            .lengths
            .frame
            .checked_add(body_bytes)
            .and_then(|n| n.checked_add(reference_bytes))
            .ok_or_else(usage_overflow)?;
        Ok(StoreUsage {
            image_bytes: self.lengths.frame - self.lengths.journal,
            journal_bytes: self.lengths.journal,
            body_bytes,
            body_count,
            reference_bytes,
            reference_count,
            total_bytes,
        })
    }

    /// Installed FactRoot before any receipts anchored to this image.
    pub fn reference_fact_root(&self) -> Result<Option<FactRoot>, StoreError> {
        Ok(self.active()?.fact_root)
    }

    /// Borrow the verified effective projection, including selected receipts.
    /// Rows are in byte-key order, not on-disk suffix order.
    pub fn reference_facts(&self) -> Result<impl Iterator<Item = (&[u8], &[u8])>, StoreError> {
        self.active()?;
        Ok(self.facts.rows())
    }

    /// Borrow one verified effective row without scanning the projection.
    pub fn reference_fact(&self, key: &[u8]) -> Result<Option<&[u8]>, StoreError> {
        self.active()?;
        Ok(self.facts.row(key))
    }

    /// Reclaim only groups unreachable from the installed root. Call after
    /// recovery when retrying a compaction interrupted before reclamation.
    pub fn prune_reference_facts(&mut self) -> Result<(), StoreError> {
        self.active()?;
        // A process may have exited after replacing the image, but before its
        // parent sync. Do not remove that previous image's dependencies until
        // we have reasserted the installed authority's publication boundary.
        self.sync_image_authority()?;
        self.prune_synced_groups(usize::MAX)
    }

    /// Schedule another normal owner turn while unreachable files remain.
    pub fn has_cleanup(&self) -> bool {
        self.facts.has_cleanup()
            || self
                .receipts
                .as_ref()
                .is_some_and(ReceiptFiles::has_cleanup)
            || self.boxes.as_ref().is_some_and(BoxFiles::has_cleanup)
    }

    pub fn has_expiry_cleanup(&self) -> bool {
        self.boxes
            .as_ref()
            .is_some_and(BoxFiles::has_expiry_cleanup)
    }

    /// One bounded reclamation slice on the exclusive store owner. No
    /// transaction selects or waits for this advisory work.
    pub fn service_cleanup(&mut self) -> Result<(), StoreError> {
        // An uncertain replacement may have selected a new authority that
        // this retired handle still considers obsolete. Reopen is mandatory.
        self.active()?;
        if self.has_cleanup() {
            self.sync_image_authority()?;
            self.prune_synced_groups(64)?;
            let result = self
                .boxes
                .as_mut()
                .expect("open boxes")
                .sweep_expiry(16, self.faults.as_mut());
            self.retire_on_error(result)?;
            let result = self
                .boxes
                .as_mut()
                .expect("open boxes")
                .sweep_bodies(16, self.faults.as_mut());
            self.retire_on_error(result)?;
            let result = self
                .boxes
                .as_mut()
                .expect("open boxes")
                .sweep_tombstones(16, self.faults.as_mut());
            self.retire_on_error(result)?;
        }
        Ok(())
    }

    fn prune_synced_groups(&mut self, budget: usize) -> Result<(), StoreError> {
        let result = self.facts.prune(budget, self.faults.as_mut());
        self.retire_on_error(result)?;
        if let Some(receipts) = &mut self.receipts {
            let result = receipts.prune(budget, self.faults.as_mut());
            self.retire_on_error(result)?;
        }
        Ok(())
    }

    /// The core transaction floor from the compact receipt chain and its
    /// previous folds. The caller takes the max with its decoded inline state.
    pub fn receipt_core_high_water(&self) -> Result<Option<u64>, StoreError> {
        Ok(self.active()?.receipt_core)
    }

    /// Token for the exact installed image and its effective transaction.
    pub fn receipt_checkpoint(&self) -> Result<Option<ReceiptCheckpoint>, StoreError> {
        let image = self.active()?;
        Ok(image.receipt_core.map(|_| ReceiptCheckpoint {
            image: self.lengths.checksum,
            store: image.current.transaction_high_water,
        }))
    }

    /// Publish one opaque byte change in an existing exact original-offer row.
    /// The owner proves eligibility and that no other durable state changed.
    /// `None` means no write: stale checkpoint, absent/no-op/noncompact row,
    /// nonadvancing core transaction, or an in-flight authoring reservation.
    /// The owner chooses ordinary persistence for a mixed transition.
    pub fn try_consume_receipt(
        &mut self,
        base: ReceiptCheckpoint,
        core: u64,
        key: &[u8],
        replacement: &[u8],
    ) -> Result<Option<DurableReceipt>, StoreError> {
        let image = self.active()?;
        if self.receipt_checkpoint()? != Some(base)
            || image.pending.is_some()
            || image.receipt_core.is_none_or(|old| core <= old)
        {
            return Ok(None);
        }
        let Some(patch) = self
            .facts
            .row(key)
            .and_then(|row| Patch::between(key, row, replacement))
        else {
            return Ok(None);
        };
        let transaction = Transaction(increment(base.store.0)?);
        self.sync_image_authority()?;
        let result = self.receipts.as_mut().expect("enabled receipts").publish(
            base.image,
            transaction,
            core,
            patch,
            self.faults.as_mut(),
        );
        let patch = self.retire_on_error(result)?;
        self.reach(Operation::Ack, Boundary::Before)?;
        self.reach(Operation::Ack, Boundary::After)?;
        let result = self.facts.apply_receipt(&patch);
        self.retire_on_error(result)?;
        let image = self.image.as_mut().expect("active receipt image");
        image.current.transaction_high_water = transaction;
        image.receipt_core = Some(core);
        Ok(Some(DurableReceipt {
            transaction,
            position: None,
        }))
    }

    pub fn read_box(&self, key: BoxKey) -> Result<Vec<u8>, StoreError> {
        self.boxes()?.get(key)
    }

    /// Read one live, hash-verified journal or archive body without retaining it.
    pub fn read_box_body(&self, hash: [u8; 32]) -> Result<Vec<u8>, StoreError> {
        self.boxes()?.get_body(hash)
    }

    /// Publish only alongside the exact receipt which owns this catalog.
    /// The returned capability needs no store mutex or work-queue round trip.
    #[doc(hidden)]
    pub fn committed_box_reader(&mut self) -> Result<crate::CommittedBoxReader, StoreError> {
        self.active()?;
        Ok(self
            .boxes
            .as_mut()
            .expect("open boxes")
            .committed_reader(Arc::clone(&self.lock)))
    }

    pub fn expire_boxes(&mut self, now: u64) -> Result<(), StoreError> {
        self.active()?;
        let boxes = self.boxes.as_mut().expect("open boxes");
        let result = boxes.expire(now, self.faults.as_mut());
        self.retire_on_error(result)
    }

    /// Commit expiry before exposing its logical effects; no reference file
    /// is rewritten or deleted here.
    pub fn decide_box_expiry(&mut self, now: u64) -> Result<(), StoreError> {
        self.decide_box_expiry_with_receipt(now).map(|_| ())
    }

    /// Lend the exact retired references to the adapter after the barrier.
    #[doc(hidden)]
    pub fn decide_box_expiry_with_receipt(
        &mut self,
        now: u64,
    ) -> Result<Option<crate::ExpiryDecision>, StoreError> {
        self.active()?;
        let boxes = self.boxes.as_mut().expect("open boxes");
        let result = boxes.decide_expiry(now, self.faults.as_mut());
        self.retire_on_error(result)
    }

    pub fn prune_checkpoint_references(
        &mut self,
        forks: &std::collections::BTreeSet<[u8; 32]>,
        census: &std::collections::BTreeSet<([u8; 32], u64)>,
    ) -> Result<(), StoreError> {
        self.active()?;
        let boxes = self.boxes.as_mut().expect("open boxes");
        let result = boxes.prune_checkpoint_refs(forks, census, self.faults.as_mut());
        self.retire_on_error(result)
    }

    /// Retire Processing references absent from the installed checkpoint's
    /// retained `(body hash, expiry)` pairs. Call only after publishing that
    /// checkpoint or recovering it on open. Other roles and journal pins
    /// remain live, and ordinary expiry applies regardless of this set.
    pub fn prune_processing_references(
        &mut self,
        retained: &BTreeSet<([u8; 32], u64)>,
    ) -> Result<(), StoreError> {
        self.active()?;
        let boxes = self.boxes.as_mut().expect("open boxes");
        let result = boxes.prune_processing_refs(retained, self.faults.as_mut());
        self.retire_on_error(result)
    }

    pub fn write_box(&mut self, header: BoxHeader, bytes: &[u8]) -> Result<BoxFile, StoreError> {
        if header.own_commit.is_some() {
            return Err(invalid("own commit proof requires image authority"));
        }
        let body = box_body_hash(bytes);
        self.active()?;
        self.reach(Operation::BoxWrite, Boundary::Before)?;
        let result = self.boxes_mut().put_body(body, bytes, || Ok(()));
        self.retire_on_error(result)?;
        self.publish_reference(header, body)
    }

    /// Publish a holding of an already-durable body without rewriting the body.
    pub fn write_box_reference(
        &mut self,
        header: BoxHeader,
        body: [u8; 32],
    ) -> Result<BoxFile, StoreError> {
        if header.own_commit.is_some() {
            return Err(invalid("own commit proof requires image authority"));
        }
        self.read_box_body(body)?;
        self.reach(Operation::BoxWrite, Boundary::Before)?;
        self.publish_reference(header, body)
    }

    fn publish_reference(
        &mut self,
        header: BoxHeader,
        body: [u8; 32],
    ) -> Result<BoxFile, StoreError> {
        self.reach(Operation::BoxBody, Boundary::After)?;
        let result = self.boxes_mut().put_reference(header, body);
        let file = self.retire_on_error(result)?;
        self.reach(Operation::BoxWrite, Boundary::After)?;
        Ok(file)
    }

    fn retire_on_error<T>(&mut self, result: Result<T, StoreError>) -> Result<T, StoreError> {
        if result.is_err() {
            self.image = None;
        }
        result
    }

    fn boxes(&self) -> Result<&BoxFiles, StoreError> {
        self.active()?;
        self.boxes.as_ref().ok_or_else(|| invalid("boxes not open"))
    }

    fn boxes_mut(&mut self) -> &mut BoxFiles {
        self.boxes.as_mut().expect("open boxes")
    }

    /// Return only after the reserved position/high-water mark is durable. The
    /// caller then obtains fresh entropy; this store never persists/reuses entropy.
    pub fn reserve_intent(&mut self, intent: DurableBytes) -> Result<Reservation, StoreError> {
        let (next, reservation) = self.next_reservation(intent)?;
        self.persist(next, Some(reservation.position), None)?;
        Ok(reservation)
    }

    /// Install the opaque checkpoint, fact changes and pending reservation in
    /// one image. Only success authorizes the caller to sign. Reopen abandons
    /// a pending intent without rolling back the installed state or high-waters.
    pub fn reserve_intent_with_state_and_facts(
        &mut self,
        intent: DurableBytes,
        state: DurableBytes,
        facts: FactUpdate<'_>,
    ) -> Result<Reservation, StoreError> {
        self.reserve_intent_checkpoint(intent, ArchiveCheckpoint::without_writes(state, facts))
            .map(|(reservation, _)| reservation)
    }

    /// Reserve and install the grouped checkpoint before allowing construction.
    pub fn reserve_intent_checkpoint(
        &mut self,
        intent: DurableBytes,
        checkpoint: ArchiveCheckpoint<'_>,
    ) -> Result<(Reservation, DurableReceipt), StoreError> {
        if !checkpoint.removals.is_empty() {
            return Err(invalid("pre-sign intent cannot evict holdings"));
        }
        let (mut next, reservation) = self.next_reservation(intent)?;
        next.current.state = checkpoint.state;
        let receipt = self.persist_checkpoint(
            next,
            Some(reservation.position),
            None,
            checkpoint.facts,
            (checkpoint.writes, checkpoint.removals),
            None,
        )?;
        Ok((reservation, receipt))
    }

    fn next_reservation(&self, intent: DurableBytes) -> Result<(Image, Reservation), StoreError> {
        let mut next = self.next_image()?;
        if next.pending.is_some() {
            return Err(invalid("one outstanding reservation"));
        }
        let position = Position(increment(next.current.position_high_water.0)?);
        let reservation = Reservation {
            transaction: next.current.transaction_high_water,
            position,
        };
        next.current.position_high_water = position;
        next.pending = Some(Pending {
            reservation,
            intent,
        });
        Ok((next, reservation))
    }

    /// Compatibility path: use the content address as the opaque digest.
    pub fn commit_exact(
        &mut self,
        reservation: Reservation,
        exact: DurableBytes,
        state: DurableBytes,
    ) -> Result<DurableReceipt, StoreError> {
        let digest = box_body_hash(exact.as_slice());
        self.commit_exact_with_digest(reservation, exact, digest, state)
    }

    /// Install the exact body before publishing the journal record and dependent
    /// state in the authoritative image. The caller supplies its opaque digest.
    pub fn commit_exact_with_digest(
        &mut self,
        reservation: Reservation,
        exact: DurableBytes,
        digest: [u8; 32],
        state: DurableBytes,
    ) -> Result<DurableReceipt, StoreError> {
        self.commit_exact_with_digest_and_facts(
            reservation,
            exact,
            digest,
            state,
            FactUpdate::Unchanged,
        )
    }

    /// Publish fact changes under the same image commit as the exact own body.
    pub fn commit_exact_with_digest_and_facts(
        &mut self,
        reservation: Reservation,
        exact: DurableBytes,
        digest: [u8; 32],
        state: DurableBytes,
        facts: FactUpdate<'_>,
    ) -> Result<DurableReceipt, StoreError> {
        self.commit_exact_checkpoint(
            reservation,
            exact,
            digest,
            ArchiveCheckpoint::without_writes(state, facts),
        )
    }

    /// Publish the exact journal body in the group's body phase, then install
    /// the single image that activates its pin and the grouped references.
    pub fn commit_exact_checkpoint(
        &mut self,
        reservation: Reservation,
        exact: DurableBytes,
        digest: [u8; 32],
        checkpoint: ArchiveCheckpoint<'_>,
    ) -> Result<DurableReceipt, StoreError> {
        self.commit_exact_with_proof(reservation, exact, digest, checkpoint, None)
    }

    /// The typed adapter lends the protocol scope of the exact signed bytes
    /// owned by this reservation. The store binds it to their computed hash.
    pub fn commit_own_exact_checkpoint(
        &mut self,
        reservation: Reservation,
        (exact, proof): (DurableBytes, OwnCommit),
        digest: [u8; 32],
        checkpoint: ArchiveCheckpoint<'_>,
    ) -> Result<DurableReceipt, StoreError> {
        self.commit_exact_with_proof(reservation, exact, digest, checkpoint, Some(proof))
    }

    fn commit_exact_with_proof(
        &mut self,
        reservation: Reservation,
        exact: DurableBytes,
        digest: [u8; 32],
        checkpoint: ArchiveCheckpoint<'_>,
        proof: Option<OwnCommit>,
    ) -> Result<DurableReceipt, StoreError> {
        let next = self.exact_commit_image(reservation, &exact, digest, checkpoint.state, proof)?;
        self.persist_checkpoint(
            next,
            Some(reservation.position),
            None,
            checkpoint.facts,
            (checkpoint.writes, checkpoint.removals),
            Some(exact.as_slice()),
        )
    }

    /// Exact price of the prospective author commit, without archive or
    /// image publication. The single owner can commit only a fitting prefix.
    pub fn fit_exact_checkpoint(
        &self,
        reservation: Reservation,
        exact: &DurableBytes,
        digest: [u8; 32],
        checkpoint: &ArchiveCheckpoint<'_>,
        candidates: &[BoxKey],
        limit: impl Into<CheckpointLimit>,
    ) -> Result<Option<Vec<BoxKey>>, StoreError> {
        let next =
            self.exact_commit_image(reservation, exact, digest, checkpoint.state.clone(), None)?;
        self.fit_checkpoint_image(
            next,
            checkpoint,
            Some(exact.as_slice()),
            candidates,
            limit.into(),
        )
    }

    /// Price exactly the journal extension installed by the own-commit path.
    pub fn fit_own_exact_checkpoint(
        &self,
        reservation: Reservation,
        (exact, proof): (&DurableBytes, OwnCommit),
        digest: [u8; 32],
        checkpoint: &ArchiveCheckpoint<'_>,
        candidates: &[BoxKey],
        limit: impl Into<CheckpointLimit>,
    ) -> Result<Option<Vec<BoxKey>>, StoreError> {
        let next = self.exact_commit_image(
            reservation,
            exact,
            digest,
            checkpoint.state.clone(),
            Some(proof),
        )?;
        self.fit_checkpoint_image(
            next,
            checkpoint,
            Some(exact.as_slice()),
            candidates,
            limit.into(),
        )
    }

    /// Compute the exact fitting prefix for an ordinary replacement image.
    pub fn fit_replace_checkpoint(
        &self,
        checkpoint: &ArchiveCheckpoint<'_>,
        candidates: &[BoxKey],
        limit: impl Into<CheckpointLimit>,
    ) -> Result<Option<Vec<BoxKey>>, StoreError> {
        let mut next = self.next_image()?;
        next.current.state = checkpoint.state.clone();
        self.fit_checkpoint_image(next, checkpoint, None, candidates, limit.into())
    }

    fn fit_checkpoint_image(
        &self,
        mut next: Image,
        checkpoint: &ArchiveCheckpoint<'_>,
        exact: Option<&[u8]>,
        candidates: &[BoxKey],
        limit: CheckpointLimit,
    ) -> Result<Option<Vec<BoxKey>>, StoreError> {
        if !checkpoint.removals.is_empty() {
            return Err(invalid("fit selects the eviction prefix"));
        }
        self.check_own_commit_writes(&next, checkpoint.writes)?;
        let facts = self.prepare_facts(&mut next, checkpoint.facts)?;
        let (_, lengths) = journal::encode(&next)?;
        if let CheckpointLimit::Staging(_) = limit {
            let image_bytes = lengths
                .frame
                .checked_mul(2)
                .and_then(|n| n.checked_add(self.facts.staging_bytes(facts.as_ref())))
                .ok_or_else(usage_overflow)?;
            return self
                .boxes()?
                .fitting_prefix(checkpoint.writes, exact, &[], image_bytes, limit);
        }
        let fact_bytes = self
            .facts
            .bytes_after(facts.as_ref())
            .ok_or_else(usage_overflow)?;
        let receipt_bytes = self
            .receipts
            .as_ref()
            .map_or(0, ReceiptFiles::bytes_after_image);
        let other = lengths
            .frame
            .checked_add(fact_bytes)
            .and_then(|n| n.checked_add(receipt_bytes))
            .ok_or_else(usage_overflow)?;
        self.boxes()?
            .fitting_prefix(checkpoint.writes, exact, candidates, other, limit)
    }

    fn exact_commit_image(
        &self,
        reservation: Reservation,
        exact: &DurableBytes,
        digest: [u8; 32],
        state: DurableBytes,
        proof: Option<OwnCommit>,
    ) -> Result<Image, StoreError> {
        self.require_reservation(reservation)?;
        let mut next = self.next_image()?;
        next.pending = None;
        next.current.state = state;
        next.current.outbox.push(CommittedRef {
            own_commit: proof,
            transaction: next.current.transaction_high_water,
            reservation,
            schema: exact.schema(),
            digest,
            body: box_body_hash(exact.as_slice()),
        });
        Ok(next)
    }

    /// Generic opaque runtime checkpoint. Does not erase pending intent or outbox,
    /// and does not substitute for reserve/commit when authoring signed bytes.
    pub fn replace_durable(&mut self, state: DurableBytes) -> Result<DurableReceipt, StoreError> {
        self.replace_with_facts(state, FactUpdate::Unchanged)
    }

    /// Bind a generic opaque checkpoint and the supplied changes in one image.
    pub fn replace_with_facts(
        &mut self,
        state: DurableBytes,
        facts: FactUpdate<'_>,
    ) -> Result<DurableReceipt, StoreError> {
        self.replace_checkpoint(ArchiveCheckpoint::without_writes(state, facts))
    }

    /// Install a checkpoint that owns all of the supplied archive writes.
    pub fn replace_checkpoint(
        &mut self,
        checkpoint: ArchiveCheckpoint<'_>,
    ) -> Result<DurableReceipt, StoreError> {
        let mut next = self.next_image()?;
        next.current.state = checkpoint.state;
        self.persist_checkpoint(
            next,
            None,
            None,
            checkpoint.facts,
            (checkpoint.writes, checkpoint.removals),
            None,
        )
    }

    pub fn recover_current(&self) -> Result<Recovery, StoreError> {
        let current = &self.active()?.current;
        let outbox = current
            .outbox
            .iter()
            .map(|record| {
                Ok(Committed {
                    transaction: record.transaction,
                    reservation: record.reservation,
                    exact: self.read_committed(record)?,
                })
            })
            .collect::<Result<_, StoreError>>()?;
        Ok(Recovery {
            transaction_high_water: current.transaction_high_water,
            position_high_water: current.position_high_water,
            state: current.state.clone(),
            outbox,
            process_marker: current.process_marker,
        })
    }

    pub fn recover_metadata(&self) -> Result<RecoveryMetadata, StoreError> {
        Ok(self.active()?.current.clone())
    }

    /// Borrow the authoritative journal's addresses and proofs without copying
    /// the image. The caller does not receive writer state or body bytes.
    #[doc(hidden)]
    pub fn committed_journal(&self) -> Result<&[crate::CommittedRef], StoreError> {
        Ok(&self.active()?.current.outbox)
    }

    /// Abandon without reclaiming transaction or position. On reopen, any pending
    /// reservation is cancelled durably before the handle becomes available.
    pub fn cancel_reserved(
        &mut self,
        reservation: Reservation,
    ) -> Result<DurableReceipt, StoreError> {
        self.require_reservation(reservation)?;
        let mut next = self.next_image()?;
        next.pending = None;
        self.persist(next, None, None)
    }

    /// Core supplies already scrubbed state and the exact retained outbox ids.
    /// No expiry clock or key classification is guessed here. Calendar expiry may
    /// cancel a pending reservation and is never blocked on a process marker.
    pub fn erase_expired(
        &mut self,
        state: DurableBytes,
        retain: &[Transaction],
    ) -> Result<DurableReceipt, StoreError> {
        self.erase_expired_with_facts(state, retain, FactUpdate::Unchanged)
    }

    /// Install scrubbed state and fact deletions or a verified compact base in
    /// the same image that releases omitted outbox records.
    pub fn erase_expired_with_facts(
        &mut self,
        state: DurableBytes,
        retain: &[Transaction],
        facts: FactUpdate<'_>,
    ) -> Result<DurableReceipt, StoreError> {
        self.erase_expired_checkpoint(retain, ArchiveCheckpoint::without_writes(state, facts))
    }

    /// Install the grouped checkpoint before releasing old journal pins.
    pub fn erase_expired_checkpoint(
        &mut self,
        retain: &[Transaction],
        checkpoint: ArchiveCheckpoint<'_>,
    ) -> Result<DurableReceipt, StoreError> {
        let mut next = self.next_image()?;
        let retained: BTreeSet<_> = retain.iter().copied().collect();
        if retained.len() != retain.len() || retained.len() > next.current.outbox.len() {
            return Err(invalid("retained outbox ids"));
        }
        let mut released = BTreeSet::new();
        next.current.outbox.retain(|entry| {
            let keep = retained.contains(&entry.transaction);
            if !keep {
                released.insert(entry.body);
            }
            keep
        });
        if next.current.outbox.len() != retained.len() {
            return Err(invalid("unknown retained outbox id"));
        }
        for entry in &next.current.outbox {
            released.remove(&entry.body);
        }
        next.current.state = checkpoint.state;
        next.pending = None;
        // Only the newly installed image can stop pinning dropped hashes.
        let receipt = self.persist_checkpoint(
            next,
            None,
            Some(Operation::Erase),
            checkpoint.facts,
            (checkpoint.writes, checkpoint.removals),
            None,
        )?;
        for hash in released {
            self.boxes_mut().unpin_journal(hash);
        }
        Ok(receipt)
    }

    /// Marker and per-object runtime progress share the same durability boundary.
    pub fn write_process_marker(
        &mut self,
        marker: u64,
        state: DurableBytes,
    ) -> Result<DurableReceipt, StoreError> {
        self.write_process_marker_with_facts(marker, state, FactUpdate::Unchanged)
    }

    /// Install the marker, runtime state and dirty facts under one receipt.
    pub fn write_process_marker_with_facts(
        &mut self,
        marker: u64,
        state: DurableBytes,
        facts: FactUpdate<'_>,
    ) -> Result<DurableReceipt, StoreError> {
        self.write_process_marker_checkpoint(
            marker,
            ArchiveCheckpoint::without_writes(state, facts),
        )
    }

    /// Install the grouped checkpoint and marker under the same receipt.
    pub fn write_process_marker_checkpoint(
        &mut self,
        marker: u64,
        checkpoint: ArchiveCheckpoint<'_>,
    ) -> Result<DurableReceipt, StoreError> {
        let mut next = self.next_image()?;
        if next.current.process_marker.is_some_and(|old| marker < old) {
            return Err(invalid("process marker regression"));
        }
        next.current.process_marker = Some(marker);
        next.current.state = checkpoint.state;
        self.persist_checkpoint(
            next,
            None,
            Some(Operation::ProcessMarker),
            checkpoint.facts,
            (checkpoint.writes, checkpoint.removals),
            None,
        )
    }

    /// Byte-identical readback only, not a policy decision to send. Fault tests
    /// name this exposure boundary Publish; no network code lives in the store.
    pub fn placement_bytes(
        &mut self,
        transaction: Transaction,
    ) -> Result<DurableBytes, StoreError> {
        self.active()?;
        self.reach(Operation::Publish, Boundary::Before)?;
        let record = self
            .active()?
            .current
            .outbox
            .iter()
            .find(|entry| entry.transaction == transaction)
            .copied()
            .ok_or_else(|| invalid("missing committed transaction"))?;
        let bytes = self.read_committed(&record)?;
        self.reach(Operation::Publish, Boundary::After)?;
        Ok(bytes)
    }

    fn read_committed(&self, record: &CommittedRef) -> Result<DurableBytes, StoreError> {
        Ok(DurableBytes::new(
            record.schema,
            self.read_box_body(record.body)?,
        ))
    }

    fn active(&self) -> Result<&Image, StoreError> {
        self.image
            .as_ref()
            .ok_or_else(|| StoreError::new(ErrorKind::Poisoned, "reopen required"))
    }

    fn next_image(&self) -> Result<Image, StoreError> {
        let mut next = self.active()?.clone();
        next.current.transaction_high_water =
            Transaction(increment(next.current.transaction_high_water.0)?);
        Ok(next)
    }

    fn require_reservation(&self, reservation: Reservation) -> Result<(), StoreError> {
        if self.active()?.pending.as_ref().map(|p| p.reservation) != Some(reservation) {
            return Err(invalid("stale or absent reservation"));
        }
        Ok(())
    }

    fn reach(&mut self, operation: Operation, boundary: Boundary) -> Result<(), StoreError> {
        if let Err(error) = self.faults.reach(CutPoint {
            operation,
            boundary,
        }) {
            self.image = None;
            return Err(StoreError::io("injected cutpoint", error));
        }
        Ok(())
    }

    fn sync_image_authority(&mut self) -> Result<(), StoreError> {
        if !self.image_synced {
            let result = platform::sync_publication(&self.directory, &self.root.join(CURRENT))
                .map_err(|e| StoreError::io("sync recovered image authority", e));
            self.retire_on_error(result)?;
            self.image_synced = true;
        }
        Ok(())
    }

    fn remove_staging(&mut self) -> Result<(), StoreError> {
        let staging = self.root.join(STAGING);
        match platform::open_file(&staging, false) {
            Ok(file) => {
                drop(file);
                std::fs::remove_file(&staging).map_err(|e| StoreError::io("unlink staging", e))?;
                platform::sync_publication(&self.directory, &self.root.join(CURRENT))
                    .map_err(|e| StoreError::io("sync staging removal", e))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(path_error("inspect staging", e)),
        }
    }

    fn persist(
        &mut self,
        image: Image,
        position: Option<Position>,
        special: Option<Operation>,
    ) -> Result<DurableReceipt, StoreError> {
        self.persist_checkpoint(
            image,
            position,
            special,
            FactUpdate::Unchanged,
            (&[], &[]),
            None,
        )
    }

    fn persist_checkpoint(
        &mut self,
        mut image: Image,
        position: Option<Position>,
        special: Option<Operation>,
        update: FactUpdate<'_>,
        (writes, removals): (&[BoxWrite<'_>], &[BoxKey]),
        journal: Option<&[u8]>,
    ) -> Result<DurableReceipt, StoreError> {
        // Pure preparation errors leave the active image and reservation intact.
        self.check_own_commit_writes(&image, writes)?;
        let prepared = self.prepare_facts(&mut image, update)?;
        let (frame, lengths) = journal::encode(&image)?;
        let owner = image.current.transaction_high_water;
        let group = if writes.is_empty() && removals.is_empty() && journal.is_none() {
            None
        } else {
            let mut publishing = false;
            let faults = self.faults.as_mut();
            let result = self
                .boxes
                .as_ref()
                .expect("open boxes")
                .publish_group_with_removals(owner, writes, removals, journal, |cut| {
                    publishing = true;
                    if let Some(point) = archive_cut(cut, !writes.is_empty()) {
                        faults
                            .reach(point)
                            .map_err(|e| StoreError::io("injected archive cutpoint", e))?;
                    }
                    Ok(())
                });
            Some(if publishing {
                self.retire_on_error(result)?
            } else {
                result?
            })
        };
        self.publish_facts(prepared.as_ref())?;
        let receipt = self.install(image, &frame, lengths, position, special)?;
        if let Some(group) = group {
            let faults = self.faults.as_mut();
            let result = self
                .boxes
                .as_mut()
                .expect("open boxes")
                .install_group_with_removals(receipt.transaction, group, &mut |cut| {
                    faults
                        .reach(cut)
                        .map_err(|error| StoreError::io("injected eviction cutpoint", error))
                });
            self.retire_on_error(result)?;
        }
        if let Some(prepared) = prepared {
            self.facts.install(prepared);
        }
        Ok(receipt)
    }

    /// A grouped reference can copy authority only from an exact journal
    /// row selected by the old or installing image. Generic archive writes,
    /// including a retained holder reply, cannot mint one.
    fn check_own_commit_writes(
        &self,
        next: &Image,
        writes: &[BoxWrite<'_>],
    ) -> Result<(), StoreError> {
        for write in writes {
            let Some(proof) = write.header.own_commit else {
                continue;
            };
            let body = match write.body {
                crate::BoxBody::New(bytes) => box_body_hash(bytes),
                crate::BoxBody::Existing(hash) => hash,
            };
            if write.header.role != crate::BoxRole::Own
                || write.header.conversation != Some(proof.conversation)
                || !self
                    .active()?
                    .current
                    .outbox
                    .iter()
                    .chain(&next.current.outbox)
                    .any(|entry| entry.body == body && entry.own_commit == Some(proof))
            {
                return Err(invalid("own commit proof does not match exact journal"));
            }
        }
        Ok(())
    }

    fn prepare_facts<'a>(
        &self,
        image: &mut Image,
        update: FactUpdate<'a>,
    ) -> Result<Option<PreparedFacts<'a>>, StoreError> {
        let prepared = self.facts.prepare(image.fact_root, update)?;
        if let Some(facts) = &prepared {
            image.fact_root = Some(facts.root);
        }
        Ok(prepared)
    }

    fn publish_facts(&mut self, prepared: Option<&PreparedFacts<'_>>) -> Result<(), StoreError> {
        if let Some(prepared) = prepared {
            let result = self.facts.publish(prepared, self.faults.as_mut());
            self.retire_on_error(result)?;
        }
        Ok(())
    }

    fn install(
        &mut self,
        image: Image,
        frame: &[u8],
        lengths: ImageLengths,
        position: Option<Position>,
        special: Option<Operation>,
    ) -> Result<DurableReceipt, StoreError> {
        let receipt = DurableReceipt {
            transaction: image.current.transaction_high_water,
            position,
        };
        if let Err(error) = self.publish_image(frame, special) {
            self.image = None; // Retire/zeroize the stale in-memory image as well.
            return Err(error);
        }
        self.image = Some(image);
        self.lengths = lengths;
        self.image_synced = true;
        if let Some(receipts) = &mut self.receipts {
            receipts.installed_new_image();
        }
        Ok(receipt)
    }

    fn publish_image(
        &mut self,
        frame: &[u8],
        special: Option<Operation>,
    ) -> Result<(), StoreError> {
        if let Some(operation) = special {
            self.reach(operation, Boundary::Before)?;
        }
        self.reach(Operation::Write, Boundary::Before)?;
        let staging = self.root.join(STAGING);
        let current = self.root.join(CURRENT);
        let mut file =
            platform::open_file(&staging, true).map_err(|e| path_error("create staging", e))?;
        let middle = frame.len() / 2;
        file.write_all(&frame[..middle])
            .map_err(|e| StoreError::io("write first half", e))?;
        self.reach(Operation::Write, Boundary::During)?;
        file.write_all(&frame[middle..])
            .map_err(|e| StoreError::io("write second half", e))?;
        self.reach(Operation::Write, Boundary::After)?;
        self.reach(Operation::FileSync, Boundary::Before)?;
        platform::sync_file(&file).map_err(|e| StoreError::io("sync image", e))?;
        self.reach(Operation::FileSync, Boundary::After)?;
        drop(file);
        self.reach(Operation::Replace, Boundary::Before)?;
        platform::replace(&staging, &current).map_err(|e| StoreError::io("replace image", e))?;
        self.reach(Operation::Replace, Boundary::After)?;
        self.reach(Operation::ParentSync, Boundary::Before)?;
        platform::sync_publication(&self.directory, &current)
            .map_err(|e| StoreError::io("sync publication", e))?;
        self.reach(Operation::ParentSync, Boundary::After)?;
        if let Some(operation) = special {
            self.reach(operation, Boundary::After)?;
        }
        self.reach(Operation::Ack, Boundary::Before)?;
        self.reach(Operation::Ack, Boundary::After)?;
        Ok(())
    }
}

fn archive_cut(cut: GroupCut<'_>, references: bool) -> Option<CutPoint> {
    let barrier = |phase| match phase {
        GroupPhase::Removals => Operation::BoxEvictionStage,
        GroupPhase::Bodies => Operation::BoxBodyBarrier,
        GroupPhase::References => Operation::BoxReferenceBarrier,
    };
    let (operation, boundary) = match cut {
        GroupCut::Operation(point) => return Some(point),
        GroupCut::BeforeBarrier(GroupPhase::Removals)
        | GroupCut::AfterBarrier(GroupPhase::Removals)
        | GroupCut::Replaced(GroupPhase::Removals, _) => return None,
        #[cfg(unix)]
        GroupCut::DirectorySynced(GroupPhase::Removals, _) => return None,
        #[cfg(windows)]
        GroupCut::InstalledFileSynced(GroupPhase::Removals, _) => return None,
        _ if !references => return None, // Preserve the journal-only cut trace.
        GroupCut::BeforeBarrier(phase) => (barrier(phase), Boundary::Before),
        GroupCut::AfterBarrier(phase) => (barrier(phase), Boundary::After),
        #[cfg(unix)]
        GroupCut::DirectorySynced(phase, _) => (barrier(phase), Boundary::During),
        #[cfg(windows)]
        GroupCut::InstalledFileSynced(phase, _) => (barrier(phase), Boundary::During),
        GroupCut::Replaced(phase, _) => (
            match phase {
                GroupPhase::Removals => unreachable!("stage cuts at record and barrier"),
                GroupPhase::Bodies => Operation::BoxBodyReplace,
                GroupPhase::References => Operation::BoxReferenceReplace,
            },
            Boundary::After,
        ),
        GroupCut::DataSynced(_) => return None,
    };
    Some(CutPoint {
        operation,
        boundary,
    })
}

fn no_fault(_point: CutPoint) -> std::io::Result<()> {
    Ok(())
}

fn increment(value: u64) -> Result<u64, StoreError> {
    value
        .checked_add(1)
        .ok_or_else(|| StoreError::new(ErrorKind::CounterExhausted, "high-water mark"))
}

fn invalid(operation: &'static str) -> StoreError {
    StoreError::new(ErrorKind::InvalidOperation, operation)
}

fn usage_overflow() -> StoreError {
    StoreError::new(ErrorKind::Corrupt, "store usage overflow")
}

fn path_error(operation: &'static str, error: std::io::Error) -> StoreError {
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        StoreError::new(ErrorKind::InsecurePermissions, operation)
    } else {
        StoreError::io(operation, error)
    }
}

fn inspect_layout(root: &Path) -> Result<(), StoreError> {
    for item in std::fs::read_dir(root).map_err(|e| StoreError::io("read directory", e))? {
        let name = item
            .map_err(|e| StoreError::io("read directory entry", e))?
            .file_name();
        if name == BOXES_DIR {
            platform::open_directory(&root.join(name))
                .map_err(|err| path_error("inspect boxes", err))?;
        } else if name != CURRENT && name != STAGING && name != LOCK {
            return Err(StoreError::new(ErrorKind::Corrupt, "unexpected store file"));
        }
    }
    Ok(())
}

fn read_image(root: &Path) -> Result<(Image, ImageLengths), StoreError> {
    let mut file = platform::open_file(&root.join(CURRENT), false)
        .map_err(|e| path_error("open current", e))?;
    let length = usize::try_from(
        file.metadata()
            .map_err(|e| StoreError::io("image metadata", e))?
            .len(),
    )
    .map_err(|_| StoreError::new(ErrorKind::Corrupt, "image file length"))?;
    // Use the actual file length, never an untrusted frame declaration. Bound
    // reads even if a noncooperating writer grows the file after metadata.
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(length)
        .map_err(|_| journal::allocation())?;
    bytes.resize(length, 0);
    file.read_exact(&mut bytes).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            StoreError::new(ErrorKind::Corrupt, "short current image")
        } else {
            StoreError::io("read current", e)
        }
    })?;
    if file
        .read(&mut [0])
        .map_err(|e| StoreError::io("read current end", e))?
        != 0
    {
        return Err(StoreError::new(
            ErrorKind::Corrupt,
            "trailing current image",
        ));
    }
    journal::decode(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BoxRole;

    #[test]
    fn processing_prune_matches_body_and_expiry_and_calendar_expiry_is_independent() {
        let temp = tempfile::tempdir().unwrap();
        let mut store = FileStore::open(
            temp.path().join("store"),
            OpenMode::Create(DurableBytes::new(1, vec![])),
        )
        .unwrap();
        let processing = BoxHeader {
            own_commit: None,
            role: BoxRole::Processing,
            protocol_id: [1; 32],
            shelf: [2; 34],
            placement: [3; 34],
            expires: 90,
            conversation: None,
            ring: [0; 9],
        };
        let exact = b"one exact body with different expiries";
        let live = store.write_box(processing, exact).unwrap();
        store
            .write_box_reference(
                BoxHeader {
                    own_commit: None,
                    expires: 101,
                    ..processing
                },
                live.body,
            )
            .unwrap();
        store.write_box(processing, b"different body").unwrap();
        let tenant = store
            .write_box_reference(
                BoxHeader {
                    own_commit: None,
                    role: BoxRole::Tenant,
                    expires: 89,
                    ..processing
                },
                live.body,
            )
            .unwrap();

        store
            .prune_checkpoint_references(&BTreeSet::new(), &BTreeSet::new())
            .unwrap();
        assert_eq!(store.box_files().unwrap().count(), 4);
        store
            .prune_processing_references(&BTreeSet::from([(live.body, 90)]))
            .unwrap();
        assert_eq!(
            store.box_files().unwrap().collect::<Vec<_>>(),
            [tenant, live]
        );
        assert_eq!(store.usage().unwrap().body_count, 1);
        store.expire_boxes(89).unwrap();
        assert_eq!(store.box_files().unwrap().collect::<Vec<_>>(), [live]);
        assert_eq!(store.read_box(live.key).unwrap(), exact);
        store.expire_boxes(90).unwrap();
        assert_eq!(store.usage().unwrap().body_bytes, 0);
        assert_eq!(store.box_files().unwrap().count(), 0);
    }

    #[test]
    fn counters_do_not_wrap_and_errors_are_typed() {
        assert_eq!(increment(41).unwrap(), 42);
        assert_eq!(
            increment(u64::MAX).unwrap_err().kind(),
            ErrorKind::CounterExhausted
        );
        assert_eq!(
            path_error(
                "permissions",
                std::io::Error::from(std::io::ErrorKind::PermissionDenied)
            )
            .kind(),
            ErrorKind::InsecurePermissions
        );
        assert_eq!(
            path_error("disk", std::io::Error::other("io")).kind(),
            ErrorKind::Io
        );
        assert_eq!(invalid("token").kind(), ErrorKind::InvalidOperation);
        no_fault(CutPoint {
            operation: Operation::Write,
            boundary: Boundary::Before,
        })
        .unwrap();
    }

    #[test]
    fn stale_staging_cannot_revive_an_older_erased_secret() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("store");
        let limits = StoreLimits {
            max_state_bytes: 1024,
        };
        let mut store = FileStore::open_exclusive(
            &path,
            OpenMode::Create(DurableBytes::new(1, b"expired-secret".to_vec())),
            limits,
        )
        .unwrap();
        let old = Zeroizing::new(std::fs::read(path.join(CURRENT)).unwrap());
        store
            .erase_expired(DurableBytes::new(1, b"tip-only".to_vec()), &[])
            .unwrap();
        // Create an explicitly non-authoritative private stale copy. No old
        // current image is restored, even when staging's frame is valid.
        let mut staging = platform::open_file(&path.join(STAGING), true).unwrap();
        staging.write_all(&old).unwrap();
        platform::sync_file(&staging).unwrap();
        drop(staging);
        drop(store);
        let store = FileStore::open_exclusive(&path, OpenMode::Existing, limits).unwrap();
        assert_eq!(
            store.recover_current().unwrap().state.as_slice(),
            b"tip-only"
        );
        assert!(!path.join(STAGING).exists());
        let current = std::fs::read(path.join(CURRENT)).unwrap();
        assert!(
            !current
                .windows(b"expired-secret".len())
                .any(|part| part == b"expired-secret")
        );
    }

    #[test]
    fn exhausted_transaction_cannot_mutate_or_wrap_the_active_image() {
        let root = tempfile::tempdir().unwrap();
        let limits = StoreLimits {
            max_state_bytes: 1024,
        };
        let mut store = FileStore::open_exclusive(
            root.path().join("store"),
            OpenMode::Create(DurableBytes::new(1, b"state".to_vec())),
            limits,
        )
        .unwrap();
        store.image.as_mut().unwrap().current.transaction_high_water = Transaction(u64::MAX);
        let before = store.recover_current().unwrap();
        assert_eq!(
            store
                .replace_durable(DurableBytes::new(1, Vec::new()))
                .unwrap_err()
                .kind(),
            ErrorKind::CounterExhausted
        );
        assert_eq!(store.recover_current().unwrap(), before);
    }
}
