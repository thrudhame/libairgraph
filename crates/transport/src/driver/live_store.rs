//! Node/worker boundary. A receipt delivers store-local metadata and a
//! read-only body cut; neither the store nor the worker lends mutable state.
use super::*;
use airgraph_store::{CommittedBoxReader, ExpiryDecision};
use tokio::sync::oneshot;

pub(super) struct StoreCut {
    pub(super) reader: Arc<CommittedBoxReader>,
    pub(super) journal: Arc<[CommittedRef]>,
    pub(super) status: StoreStatus,
    pub(super) expiry: Option<u64>,
    pub(super) sequence: BoxSequence,
    pub(super) cleanup: bool,
}

impl StoreCut {
    pub(super) fn capture(
        store: &mut FileStore,
        previous: Option<&Self>,
    ) -> Result<Self, DriverError> {
        let sequence = store.box_reference_high_water()?;
        let journal = store.committed_journal()?;
        let unchanged = previous.filter(|old| old.sequence == sequence && &*old.journal == journal);
        let usage = store.post_sweep_usage()?;
        let (reader, journal, held_for_others, expiry) = match unchanged {
            Some(old) => (
                Arc::clone(&old.reader),
                Arc::clone(&old.journal),
                old.status.held_for_others,
                old.expiry,
            ),
            None => {
                let journal = Arc::from(journal);
                let held_for_others = store.external_holding_body_count()?;
                let expiry = store.next_box_expiry()?;
                let reader = Arc::new(store.committed_box_reader()?);
                (reader, journal, held_for_others, expiry)
            }
        };
        Ok(Self {
            reader,
            journal,
            expiry,
            sequence,
            status: StoreStatus {
                usage,
                held_for_others,
            },
            cleanup: store.has_cleanup(),
        })
    }
}

pub(super) struct StoreUpdate {
    pub(super) cut: Arc<StoreCut>,
    pub(super) recognition: Option<RecognitionUpdate>,
}

pub(super) struct RecognitionUpdate {
    pub(super) change: RecognitionChange,
    pub(super) compact_nonserving: Option<Vec<u64>>,
}

pub(super) enum RecognitionChange {
    Replace {
        sequence: BoxSequence,
        serving: Option<Vec<ServingLifetime>>,
        removals_since: Option<u64>,
    },
    Delta(RecognitionDelta),
}

pub(super) fn collect_recognition(
    store: &mut FileStore,
    maintenance: bool,
    removals_since: Option<u64>,
) -> Result<RecognitionUpdate, DriverError> {
    let proof = store.requires_ordinal_proof()?;
    let compact = maintenance && proof && !store.has_expiry_cleanup();
    let sequence = store.box_reference_high_water()?;
    let history = ordered_recognition(store, sequence, proof, compact)?;
    store.track_box_reference_deltas(history.is_some())?;
    let (serving, compact_nonserving) = match history {
        Some(history) => (
            Some(history.serving),
            compact.then_some(history.nonserving_removals),
        ),
        None => (None, None),
    };
    Ok(RecognitionUpdate {
        change: RecognitionChange::Replace {
            sequence,
            serving,
            removals_since,
        },
        compact_nonserving,
    })
}

fn recognition_delta(delta: airgraph_store::BoxReferenceDelta) -> Result<RecognitionDelta, ()> {
    fn project(facts: impl Iterator<Item = BoxReference>) -> Result<Vec<ServingLifetime>, ()> {
        facts
            .map(serving_lifetime)
            .filter_map(Result::transpose)
            .collect()
    }

    Ok(RecognitionDelta {
        from: delta.from.0,
        to: delta.to.0,
        added: project(delta.added.into_iter().map(BoxReference::from))?,
        removed: project(delta.removed.into_iter())?,
        pruned: delta
            .pruned
            .into_iter()
            .map(|fact| fact.removal.expect("pruned removal").0)
            .collect(),
    })
}

fn collect_live_recognition(
    store: &mut FileStore,
    from: BoxSequence,
    maintenance: bool,
    removals_since: Option<u64>,
) -> Result<RecognitionUpdate, DriverError> {
    if let Some(delta) = store.take_box_reference_delta(from)?
        && let Ok(delta) = recognition_delta(delta)
    {
        let compact_nonserving = if maintenance && !store.has_expiry_cleanup() {
            let removals = store
                .retired_box_references()?
                .filter(|fact| matches!(serving_lifetime(**fact), Ok(None)))
                .map(|fact| fact.removal.expect("retired reference").0)
                .collect();
            Some(removals)
        } else {
            None
        };
        return Ok(RecognitionUpdate {
            change: RecognitionChange::Delta(delta),
            compact_nonserving,
        });
    }
    collect_recognition(store, maintenance, removals_since)
}

impl StoreUpdate {
    pub(super) fn capture(
        durable: &mut Durability,
        old: &StoreCut,
        recognition_verified: bool,
    ) -> Result<Self, DriverError> {
        let cut = Arc::new(StoreCut::capture(&mut durable.store, Some(old))?);
        let removed = std::mem::take(&mut durable.removed_boxes);
        let recognition = if recognition_verified && cut.sequence != old.sequence {
            Some(collect_live_recognition(
                &mut durable.store,
                old.sequence,
                removed,
                removed.then_some(old.sequence.0),
            )?)
        } else if !recognition_verified && removed {
            Some(RecognitionUpdate {
                change: RecognitionChange::Replace {
                    sequence: cut.sequence,
                    serving: None,
                    removals_since: Some(0),
                },
                compact_nonserving: None,
            })
        } else {
            None
        };
        Ok(Self { cut, recognition })
    }
}

pub(super) struct CommitResult {
    pub(super) execution: ArchiveExecution,
    pub(super) update: Option<StoreUpdate>,
}

pub(super) fn execute_commit(
    durable: &mut Durability,
    work: ArchiveWork,
    fence: u64,
    before: Arc<StoreCut>,
    recognition: bool,
) -> Result<CommitResult, DriverError> {
    let execution = durable.execute_archive_work(work, fence)?;
    let update = match &execution {
        ArchiveExecution::Durable(receipt, _) => {
            // Advance the worker's private mapping by exactly what complete
            // minted. The node still validates the receipt before using it.
            if !durable.finish_durable(receipt) {
                return Err(DriverError::PersistenceProtocol);
            }
            Some(StoreUpdate::capture(durable, &before, recognition)?)
        }
        ArchiveExecution::PublishRefused => None,
    };
    Ok(CommitResult { execution, update })
}

pub(super) struct CleanupResult {
    pub(super) sequence: BoxSequence,
    pub(super) update: Option<RecognitionUpdate>,
    pub(super) retired: Vec<u64>,
    pub(super) more: bool,
}

pub(super) struct RemovalProof {
    pub(super) sequence: BoxSequence,
    pub(super) serving: Vec<u64>,
    pub(super) nonserving: Vec<u64>,
}

pub(super) fn cleanup_slice(
    durable: &mut Durability,
    proof: Option<RemovalProof>,
    recognition_verified: bool,
) -> Result<CleanupResult, DriverError> {
    let store = &mut durable.store;
    let sequence = store.box_reference_high_water()?;
    let mut retired = Vec::new();
    let mut pruned = false;
    if let Some(proof) = proof.filter(|proof| proof.sequence == sequence) {
        let ordinals: Vec<_> = proof
            .serving
            .iter()
            .chain(&proof.nonserving)
            .copied()
            .map(BoxSequence)
            .collect();
        store.retire_proved_box_references(&ordinals)?;
        pruned = !ordinals.is_empty();
        retired = proof.serving;
    }
    let finishing_expiry = store.has_expiry_cleanup();
    store.service_cleanup()?;
    let finished_expiry = finishing_expiry && !store.has_expiry_cleanup();
    let update = if recognition_verified && (pruned || finished_expiry) {
        Some(collect_live_recognition(
            store,
            sequence,
            finished_expiry,
            None,
        )?)
    } else {
        None
    };
    Ok(CleanupResult {
        sequence,
        update,
        retired,
        more: store.has_cleanup(),
    })
}

pub(super) struct ExpiryResult {
    pub(super) decision: Option<ExpiryDecision>,
    pub(super) update: StoreUpdate,
}

pub(super) fn execute_expiry(
    durable: &mut Durability,
    before: &StoreCut,
    through: u64,
    verified: bool,
) -> Result<ExpiryResult, DriverError> {
    let decision =
        durable.remove_archive_boxes(|store| Ok(store.decide_box_expiry_with_receipt(through)?))?;
    let update = StoreUpdate::capture(durable, before, verified)?;
    Ok(ExpiryResult { decision, update })
}

pub(super) enum ForegroundResult {
    Commit(Result<CommitResult, DriverError>),
    Expiry(Result<ExpiryResult, DriverError>),
}

/// Both readiness and the received value live on Node. `select!` can be
/// canceled while polling, but cannot take a value out of its receiver.
pub(super) struct StoreReply<T> {
    rx: oneshot::Receiver<T>,
    ready: Option<Result<T, DriverError>>,
}

impl<T> StoreReply<T> {
    pub(super) fn new(rx: oneshot::Receiver<T>) -> Self {
        Self { rx, ready: None }
    }

    pub(super) fn is_ready(&mut self) -> bool {
        // A closed channel is a ready failure, not an unreadable receipt.
        // Cache it just like poll_ready so the reaper owns the only take.
        if self.ready.is_none() {
            self.ready = self.try_take();
        }
        self.ready.is_some()
    }

    pub(super) fn poll_ready(&mut self, cx: &mut std::task::Context<'_>) -> Poll<()> {
        if self.ready.is_none() {
            use std::future::Future;
            match std::pin::Pin::new(&mut self.rx).poll(cx) {
                Poll::Ready(receipt) => {
                    self.ready = Some(receipt.map_err(|e| std::io::Error::other(e).into()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(())
    }

    pub(super) fn try_take(&mut self) -> Option<Result<T, DriverError>> {
        if let Some(result) = self.ready.take() {
            return Some(result);
        }
        match self.rx.try_recv() {
            Ok(value) => Some(Ok(value)),
            Err(oneshot::error::TryRecvError::Empty) => None,
            Err(error) => Some(Err(
                StoreError::worker_io(std::io::Error::other(error)).into()
            )),
        }
    }
}
