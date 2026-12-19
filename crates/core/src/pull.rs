//! Per-device ask ownership and resumable per-shelf walks are separate owners.
use crate::contract::{
    Deadline, Entropy, GenerationContext, NetworkOutcome, RequestToken, RingKey, StepError,
};
use crate::directory::{Listing, ListingEntry};
use crate::seats::NodeId;
use crate::tenant::Shelf;
use airgraph_wire::recognition::Fingerprint;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::time::Duration;

// Reader-local working pace, not a mover timeout or membership limit.
const INDEX_BURST: usize = 3;
const INDEX_JITTER_MILLIS: u64 = 51;

pub(crate) fn shuffle<T>(values: &mut [T], entropy: &mut dyn Entropy) -> Result<(), StepError> {
    for end in (1..values.len()).rev() {
        let mut bytes = [0; 8];
        entropy.fill(&mut bytes).map_err(StepError::Entropy)?;
        let index = (u64::from_be_bytes(bytes) % (end as u64 + 1)) as usize;
        values.swap(end, index);
    }
    Ok(())
}

fn shuffle_unassigned(
    order: &mut [NodeId],
    unassigned: impl Fn(&NodeId) -> bool,
    entropy: &mut dyn Entropy,
) -> Result<(), StepError> {
    let mut pending: Vec<_> = order.iter().filter(|id| unassigned(id)).copied().collect();
    shuffle(&mut pending, entropy)?;
    for (slot, id) in order.iter_mut().filter(|id| unassigned(id)).zip(pending) {
        *slot = id;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PullId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AskKind {
    Index { epoch: u64 },
    Get { fingerprint: [u8; 16] },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ask {
    pub context: GenerationContext,
    pub remote: NodeId,
    pub shelf: Shelf,
    pub kind: AskKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reservation {
    Started(RequestToken),
    Shared(RequestToken),
    Waiting,
    Budget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReachProgress {
    CarryAndAdvance,
    Advance,
    Keep,
    Closed,
    Stale,
}

#[derive(Debug)]
struct OpenAsk {
    ask: Ask,
    measurement: Option<PullId>,
    token: RequestToken,
    foreground: bool,
    consumers: HashSet<PullId>,
    bloom: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct WaitingAsk {
    pub consumer: PullId,
    pub ask: Ask,
}

impl WaitingAsk {
    /// Queued work is a consumer's intent, not a wire request to share.
    fn same_intent(self, other: Self) -> bool {
        self.consumer == other.consumer
            && self.ask.context == other.ask.context
            && self.ask.remote == other.ask.remote
            && self.ask.shelf == other.ask.shelf
            && match (self.ask.kind, other.ask.kind) {
                (AskKind::Index { epoch: a }, AskKind::Index { epoch: b }) => a == b,
                (AskKind::Get { .. }, AskKind::Get { .. }) => true,
                _ => false,
            }
    }
}

#[derive(Debug)]
pub struct AskPool {
    budget: usize,
    open: HashMap<(RingKey, NodeId), OpenAsk>,
    waiting: VecDeque<WaitingAsk>,
}

impl AskPool {
    pub fn new(budget: usize) -> Self {
        Self {
            budget,
            open: HashMap::new(),
            waiting: VecDeque::new(),
        }
    }
    pub fn foreground(&self) -> usize {
        self.open.values().filter(|ask| ask.foreground).count()
    }
    pub(crate) fn foreground_budget(&self) -> usize {
        self.budget
    }
    pub(crate) fn remote_owner(&self, ask: Ask) -> Option<RequestToken> {
        self.open
            .get(&(ask.context.ring, ask.remote))
            .map(|open| open.token)
    }
    pub(crate) fn matching_owner(
        &self,
        ask: Ask,
        measurement: Option<PullId>,
    ) -> Option<(RequestToken, bool)> {
        self.open
            .get(&(ask.context.ring, ask.remote))
            .filter(|open| open.ask == ask && open.measurement == measurement)
            .map(|open| (open.token, open.foreground))
    }
    pub(crate) fn trace_owners(&self) -> impl Iterator<Item = (PullId, Ask, RequestToken)> + '_ {
        self.open.values().flat_map(|open| {
            open.consumers
                .iter()
                .map(|pull| (*pull, open.ask, open.token))
        })
    }
    pub fn owns(&self, pull: PullId) -> bool {
        self.open.values().any(|ask| ask.consumers.contains(&pull))
            || self.waiting.iter().any(|ask| ask.consumer == pull)
    }
    #[cfg(test)]
    pub(crate) fn waiter_count(&self, pull: PullId) -> usize {
        self.waiting
            .iter()
            .filter(|ask| ask.consumer == pull)
            .count()
    }
    pub fn reserve_remote_ask(
        &mut self,
        consumer: PullId,
        ask: Ask,
        token: RequestToken,
    ) -> Reservation {
        self.reserve_remote_ask_with(consumer, ask, || Ok::<_, Infallible>(token))
            .expect("infallible token")
    }

    /// Prepare fresh work only on admission, before installing or dequeueing it.
    pub(crate) fn reserve_remote_ask_with<E>(
        &mut self,
        consumer: PullId,
        ask: Ask,
        fresh_token: impl FnOnce() -> Result<RequestToken, E>,
    ) -> Result<Reservation, E> {
        self.reserve_scoped_ask_with(consumer, ask, None, fresh_token)
    }

    /// Measurement GETs use their read's recognition for every round.
    /// They take the usual remote slot but share it with no other read.
    pub(crate) fn reserve_scoped_ask_with<E>(
        &mut self,
        consumer: PullId,
        ask: Ask,
        measurement: Option<PullId>,
        fresh_token: impl FnOnce() -> Result<RequestToken, E>,
    ) -> Result<Reservation, E> {
        let key = (ask.context.ring, ask.remote);
        let intent = WaitingAsk { consumer, ask };
        if let Some(open) = self.open.get_mut(&key) {
            if open.ask == ask && open.measurement == measurement {
                open.consumers.insert(consumer);
                let token = open.token;
                self.remove_waiting_intent(intent);
                return Ok(Reservation::Shared(token));
            }
            if !self.waiting.iter().any(|wait| wait.same_intent(intent)) {
                self.waiting.push_back(intent);
            }
            return Ok(Reservation::Waiting);
        }
        if self.foreground() >= self.budget {
            return Ok(Reservation::Budget);
        }
        let token = fresh_token()?;
        if token.context != ask.context {
            return Ok(Reservation::Budget);
        }
        self.open.insert(
            key,
            OpenAsk {
                ask,
                measurement,
                token,
                foreground: true,
                consumers: HashSet::from([consumer]),
                bloom: false,
            },
        );
        self.remove_waiting_intent(intent);
        Ok(Reservation::Started(token))
    }
    pub(crate) fn remove_waiting_intent(&mut self, intent: WaitingAsk) {
        self.waiting.retain(|wait| !wait.same_intent(intent));
    }
    pub(crate) fn has_waiting_intent(&self, intent: WaitingAsk) -> bool {
        self.waiting.iter().any(|wait| wait.same_intent(intent))
    }
    pub(crate) fn waiting_intents(&self) -> Vec<WaitingAsk> {
        self.waiting.iter().copied().collect()
    }
    pub fn offer_reach_event(
        &mut self,
        token: RequestToken,
        outcome: NetworkOutcome,
    ) -> ReachProgress {
        let Some(open) = self.open.values_mut().find(|ask| ask.token == token) else {
            return ReachProgress::Stale;
        };
        match outcome {
            NetworkOutcome::RelayHopHandedOff => ReachProgress::Stale,
            NetworkOutcome::DirectUnreachable => {
                open.foreground = false;
                ReachProgress::CarryAndAdvance
            }
            NetworkOutcome::FinalDelivered => {
                open.foreground = false;
                ReachProgress::Advance
            }
            NetworkOutcome::IntermediateAccepted { .. } => ReachProgress::Keep,
            NetworkOutcome::CarrierRefused { .. }
            | NetworkOutcome::Refused
            | NetworkOutcome::GaveUp => {
                self.close(token);
                ReachProgress::Closed
            }
        }
    }
    pub fn consumers(&self, token: RequestToken) -> Vec<PullId> {
        self.open
            .values()
            .find(|open| open.token == token)
            .map(|open| open.consumers.iter().copied().collect())
            .unwrap_or_default()
    }
    pub fn ask(&self, token: RequestToken) -> Option<Ask> {
        self.open
            .values()
            .find(|open| open.token == token)
            .map(|open| open.ask)
    }
    pub(crate) fn measurement(&self, token: RequestToken) -> Option<PullId> {
        self.open
            .values()
            .find(|open| open.token == token)?
            .measurement
    }
    pub fn close(&mut self, token: RequestToken) -> Vec<PullId> {
        let Some(key) = self
            .open
            .iter()
            .find(|(_, open)| open.token == token)
            .map(|(key, _)| *key)
        else {
            return Vec::new();
        };
        self.open
            .remove(&key)
            .expect("located ask")
            .consumers
            .into_iter()
            .collect()
    }
    /// Same token and same remote reservation; invalid/repeated fallback is not
    /// an empty DATA success. The caller closes on invalid fallback.
    pub fn advance_recognition(&mut self, token: RequestToken) -> bool {
        let Some(open) = self.open.values_mut().find(|open| open.token == token) else {
            return false;
        };
        if open.bloom {
            return false;
        }
        open.bloom = true;
        true
    }
    /// Removes a ready waiter fairly. Caller regenerates GET recognition from
    /// current held bytes, never reuses the queued fingerprint blindly.
    pub fn take_ready_waiter(&mut self) -> Option<WaitingAsk> {
        if self.foreground() >= self.budget {
            return None;
        }
        let index = self.waiting.iter().position(|wait| {
            !self
                .open
                .contains_key(&(wait.ask.context.ring, wait.ask.remote))
        })?;
        self.waiting.remove(index)
    }
    pub(crate) fn retain_waiters(&mut self, keep: impl FnMut(&WaitingAsk) -> bool) {
        self.waiting.retain(keep);
    }
    pub fn cancel_pull(&mut self, pull: PullId) {
        self.waiting.retain(|wait| wait.consumer != pull);
        self.open.retain(|_, open| {
            open.consumers.remove(&pull);
            !open.consumers.is_empty()
        });
    }
    pub fn retire(&mut self, context: GenerationContext) {
        self.open.retain(|_, open| open.ask.context != context);
        self.waiting.retain(|wait| wait.ask.context != context);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReaderLevers {
    pub ask_while_discovering: bool,
    pub withhold: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PullPhase {
    Discovering,
    Asking,
    Complete,
}

#[derive(Debug)]
pub struct Pull {
    pub id: PullId,
    pub context: GenerationContext,
    pub shelf: Shelf,
    epoch: u64,
    levers: ReaderLevers,
    phase: PullPhase,
    members: Vec<NodeId>,
    issued: HashSet<NodeId>,
    index_results: HashSet<NodeId>,
    measurement_ids: Option<BTreeSet<NodeId>>,
    index_burst: usize,
    index_pause: Option<Deadline>,
    holders: VecDeque<NodeId>,
    known_holders: HashSet<NodeId>,
    listed_holders: HashSet<NodeId>,
    last_recognition: HashMap<NodeId, Fingerprint>,
    in_flight: HashSet<NodeId>,
    finished: HashSet<NodeId>,
    listing: Vec<ListingEntry>,
    settled: bool,
    width: usize,
    own_writes_released: bool,
    reconnect: Option<ReconnectDiscovery>,
}

#[derive(Debug, Default)]
struct ReconnectDiscovery {
    initial_holders: HashSet<NodeId>,
    terminal_holders: HashSet<NodeId>,
    sealed: bool,
}

impl Pull {
    /// Inputs are freshly shuffled by the caller with injected entropy; no
    /// production seeded RNG or profile name enters this policy owner.
    pub fn new(
        id: PullId,
        context: GenerationContext,
        shelf: Shelf,
        epoch: u64,
        levers: ReaderLevers,
        known_holders: Vec<NodeId>,
    ) -> Self {
        let mut unique = HashSet::new();
        let holders = known_holders
            .iter()
            .filter(|id| unique.insert(**id))
            .copied()
            .collect();
        let known_holders = unique;
        Self {
            id,
            context,
            shelf,
            epoch,
            levers,
            phase: PullPhase::Discovering,
            members: Vec::new(),
            issued: HashSet::new(),
            index_results: HashSet::new(),
            measurement_ids: None,
            index_burst: 0,
            index_pause: None,
            holders,
            known_holders,
            listed_holders: HashSet::new(),
            last_recognition: HashMap::new(),
            in_flight: HashSet::new(),
            finished: HashSet::new(),
            listing: Vec::new(),
            settled: false,
            width: 1,
            own_writes_released: false,
            reconnect: None,
        }
    }
    pub fn phase(&self) -> PullPhase {
        self.phase
    }
    #[cfg(test)]
    pub(crate) fn holder_membership(&self, id: NodeId) -> (bool, bool, bool) {
        (
            self.holders.contains(&id),
            self.in_flight.contains(&id),
            self.finished.contains(&id),
        )
    }
    pub fn listing(&self) -> &[ListingEntry] {
        &self.listing
    }
    pub(crate) fn with_measurement_ids(mut self, known_ids: BTreeSet<NodeId>) -> Self {
        self.measurement_ids = Some(known_ids);
        self
    }

    pub(crate) fn is_measurement(&self) -> bool {
        self.measurement_ids.is_some()
    }

    pub(crate) fn measurement_ids(&self) -> Option<&BTreeSet<NodeId>> {
        self.measurement_ids.as_ref()
    }

    pub(crate) fn remember_measured(&mut self, ids: impl Iterator<Item = NodeId>) {
        self.measurement_ids
            .as_mut()
            .expect("measurement read")
            .extend(ids);
    }

    /// An exhausted walk with no successful holder is unmeasured.
    pub(crate) fn completed_measurement(&self) -> Option<usize> {
        let ids = self.measurement_ids()?;
        (self.phase == PullPhase::Complete && !self.finished.is_empty()).then_some(ids.len())
    }

    pub fn writes_released(&self) -> bool {
        self.own_writes_released
    }
    pub fn discover_members(&mut self, members: &[NodeId], settled: bool) {
        let new = self.new_members(members);
        self.members.extend(new);
        self.settled = settled;
        self.update_phase();
    }
    fn new_members(&self, members: &[NodeId]) -> Vec<NodeId> {
        let mut unique = HashSet::new();
        members
            .iter()
            .filter(|id| !self.members.contains(id) && unique.insert(**id))
            .copied()
            .collect()
    }
    pub(crate) fn shuffle_discovered_members(
        &mut self,
        members: &[NodeId],
        entropy: &mut dyn Entropy,
    ) -> Result<(), StepError> {
        let new = self.new_members(members);
        if !new.is_empty() {
            let mut order = self.members.clone();
            order.extend(new);
            shuffle_unassigned(&mut order, |id| !self.issued.contains(id), entropy)?;
            self.members = order;
        }
        self.discover_members(&[], true);
        Ok(())
    }
    pub(crate) fn index_pause(&self) -> Option<Deadline> {
        self.index_pause
    }
    pub(crate) fn end_index_pause(&mut self) {
        self.index_pause = None;
    }
    pub(crate) fn next_index_pause(
        &self,
        entropy: &mut dyn Entropy,
    ) -> Result<Option<Duration>, StepError> {
        if self.index_burst + 1 != INDEX_BURST {
            return Ok(None);
        }
        // Uniform over 0..=50 ms; reject the incomplete final bucket.
        loop {
            let mut bytes = [0; 8];
            entropy.fill(&mut bytes).map_err(StepError::Entropy)?;
            let draw = u64::from_be_bytes(bytes);
            if draw < u64::MAX - u64::MAX % INDEX_JITTER_MILLIS {
                return Ok(Some(Duration::from_millis(draw % INDEX_JITTER_MILLIS)));
            }
        }
    }
    pub(crate) fn record_index_issue(&mut self, member: NodeId, pause: Option<Deadline>) {
        self.index_issued(member);
        self.index_burst = (self.index_burst + 1) % INDEX_BURST;
        debug_assert_eq!(self.index_burst == 0, pause.is_some());
        self.index_pause = pause;
    }
    fn update_phase(&mut self) {
        if self.phase == PullPhase::Complete {
            return;
        }
        if self.settled && self.members.iter().all(|id| self.issued.contains(id)) {
            self.phase = PullPhase::Asking;
        }
    }
    pub fn index_issued(&mut self, member: NodeId) {
        self.issued.insert(member);
        self.update_phase();
    }
    pub fn observe_listing(&mut self, listing: Listing) {
        if let Some(pass) = &mut self.reconnect
            && !pass.sealed
        {
            pass.initial_holders.extend(
                listing
                    .entries
                    .iter()
                    .map(|entry| entry.id)
                    .chain(listing.holder),
            );
        }
        for entry in listing.entries {
            if !self.listing.contains(&entry) {
                self.listing.push(entry);
            }
            self.listed_holders.insert(entry.id);
            self.add_holder(entry.id);
        }
        if let Some(holder) = listing.holder {
            self.listed_holders.insert(holder);
            self.add_holder(holder);
        }
    }
    pub(crate) fn has_listed_holder(&self, id: NodeId) -> bool {
        self.listed_holders.contains(&id)
    }
    pub(crate) fn shuffle_listing_holders(
        &mut self,
        listing: Listing,
        blocked: impl Fn(NodeId) -> bool,
        entropy: &mut dyn Entropy,
    ) -> Result<(), StepError> {
        let mut unique = HashSet::new();
        let new: Vec<_> = listing
            .entries
            .iter()
            .map(|entry| entry.id)
            .chain(listing.holder)
            .filter(|id| !self.known_holders.contains(id) && unique.insert(*id))
            .collect();
        if new.is_empty() {
            self.observe_listing(listing);
            return Ok(());
        }
        let mut order: Vec<_> = self.holders.iter().copied().chain(new).collect();
        shuffle_unassigned(
            &mut order,
            |id| !self.last_recognition.contains_key(id) && !blocked(*id),
            entropy,
        )?;
        self.observe_listing(listing);
        self.holders = order.into();
        Ok(())
    }
    pub(crate) fn track_reconnect(&mut self) {
        self.reconnect = Some(ReconnectDiscovery::default());
    }

    pub(crate) fn finish_index(&mut self, member: NodeId) {
        self.index_results.insert(member);
    }

    fn index_walk_finished(&self) -> bool {
        self.settled
            && self
                .members
                .iter()
                .all(|member| self.index_results.contains(member))
    }

    pub(crate) fn reconnect_progress(&mut self) -> Option<(&HashSet<NodeId>, bool)> {
        let index_finished = self.index_walk_finished();
        let pass = self.reconnect.as_mut()?;
        pass.sealed |= index_finished;
        Some((
            &pass.initial_holders,
            pass.sealed && pass.initial_holders.is_subset(&pass.terminal_holders),
        ))
    }

    pub(crate) fn reconnect_may_include(&self, remote: NodeId) -> bool {
        self.reconnect.as_ref().is_some_and(|pass| {
            !pass.terminal_holders.contains(&remote)
                && (!pass.sealed || pass.initial_holders.contains(&remote))
        })
    }

    fn reconnect_holder_finished(&mut self, id: NodeId) {
        if let Some(pass) = &mut self.reconnect {
            pass.terminal_holders.insert(id);
        }
    }
    fn add_holder(&mut self, id: NodeId) {
        if self.known_holders.insert(id) {
            self.holders.push_back(id);
        }
    }
    pub(crate) fn needs_ask(&self, ask: Ask) -> bool {
        if self.phase == PullPhase::Complete
            || ask.context != self.context
            || ask.shelf != self.shelf
        {
            return false;
        }
        match ask.kind {
            AskKind::Index { epoch } => {
                epoch == self.epoch
                    && self.members.contains(&ask.remote)
                    && !self.issued.contains(&ask.remote)
            }
            AskKind::Get { .. } => {
                self.get_enabled()
                    && self.holders.contains(&ask.remote)
                    && self.holder_pending(ask.remote)
            }
        }
    }
    fn get_enabled(&self) -> bool {
        self.phase == PullPhase::Asking || self.levers.ask_while_discovering
    }
    fn holder_pending(&self, id: NodeId) -> bool {
        !self.in_flight.contains(&id) && !self.finished.contains(&id)
    }
    pub(crate) fn has_holder_slot(&self) -> bool {
        self.in_flight.len() < self.width
    }
    /// Enumerate eligible intents in walk order. Only admitted foreground
    /// ownership consumes width; a candidate may still be resolving or busy.
    pub fn resume_pull(&self, fingerprint: [u8; 16]) -> Vec<Ask> {
        self.resume_pull_with(|| Ok::<_, std::convert::Infallible>(fingerprint))
            .expect("infallible fingerprint")
    }

    /// Only an eligible GET needs a fingerprint. INDEX intents keep their
    /// original order before GETs, and resume still returns exact asks.
    pub(crate) fn resume_pull_with<E>(
        &self,
        fingerprint: impl FnOnce() -> Result<[u8; 16], E>,
    ) -> Result<Vec<Ask>, E> {
        if self.phase == PullPhase::Complete {
            return Ok(Vec::new());
        }
        let mut asks: Vec<_> = self
            .members
            .iter()
            .filter(|member| self.index_pause.is_none() && !self.issued.contains(*member))
            .map(|remote| Ask {
                context: self.context,
                remote: *remote,
                shelf: self.shelf,
                kind: AskKind::Index { epoch: self.epoch },
            })
            .collect();
        if self.get_enabled() {
            let mut holders = self.holders.iter().filter(|id| self.holder_pending(**id));
            if let Some(first) = holders.next() {
                let fingerprint = fingerprint()?;
                asks.extend(std::iter::once(first).chain(holders).map(|remote| Ask {
                    context: self.context,
                    remote: *remote,
                    shelf: self.shelf,
                    kind: AskKind::Get { fingerprint },
                }));
            }
        }
        Ok(asks)
    }
    pub fn holder_issued(&mut self, id: NodeId, fingerprint: Fingerprint) {
        self.holder_recognition_sent(id, fingerprint);
        self.in_flight.insert(id);
    }
    pub(crate) fn holder_recognition_sent(&mut self, id: NodeId, fingerprint: Fingerprint) {
        self.last_recognition.insert(id, fingerprint);
    }
    pub fn holder_moved_background(&mut self, id: NodeId) {
        self.in_flight.remove(&id);
        self.holders.retain(|holder| *holder != id);
    }
    pub fn holder_failed(&mut self, id: NodeId) {
        self.reconnect_holder_finished(id);
        self.in_flight.remove(&id);
        self.holders.retain(|holder| *holder != id);
    }
    pub(crate) fn observe_continued_data(&mut self, fingerprints_equal: bool) {
        // A nonempty unequal round still widens the ordinary holder walk,
        // but this holder does not return to it while the same ask owns it.
        if !fingerprints_equal {
            self.width = self.width.saturating_add(1);
        }
    }
    pub fn observe_data(
        &mut self,
        id: NodeId,
        nonempty: bool,
        fingerprints_equal: bool,
        holder_answered: bool,
        current: Fingerprint,
    ) -> bool {
        self.in_flight.remove(&id);
        if self.phase == PullPhase::Complete || self.finished.contains(&id) {
            return false;
        }
        if !holder_answered {
            self.holders.retain(|holder| *holder != id);
            self.reconnect_holder_finished(id);
            return false;
        }
        let changed = self
            .last_recognition
            .get(&id)
            .is_some_and(|sent| *sent != current);
        if !nonempty || fingerprints_equal || !changed {
            self.reconnect_holder_finished(id);
            self.finished.insert(id);
            self.holders.retain(|holder| *holder != id);
            return self.release_own_writes(true, false);
        }
        self.width = self.width.saturating_add(1);
        if !self.holders.contains(&id) {
            self.holders.push_back(id);
        }
        false
    }
    pub fn release_own_writes(&mut self, holder_finished: bool, true_terminal: bool) -> bool {
        if self.is_measurement() || self.own_writes_released || (!holder_finished && !true_terminal)
        {
            return false;
        }
        self.own_writes_released = true;
        true
    }
    pub fn finish_if_terminal(&mut self, pool: &AskPool) -> bool {
        if self.phase != PullPhase::Asking
            || !self.settled
            || self.members.iter().any(|id| !self.issued.contains(id))
            || !self.holders.is_empty()
            || !self.in_flight.is_empty()
            || pool.owns(self.id)
        {
            return false;
        }
        self.phase = PullPhase::Complete;
        self.release_own_writes(false, true);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{AddressFamily, ConnectionId, Generation, RequestId};

    fn ask(fingerprint: u8) -> Ask {
        Ask {
            context: GenerationContext {
                ring: RingKey {
                    connection: ConnectionId(0),
                    family: AddressFamily::Ipv4,
                },
                generation: Generation(0),
            },
            remote: [1; 32],
            shelf: Shelf::cut(4, [0; 32]).unwrap(),
            kind: AskKind::Get {
                fingerprint: [fingerprint; 16],
            },
        }
    }

    fn token(at: Ask, id: u8) -> RequestToken {
        RequestToken {
            context: at.context,
            id: RequestId([id; 32]),
        }
    }

    #[test]
    fn terminal_measurement_distinguishes_a_missing_holder_from_an_empty_shelf() {
        let index = ask(0);
        let mut pull = Pull::new(
            PullId(1),
            index.context,
            index.shelf,
            0,
            ReaderLevers {
                ask_while_discovering: true,
                withhold: false,
            },
            vec![],
        )
        .with_measurement_ids(BTreeSet::new());
        pull.discover_members(&[index.remote], true);
        pull.index_issued(index.remote);
        assert_eq!(pull.completed_measurement(), None);
        pull.observe_listing(Listing {
            entries: vec![],
            holder: Some(index.remote),
        });
        pull.finish_index(index.remote);
        assert_eq!(pull.completed_measurement(), None);
        let pool = AskPool::new(1);
        assert!(!pull.finish_if_terminal(&pool));
        let mut failed = Pull::new(
            PullId(2),
            index.context,
            index.shelf,
            0,
            pull.levers,
            vec![],
        )
        .with_measurement_ids(BTreeSet::new());
        failed.discover_members(&[], true);
        assert!(failed.finish_if_terminal(&pool));
        assert_eq!(failed.completed_measurement(), None);
        pull.holder_issued(index.remote, [0; 16]);
        assert!(!pull.observe_data(index.remote, false, true, true, [0; 16]));
        assert!(pull.finish_if_terminal(&pool));
        assert_eq!(pull.completed_measurement(), Some(0));
        assert!(!pull.writes_released());
    }

    #[test]
    fn a_measurement_get_has_its_own_recognition_owner() {
        let mut pool = AskPool::new(1);
        let request = ask(0);
        let reader = PullId(1);
        let measurement = PullId(2);
        let first = token(request, 1);
        let second = token(request, 2);
        assert_eq!(
            pool.reserve_remote_ask(reader, request, first),
            Reservation::Started(first)
        );
        let reserve_measurement = |pool: &mut AskPool| {
            pool.reserve_scoped_ask_with(measurement, request, Some(measurement), || {
                Ok::<_, Infallible>(second)
            })
            .unwrap()
        };
        assert_eq!(reserve_measurement(&mut pool), Reservation::Waiting);
        assert_eq!(pool.close(first), vec![reader]);
        assert_eq!(reserve_measurement(&mut pool), Reservation::Started(second));
        assert_eq!(pool.measurement(second), Some(measurement));
        assert_eq!(pool.matching_owner(request, None), None);
        assert_eq!(
            pool.reserve_remote_ask(reader, request, first),
            Reservation::Waiting
        );
        assert_eq!(pool.close(second), vec![measurement]);
    }

    #[test]
    fn p3_ask_token_wrong_context_and_failed_preparation_do_not_admit() {
        let mut pool = AskPool::new(1);
        let consumer = PullId(1);
        let ask = ask(0);
        let mut wrong = token(ask, 1);
        wrong.context.generation = Generation(1);
        assert_eq!(
            pool.reserve_remote_ask(consumer, ask, wrong),
            Reservation::Budget
        );
        assert_eq!(
            pool.reserve_remote_ask_with(consumer, ask, || Err("entropy")),
            Err("entropy")
        );
        assert!(!pool.owns(consumer));
        assert_eq!(pool.foreground(), 0);
        let fresh = token(ask, 2);
        assert_eq!(
            pool.reserve_remote_ask(consumer, ask, fresh),
            Reservation::Started(fresh)
        );
    }

    #[test]
    fn stale_reader_waiter_is_removed_when_started_or_shared() {
        for shared in [false, true] {
            let mut pool = AskPool::new(2);
            let owner = PullId(1);
            let waiter = PullId(2);
            let old = ask(0);
            let current = ask(1);
            let first = token(current, 1);
            let second = token(current, 2);
            assert_eq!(
                pool.reserve_remote_ask(owner, current, first),
                Reservation::Started(first)
            );
            // Exact wire equality is still required for active sharing.
            assert_eq!(
                pool.reserve_remote_ask(waiter, old, second),
                Reservation::Waiting
            );
            let different_epoch = Ask {
                kind: AskKind::Index { epoch: 1 },
                ..old
            };
            let other_epoch = Ask {
                kind: AskKind::Index { epoch: 2 },
                ..old
            };
            assert_eq!(
                pool.reserve_remote_ask(waiter, different_epoch, second),
                Reservation::Waiting
            );
            assert_eq!(
                pool.reserve_remote_ask(waiter, other_epoch, second),
                Reservation::Waiting
            );
            assert_eq!(pool.waiter_count(waiter), 3);
            let expected = if shared {
                Reservation::Shared(first)
            } else {
                assert_eq!(pool.close(first), vec![owner]);
                Reservation::Started(second)
            };
            assert_eq!(pool.reserve_remote_ask(waiter, current, second), expected);
            pool.close(if shared { first } else { second });
            assert_eq!(pool.take_ready_waiter().unwrap().ask, different_epoch);
            assert_eq!(pool.take_ready_waiter().unwrap().ask, other_epoch);
            assert!(pool.take_ready_waiter().is_none());
            assert!(!pool.owns(waiter));
        }
    }

    #[test]
    fn unchanged_recognition_finishes_only_that_holder_and_releases_writes() {
        let get = ask(1);
        let other = [8; 32];
        let mut pull = Pull::new(
            PullId(1),
            get.context,
            get.shelf,
            0,
            ReaderLevers {
                ask_while_discovering: false,
                withhold: false,
            },
            vec![get.remote, other],
        );
        pull.discover_members(&[], true);
        pull.holder_issued(get.remote, [1; 16]);
        assert!(pull.observe_data(get.remote, true, false, true, [1; 16]));
        assert!(pull.writes_released());
        assert_eq!(pull.holder_membership(get.remote), (false, false, true));
        assert_eq!(
            pull.resume_pull([1; 16])
                .iter()
                .map(|ask| ask.remote)
                .collect::<Vec<_>>(),
            [other]
        );
        assert_eq!(pull.width, 1);
    }

    #[test]
    fn changed_recognition_keeps_the_holder_eligible_and_widens() {
        let get = ask(1);
        let mut pull = Pull::new(
            PullId(1),
            get.context,
            get.shelf,
            0,
            ReaderLevers {
                ask_while_discovering: false,
                withhold: false,
            },
            vec![get.remote],
        );
        pull.discover_members(&[], true);
        pull.holder_issued(get.remote, [1; 16]);
        assert!(!pull.observe_data(get.remote, true, false, true, [2; 16]));
        assert!(!pull.writes_released());
        assert!(pull.needs_ask(ask(2)));
        assert_eq!(pull.width, 2);
    }

    #[test]
    fn stale_reader_waiter_late_data_only_requeues_an_unfinished_holder() {
        let get = ask(1);
        let mut pull = Pull::new(
            PullId(1),
            get.context,
            get.shelf,
            0,
            ReaderLevers {
                ask_while_discovering: false,
                withhold: false,
            },
            vec![get.remote],
        );
        pull.discover_members(&[], true);
        assert!(pull.needs_ask(get));
        pull.holder_issued(get.remote, [1; 16]);
        assert!(!pull.needs_ask(get));
        pull.holder_moved_background(get.remote);
        assert!(!pull.needs_ask(get));
        assert!(!pull.observe_data(get.remote, true, false, true, [2; 16]));
        assert!(
            pull.needs_ask(get),
            "a needed follow-up survives a background completion"
        );
        pull.holder_issued(get.remote, [2; 16]);
        assert!(pull.observe_data(get.remote, true, true, true, [3; 16]));
        assert!(!pull.observe_data(get.remote, true, false, true, [3; 16]));
        assert_eq!(pull.holder_membership(get.remote), (false, false, true));
        assert!(pull.finish_if_terminal(&AskPool::new(2)));
    }

    #[test]
    fn reconnect_failed_ask_ends_inventory_participation_without_successful_write_release() {
        let get = ask(1);
        let member = [2; 32];
        let mut pull = Pull::new(
            PullId(1),
            get.context,
            get.shelf,
            0,
            ReaderLevers {
                ask_while_discovering: false,
                withhold: false,
            },
            Vec::new(),
        );
        pull.track_reconnect();
        pull.discover_members(&[member], true);
        pull.index_issued(member);
        pull.observe_listing(Listing {
            entries: Vec::new(),
            holder: Some(get.remote),
        });
        pull.finish_index(member);
        assert!(!pull.reconnect_progress().unwrap().1);
        assert!(pull.needs_ask(get));

        let mut pool = AskPool::new(1);
        let request = token(get, 1);
        assert_eq!(
            pool.reserve_remote_ask(pull.id, get, request),
            Reservation::Started(request)
        );
        pull.holder_issued(get.remote, [1; 16]);
        // Refusal and give-up both go through Node::close_failed_reader:
        // close the owning ask, then give each consumer the failure.
        assert_eq!(pool.close(request), vec![pull.id]);
        pull.holder_failed(get.remote);
        assert!(!pull.reconnect_may_include(get.remote));
        assert_eq!(
            pull.reconnect_progress(),
            Some((&HashSet::from([get.remote]), true))
        );
        assert_eq!(pull.holder_membership(get.remote), (false, false, false));
        assert!(!pull.writes_released());
        assert!(pull.finish_if_terminal(&pool));
        assert!(
            pull.writes_released(),
            "only the ordinary pull terminal releases writes"
        );
    }
}
