//! Per-device ask ownership and resumable per-shelf walks are separate owners.
use crate::contract::{GenerationContext, NetworkOutcome, RequestToken, RingKey};
use crate::directory::{Listing, ListingEntry};
use crate::seats::NodeId;
use crate::tenant::Shelf;
use std::collections::{HashMap, HashSet, VecDeque};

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
    pub fn reserve_remote_ask(
        &mut self,
        consumer: PullId,
        ask: Ask,
        token: RequestToken,
    ) -> Reservation {
        let key = (ask.context.ring, ask.remote);
        if let Some(open) = self.open.get_mut(&key) {
            if open.ask == ask {
                open.consumers.insert(consumer);
                return Reservation::Shared(open.token);
            }
            if !self
                .waiting
                .iter()
                .any(|wait| wait.consumer == consumer && wait.ask == ask)
            {
                self.waiting.push_back(WaitingAsk { consumer, ask });
            }
            return Reservation::Waiting;
        }
        if self.foreground() >= self.budget {
            return Reservation::Budget;
        }
        if token.context != ask.context {
            return Reservation::Budget;
        }
        self.open.insert(
            key,
            OpenAsk {
                ask,
                token,
                foreground: true,
                consumers: HashSet::from([consumer]),
                bloom: false,
            },
        );
        Reservation::Started(token)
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
            NetworkOutcome::DirectUnreachable => {
                open.foreground = false;
                ReachProgress::CarryAndAdvance
            }
            NetworkOutcome::FinalDelivered => {
                open.foreground = false;
                ReachProgress::Advance
            }
            NetworkOutcome::IntermediateAccepted { .. } => ReachProgress::Keep,
            NetworkOutcome::Refused | NetworkOutcome::GaveUp => {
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
    holders: VecDeque<NodeId>,
    known_holders: HashSet<NodeId>,
    in_flight: HashSet<NodeId>,
    finished: HashSet<NodeId>,
    listing: Vec<ListingEntry>,
    settled: bool,
    width: usize,
    own_writes_released: bool,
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
            holders,
            known_holders,
            in_flight: HashSet::new(),
            finished: HashSet::new(),
            listing: Vec::new(),
            settled: false,
            width: 1,
            own_writes_released: false,
        }
    }
    pub fn phase(&self) -> PullPhase {
        self.phase
    }
    pub fn listing(&self) -> &[ListingEntry] {
        &self.listing
    }
    pub fn writes_released(&self) -> bool {
        self.own_writes_released
    }
    pub fn discover_members(&mut self, members: &[NodeId], settled: bool) {
        for id in members {
            if !self.members.contains(id) {
                self.members.push(*id);
            }
        }
        self.settled = settled;
        self.update_phase();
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
        for entry in listing.entries {
            if !self.listing.contains(&entry) {
                self.listing.push(entry);
            }
            self.add_holder(entry.id);
        }
        if let Some(holder) = listing.holder {
            self.add_holder(holder);
        }
    }
    fn add_holder(&mut self, id: NodeId) {
        if self.known_holders.insert(id) {
            self.holders.push_back(id);
        }
    }
    pub fn resume_pull(&self, fingerprint: [u8; 16]) -> Vec<Ask> {
        if self.phase == PullPhase::Complete {
            return Vec::new();
        }
        let mut asks: Vec<_> = self
            .members
            .iter()
            .filter(|member| !self.issued.contains(*member))
            .map(|remote| Ask {
                context: self.context,
                remote: *remote,
                shelf: self.shelf,
                kind: AskKind::Index { epoch: self.epoch },
            })
            .collect();
        if self.phase == PullPhase::Asking || self.levers.ask_while_discovering {
            asks.extend(
                self.holders
                    .iter()
                    .filter(|id| !self.in_flight.contains(*id) && !self.finished.contains(*id))
                    .take(self.width.saturating_sub(self.in_flight.len()))
                    .map(|remote| Ask {
                        context: self.context,
                        remote: *remote,
                        shelf: self.shelf,
                        kind: AskKind::Get { fingerprint },
                    }),
            );
        }
        asks
    }
    pub fn holder_issued(&mut self, id: NodeId) {
        self.in_flight.insert(id);
    }
    pub fn holder_moved_background(&mut self, id: NodeId) {
        self.in_flight.remove(&id);
        self.holders.retain(|holder| *holder != id);
    }
    pub fn holder_failed(&mut self, id: NodeId) {
        self.in_flight.remove(&id);
        self.holders.retain(|holder| *holder != id);
    }
    pub fn observe_data(
        &mut self,
        id: NodeId,
        nonempty: bool,
        fingerprints_equal: bool,
        all_admitted: bool,
    ) -> bool {
        self.in_flight.remove(&id);
        if !all_admitted {
            self.holders.retain(|holder| *holder != id);
            return false;
        }
        if !nonempty || fingerprints_equal {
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
        if self.own_writes_released || (!holder_finished && !true_terminal) {
            return false;
        }
        self.own_writes_released = true;
        true
    }
    pub fn finish_if_terminal(&mut self, pool: &AskPool) -> bool {
        if self.phase != PullPhase::Asking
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
