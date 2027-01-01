//! Volatile observations. A shelf walk can serve several interests, but
//! currency belongs to a particular owner and the whole ready-ring cut.
use super::*;
use crate::clock::receipt_expired;

#[derive(Default)]
pub(in crate::events) struct ContactGate {
    epoch: u64,
    contexts: HashSet<GenerationContext>,
    pulls: HashMap<PullId, Inventory>,
    readings: BTreeMap<NodeId, Reading>,
    parked: HashMap<NodeId, Shelf>,
}

struct Inventory {
    seen: BTreeSet<NodeId>,
    exclusive: bool,
}

struct Reading {
    sweep: CardSweep,
    outstanding: HashSet<PullId>,
    remote: bool,
    wake: bool,
}

impl ContactGate {
    pub(in crate::events) fn has_pulls(&self) -> bool {
        !self.pulls.is_empty()
    }

    pub(in crate::events) fn inventory(&self, id: PullId) -> Option<&BTreeSet<NodeId>> {
        Some(&self.pulls.get(&id)?.seen)
    }

    pub(in crate::events) fn exclusive(&self, id: PullId) -> bool {
        self.pulls.get(&id).is_some_and(|pull| pull.exclusive)
    }

    pub(in crate::events) fn share(&mut self, id: PullId) {
        if let Some(pull) = self.pulls.get_mut(&id) {
            pull.exclusive = false;
        }
    }

    pub(in crate::events) fn wake(&mut self, shelf: Shelf) {
        self.parked.retain(|_, waiting| *waiting != shelf);
        for reading in self.readings.values_mut() {
            reading.wake |= reading.sweep.shelf() == shelf;
        }
    }

    pub(in crate::events) fn retry(&mut self) {
        self.parked.clear();
    }

    fn observe(&mut self, id: NodeId, boxed: &VerifiedBox) {
        let used: usize = self
            .readings
            .values()
            .map(|r| r.sweep.partial_bytes())
            .sum();
        let sweep = &mut self.readings.get_mut(&id).expect("active owner").sweep;
        let others = used - sweep.partial_bytes();
        // A bad wrap, wrong epoch or unrelated card rejects only that object.
        let _ = sweep.observe(boxed);
        while sweep.partial_bytes() > v0::REASSEMBLY_BYTES.saturating_sub(others) {
            sweep.evict_oldest();
        }
    }

    pub(in crate::events) fn observe_page(&mut self, pull: PullId, boxes: &[VerifiedBox]) {
        let Some(inventory) = self.pulls.get_mut(&pull) else {
            return;
        };
        inventory.seen.extend(boxes.iter().map(VerifiedBox::id));
        let owners: Vec<_> = self
            .readings
            .iter()
            .filter_map(|(&id, r)| r.outstanding.contains(&pull).then_some(id))
            .collect();
        for id in owners {
            for boxed in boxes {
                self.observe(id, boxed);
            }
        }
    }

    pub(in crate::events) fn terminal(&mut self, pull: PullId) {
        if self.pulls.remove(&pull).is_some() {
            for reading in self.readings.values_mut() {
                reading.outstanding.remove(&pull);
            }
        }
    }

    pub(in crate::events) fn completed(&self) -> Option<NodeId> {
        self.readings
            .iter()
            .find_map(|(&id, r)| r.outstanding.is_empty().then_some(id))
    }
}

impl Node {
    pub(in crate::events) fn contact_response(&mut self, id: PullId, key: RingKey, peer: Peer) {
        if self.contact_gate.has_pulls()
            && self
                .peer_for(key)
                .is_some_and(|own| peer.id != own.id && peer.pointer != own.pointer)
        {
            for reading in self.contact_gate.readings.values_mut() {
                reading.remote |= reading.outstanding.contains(&id);
            }
        }
    }

    // Losing even one participant invalidates the entire observation,
    // including rings that reached terminal before the loss.
    fn reconcile_contact_gate(&mut self) {
        let epoch = Self::network_epoch(self.last_clock);
        let contexts: HashSet<_> = self
            .rings
            .values()
            .filter(|work| {
                self.online
                    && !self.state.airplane
                    && work.ring.phase() == RingPhase::Ready
                    && work.ring.epoch() == epoch
            })
            .map(|work| work.ring.context())
            .collect();
        let gate = &mut self.contact_gate;
        if gate.epoch != epoch || gate.contexts != contexts {
            gate.readings.clear();
            gate.parked.clear();
            gate.epoch = epoch;
            gate.contexts = contexts;
        }
        let current = |id: &NodeId| {
            self.state
                .pending_contacts
                .iter()
                .any(|row| row.request_id == *id && row.conflict().is_none())
                || self
                    .state
                    .outbound_knocks
                    .iter()
                    .any(|row| row.thread.keys.thread_id == *id && !row.window_closed)
        };
        gate.parked.retain(|id, _| current(id));
        gate.readings.retain(|id, reading| {
            current(id)
                && reading
                    .outstanding
                    .iter()
                    .all(|pull| self.pulls.contains_key(pull))
        });
        let mut retire = HashSet::new();
        gate.pulls.retain(|pull, inventory| {
            let needed = gate.readings.values().any(|r| r.outstanding.contains(pull));
            if !needed && inventory.exclusive {
                retire.insert(*pull);
            }
            needed
        });
        self.retire_reader_pulls(retire);
    }

    fn observe_local_contact(&mut self, id: NodeId, read: &mut ReadBoxBody<'_>) {
        let now = self.current_wall();
        let gate = &mut self.contact_gate;
        let shelf = gate.readings[&id].sweep.shelf();
        let held = self.state.held.iter().filter_map(|(_, boxed, received)| {
            (boxed.placement() == shelf && !receipt_expired(*received, Self::ttl(), now))
                .then_some(boxed)
        });
        for boxed in held {
            if let Ok(body) = boxed.materialize(read) {
                gate.observe(id, &body);
            }
        }
        for work in self.rings.values() {
            if gate.contexts.contains(&work.ring.context()) {
                for boxed in work.directory.mailbox().deposited_members(shelf) {
                    if let Ok(body) = boxed.materialize(read) {
                        gate.observe(id, &body);
                    }
                }
            }
        }
    }

    fn start_contact_readings(
        &mut self,
        entropy: &mut dyn Entropy,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Effects, StepError> {
        let gate = &self.contact_gate;
        if !gate
            .contexts
            .iter()
            .any(|ctx| self.has_remote_contacts(ctx.ring))
        {
            return Ok(Vec::new());
        }
        let mut groups = BTreeMap::<Shelf, Vec<_>>::new();
        for row in &self.state.pending_contacts {
            let id = row.request_id;
            if row.conflict().is_some()
                || gate.parked.contains_key(&id)
                || gate.readings.contains_key(&id)
            {
                continue;
            }
            let sweep = row.sweep(gate.epoch).map_err(knock_error)?;
            groups.entry(sweep.shelf()).or_default().push((id, sweep));
        }
        for row in &self.state.outbound_knocks {
            let id = row.thread.keys.thread_id;
            if row.window_closed || gate.parked.contains_key(&id) || gate.readings.contains_key(&id)
            {
                continue;
            }
            let sweep = CardSweep::new(&row.path, gate.epoch, None).map_err(knock_error)?;
            groups.entry(sweep.shelf()).or_default().push((id, sweep));
        }
        let mut started = false;
        for (shelf, owners) in groups {
            // No page replay buffer: late arrivals wait for a new walk on
            // every ring. Attach the entire new cohort before issuing asks.
            if self
                .contact_gate
                .contexts
                .iter()
                .any(|&ctx| self.active_reader_pull(ctx, shelf).is_some())
            {
                continue;
            }
            let mut outstanding = HashSet::new();
            let tenant = self.tenants.contains_key(&shelf);
            let rings: Vec<_> = self
                .contact_gate
                .contexts
                .iter()
                .map(|ctx| ctx.ring)
                .collect();
            for key in rings {
                let ring = self.reader_pull_ring(key).ok_or(StepError::InvalidInput)?;
                let pull = self.ensure_reader_pull(
                    &ring,
                    shelf,
                    tenant,
                    false,
                    PullPriority::Interactive,
                    entropy,
                )?;
                self.contact_gate.pulls.insert(
                    pull,
                    Inventory {
                        seen: BTreeSet::new(),
                        exclusive: !tenant,
                    },
                );
                outstanding.insert(pull);
            }
            for (id, sweep) in owners {
                self.contact_gate.readings.insert(
                    id,
                    Reading {
                        sweep,
                        outstanding: outstanding.clone(),
                        remote: false,
                        wake: false,
                    },
                );
                self.observe_local_contact(id, read);
            }
            started = true;
        }
        if started {
            self.advance_pulls(entropy)
        } else {
            Ok(Vec::new())
        }
    }

    pub(in crate::events) fn drain_contact_gate(
        &mut self,
        entropy: &mut dyn Entropy,
        read: &mut ReadBoxBody<'_>,
    ) -> Result<Effects, StepError> {
        if self.state.pending_contacts.is_empty()
            && self.state.outbound_knocks.is_empty()
            && self.contact_gate.readings.is_empty()
            && self.contact_gate.parked.is_empty()
        {
            return Ok(Vec::new());
        }
        self.reconcile_contact_gate();
        while let Some(id) = self.contact_gate.completed() {
            // A local deposit may have arrived after our own INDEX answer.
            self.observe_local_contact(id, read);
            let reading = self
                .contact_gate
                .readings
                .remove(&id)
                .expect("completed owner");
            let shelf = reading.sweep.shelf();
            if !reading.remote {
                if !reading.wake {
                    self.contact_gate.parked.insert(id, shelf);
                }
                continue;
            }
            if let Some(index) = self
                .state
                .outbound_knocks
                .iter()
                .position(|row| row.thread.keys.thread_id == id)
            {
                match self.finish_live_contact(index, &reading.sweep) {
                    Ok(Some(effects)) => return Ok(effects),
                    Ok(None) => {}
                    Err(error) => {
                        // Keep this terminal decision ahead of any later
                        // release if preparing the erase checkpoint failed.
                        self.contact_gate.readings.insert(id, reading);
                        return Err(error);
                    }
                }
                if !reading.wake {
                    self.contact_gate.parked.insert(id, shelf);
                }
                continue;
            }
            let effects = self.finish_pending_contact(id, reading.sweep, entropy)?;
            // Promotion has already observed this exact cut. The next wake,
            // cadence or context change will start a fresh live observation.
            if !reading.wake
                && let Some(live) = self
                    .state
                    .outbound_knocks
                    .iter()
                    .find(|row| row.request_id == Some(id))
            {
                self.contact_gate
                    .parked
                    .insert(live.thread.keys.thread_id, shelf);
            }
            if !reading.wake
                && self
                    .state
                    .pending_contacts
                    .iter()
                    .any(|row| row.request_id == id && row.status() == ContactStatus::Unavailable)
            {
                self.contact_gate.parked.insert(id, shelf);
            }
            if self.pending.is_some() {
                return Ok(effects);
            }
        }
        self.start_contact_readings(entropy, read)
    }
}
