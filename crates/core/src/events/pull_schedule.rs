//! Start reader and registration discovery only for the triggering scope.
use super::*;
use crate::first_contact::card_shelf;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum PullPriority {
    #[default]
    Background,
    Interactive,
}

#[derive(Clone, Copy)]
pub(super) enum PullScope {
    Wake(Shelf),
    BeforeWrite(Shelf),
    DepthSample(Shelf),
    ParentListing(Shelf),
    RejoinRegistrations,
    RejoinReaders,
    AllHeld,
}

pub(super) fn covering_read_shelf(placement: Shelf) -> Result<Shelf, StepError> {
    placement
        .depth()
        .checked_sub(1)
        .and_then(|depth| Shelf::cut(depth, placement.key()))
        .ok_or(StepError::InvalidInput)
}

impl Node {
    /// The size of the configured floor tenancy; zero when the option is off.
    pub fn distribution_centre_shelf_count(&self) -> usize {
        if self.config.distribution_centre {
            1 << self.kcontrol.minimum_depth()
        } else {
            0
        }
    }

    pub(super) fn distribution_centre_shelves(&self) -> impl Iterator<Item = Shelf> + use<> {
        let depth = self.kcontrol.minimum_depth();
        (0..self.distribution_centre_shelf_count()).map(move |prefix| {
            // Move the prefix into the high bits of the padded key. The
            // shallow-floor check keeps every prefix inside these two bytes.
            let prefix = (prefix as u16).rotate_right(u32::from(depth));
            let mut key = [0; 32];
            key[..2].copy_from_slice(&prefix.to_be_bytes());
            Shelf::new(depth, key).expect("padded floor shelf")
        })
    }

    pub(super) fn schedule_pulls(
        &mut self,
        key: RingKey,
        scope: PullScope,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        if matches!(scope, PullScope::RejoinRegistrations) {
            return self.begin_registrations(key, entropy);
        }
        let Some(ring) = self.reader_pull_ring(key) else {
            return Ok(Vec::new());
        };
        match scope {
            PullScope::Wake(shelf) if !self.tenants.contains_key(&shelf) => Ok(Vec::new()),
            PullScope::Wake(shelf) | PullScope::BeforeWrite(shelf) => {
                let id = self.ensure_reader_pull(
                    &ring,
                    shelf,
                    true,
                    false,
                    PullPriority::Interactive,
                    entropy,
                )?;
                self.share_candidate_pull(id);
                self.reply_only_pulls.remove(&id);
                self.attach_reply_owners(id, ring.epoch, shelf)?;
                self.attach_candidate_owners(id, shelf);
                self.advance_pulls(entropy)
            }
            PullScope::DepthSample(shelf) => {
                let id = self.ensure_reader_pull(
                    &ring,
                    shelf,
                    true,
                    false,
                    PullPriority::Background,
                    entropy,
                )?;
                self.share_candidate_pull(id);
                // The sampling owner starts every shelf before advancing the round.
                self.reply_only_pulls.remove(&id);
                self.attach_reply_owners(id, ring.epoch, shelf)?;
                self.attach_candidate_owners(id, shelf);
                self.depth_work.track_sample(shelf, id);
                Ok(Vec::new())
            }
            PullScope::ParentListing(shelf) => {
                self.begin_parent_listing(ring, shelf)?;
                self.advance_pulls(entropy)
            }
            PullScope::RejoinReaders => self.begin_reader_pulls(&ring, entropy),
            PullScope::AllHeld => {
                let mut effects = self.begin_reader_pulls(&ring, entropy)?;
                effects.extend(self.begin_registrations(key, entropy)?);
                Ok(effects)
            }
            PullScope::RejoinRegistrations => unreachable!("handled before the ready fence"),
        }
    }

    fn begin_reader_pulls(
        &mut self,
        ring: &ReaderPullRing,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let key = ring.context.ring;
        let reconnect = self
            .reconnect_inventory
            .as_mut()
            .is_some_and(|inventory| inventory.begin_ring(key));
        // Only a full shelf sweep releases the previous withheld contribution.
        self.release_serving_withhold();
        let wall = self.current_wall();
        let mut shelves = Vec::new();
        let mut historical = Vec::new();
        let mut own_shelves = BTreeMap::<Shelf, BTreeSet<ConversationId>>::new();
        for (&conv_id, conv) in &self.state.conversations {
            let knowledge = &conv.knowledge;
            let live = knowledge.clock.held_epochs(wall);
            for row in &knowledge.writers {
                let own = self.restored_writers.get(&conv_id).is_some_and(|writer| {
                    writer
                        .rings
                        .get(&key)
                        .is_some_and(|pass| pass.context.is_none())
                        && row.current_writer()
                        && row.stream_index == writer.stream
                        && crate::identity::cert_digest(&row.cert).ok() == Some(writer.cert)
                });
                for &epoch in &live {
                    let shelf = stream_shelf(
                        &knowledge.secret,
                        &row.stream_index,
                        epoch,
                        self.kcontrol.read_depth(),
                    )
                    .map_err(|_| StepError::InvalidInput)?;
                    if !shelves.contains(&shelf) {
                        shelves.push(shelf);
                    }
                    if own {
                        own_shelves.entry(shelf).or_default().insert(conv_id);
                    }
                }
                // Reconnect, own-history verification, and an incomplete peer
                // opening can each discover unheld historical shelves.
                let opening_peer = conv.opening_needs_history()
                    && conv
                        .author
                        .as_ref()
                        .is_some_and(|author| row.stream_index != author.identity.stream_index);
                if (reconnect || own || opening_peer)
                    && let Some(tip) = &row.tip
                {
                    for epoch in knowledge.clock.recovery_epochs(wall).rev() {
                        if epoch < tip.epoch {
                            break;
                        }
                        if !live.contains(&epoch) {
                            let shelf = stream_shelf(
                                &knowledge.secret,
                                &row.stream_index,
                                epoch,
                                self.kcontrol.read_depth(),
                            )
                            .map_err(|_| StepError::InvalidInput)?;
                            if !historical.contains(&shelf) {
                                historical.push(shelf);
                            }
                            if own {
                                own_shelves.entry(shelf).or_default().insert(conv_id);
                            }
                        }
                    }
                }
            }
        }
        for record in &self.state.census.records {
            if let Some(read) = record.read_shelf()
                && !shelves.contains(&read)
            {
                shelves.push(read);
            }
        }
        for entry in &self.state.outbox {
            if self.outbox_entry_is_current(entry) {
                let read = covering_read_shelf(entry.boxed.placement())?;
                if !shelves.contains(&read) {
                    shelves.push(read);
                }
            }
        }
        for (&shelf, tenant) in self.tenants.iter() {
            // A former live shelf can leave an empty tenant record.
            if tenant.next_expiry().is_some() && !shelves.contains(&shelf) {
                shelves.push(shelf);
            }
        }
        // Recovery-only shelves use the current directory edition without
        // creating tenancy unless also covered by the configured floor.
        historical.retain(|shelf| !shelves.contains(shelf));
        let centre = self
            .distribution_centre_shelves()
            .filter(|shelf| !shelves.contains(shelf) && !historical.contains(shelf))
            .collect::<Vec<_>>();
        let centre_floor = self
            .config
            .distribution_centre
            .then_some(self.kcontrol.minimum_depth());
        for (shelf, tenant, reconnect) in shelves
            .into_iter()
            .map(|shelf| (shelf, true, reconnect))
            .chain(
                historical
                    .into_iter()
                    .map(|shelf| (shelf, Some(shelf.depth()) == centre_floor, reconnect)),
            )
            // Extra tenancies do not gate the conversation reconnect batch.
            .chain(centre.into_iter().map(|shelf| (shelf, true, false)))
        {
            let owners = own_shelves.remove(&shelf).unwrap_or_default();
            let id = self.ensure_reader_pull(
                ring,
                shelf,
                tenant,
                reconnect,
                PullPriority::Background,
                entropy,
            )?;
            self.share_candidate_pull(id);
            self.reply_only_pulls.remove(&id);
            self.track_own_pull(key, id, owners);
        }
        for shelf in self.pending_reply_shelves()? {
            let id = self.ensure_reader_pull(
                ring,
                shelf,
                true,
                false,
                PullPriority::Background,
                entropy,
            )?;
            self.share_candidate_pull(id);
        }
        if let Some(shelf) = self.prepare_card_read(ring.epoch)? {
            let id = self.ensure_reader_pull(
                ring,
                shelf,
                false,
                false,
                PullPriority::Background,
                entropy,
            )?;
            self.reply_only_pulls.remove(&id);
        }
        for writer in self.restored_writers.values_mut() {
            if let Some(pass) = writer.rings.get_mut(&key) {
                pass.context.get_or_insert(ring.context);
            }
        }
        self.begin_reply_pulls(ring, entropy)?;
        self.begin_candidate_pulls(ring, self.candidate_shelves(), entropy)?;
        self.advance_pulls(entropy)
    }

    fn share_candidate_pull(&mut self, id: PullId) {
        if let Some(work) = self.candidate_pulls.get_mut(&id) {
            work.exclusive = false;
            work.seen = None;
        }
    }

    pub(super) fn attach_candidate_owners(&mut self, id: PullId, shelf: Shelf) {
        if let Some(plan) = self.candidate_shelves().remove(&shelf) {
            self.candidate_pulls
                .entry(id)
                .or_insert_with(|| CandidatePull {
                    owners: BTreeMap::new(),
                    exclusive: false,
                    seen: None,
                })
                .owners = plan.owners;
            self.reply_only_pulls.remove(&id);
        }
    }

    fn begin_candidate_pulls(
        &mut self,
        ring: &ReaderPullRing,
        shelves: BTreeMap<Shelf, CandidateShelf>,
        entropy: &mut dyn Entropy,
    ) -> Result<(), StepError> {
        let mut shelves: Vec<_> = shelves.into_iter().collect();
        shelves.sort_by_key(|(shelf, plan)| (!plan.live, std::cmp::Reverse(plan.newest), *shelf));
        for (shelf, plan) in shelves {
            let active = self.active_reader_pull(ring.context, shelf);
            let floor =
                self.config.distribution_centre && shelf.depth() == self.kcontrol.minimum_depth();
            let tenant = plan.live || floor || self.tenants.contains_key(&shelf);
            let exclusive = active
                .and_then(|id| self.candidate_pulls.get(&id))
                .map_or(active.is_none() && !floor, |work| work.exclusive);
            let id = self.ensure_reader_pull(
                ring,
                shelf,
                tenant,
                false,
                PullPriority::Background,
                entropy,
            )?;
            let work = self
                .candidate_pulls
                .entry(id)
                .or_insert_with(|| CandidatePull {
                    owners: BTreeMap::new(),
                    exclusive,
                    seen: (exclusive && !tenant).then(BTreeSet::new),
                });
            if tenant {
                work.seen = None;
            }
            work.owners = plan.owners;
            self.reply_only_pulls.remove(&id);
        }
        Ok(())
    }

    pub(super) fn refresh_candidate_pulls(
        &mut self,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let shelves = self.candidate_shelves();
        let mut retire = HashSet::new();
        self.candidate_pulls.retain(|id, owners| {
            if self
                .pulls
                .get(id)
                .is_some_and(|work| shelves.contains_key(&work.pull.shelf))
            {
                true
            } else {
                if owners.exclusive {
                    retire.insert(*id);
                }
                false
            }
        });
        self.retire_reader_pulls(retire);
        let mut scheduled = false;
        for key in self.rings.keys().copied().collect::<Vec<_>>() {
            if let Some(ring) = self.reader_pull_ring(key) {
                self.begin_candidate_pulls(&ring, self.candidate_shelves(), entropy)?;
                scheduled = true;
            }
        }
        if scheduled {
            self.advance_pulls(entropy)
        } else {
            Ok(Vec::new())
        }
    }

    pub(super) fn schedule_new_reply_pulls(
        &mut self,
        key: RingKey,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let Some(ring) = self.reader_pull_ring(key) else {
            return Ok(Vec::new());
        };
        self.begin_reply_pulls(&ring, entropy)?;
        self.advance_pulls(entropy)
    }

    fn attach_reply_owners(
        &mut self,
        id: PullId,
        epoch: u64,
        shelf: Shelf,
    ) -> Result<(), StepError> {
        if let Some(owners) = self.reply_shelves(epoch)?.remove(&shelf) {
            self.reply_pulls.insert(id, owners);
        }
        Ok(())
    }

    fn begin_reply_pulls(
        &mut self,
        ring: &ReaderPullRing,
        entropy: &mut dyn Entropy,
    ) -> Result<(), StepError> {
        for (shelf, owners) in self.reply_shelves(ring.epoch)? {
            let shared = self.active_reader_pull(ring.context, shelf).is_some();
            let id = self.ensure_reader_pull(
                ring,
                shelf,
                true,
                false,
                PullPriority::Background,
                entropy,
            )?;
            self.share_candidate_pull(id);
            if !shared {
                self.reply_only_pulls.insert(id);
            }
            self.reply_pulls.insert(id, owners);
        }
        Ok(())
    }

    fn ensure_reader_pull(
        &mut self,
        ring: &ReaderPullRing,
        shelf: Shelf,
        tenant: bool,
        reconnect: bool,
        priority: PullPriority,
        entropy: &mut dyn Entropy,
    ) -> Result<PullId, StepError> {
        if let Some(id) = self.active_reader_pull(ring.context, shelf) {
            let discovery = self.pulls.get_mut(&id).expect("active reader pull");
            discovery.priority = discovery.priority.max(priority);
            if reconnect
                && self
                    .candidate_pulls
                    .get(&id)
                    .is_some_and(|work| work.exclusive)
            {
                discovery.pull.track_reconnect();
                self.reconnect_inventory
                    .as_mut()
                    .expect("open reconnect")
                    .track(id);
            }
            if tenant
                && let std::collections::btree_map::Entry::Vacant(entry) = self.tenants.entry(shelf)
            {
                entry
                    .insert(Tenant::new(shelf, Self::ttl(), self.config.tenant_capacity))
                    .begin_pull();
            }
            return Ok(id);
        }
        if tenant {
            self.tenants
                .entry(shelf)
                .or_insert_with(|| Tenant::new(shelf, Self::ttl(), self.config.tenant_capacity))
                .begin_pull();
        }
        let id = self.allocate_pull_id()?;
        let mut known = self
            .known_holders
            .get(&shelf_ring_key(ring.context.ring, shelf))
            .cloned()
            .unwrap_or_default();
        shuffle(&mut known, entropy)?;
        let mut pull = Pull::new(
            id,
            ring.context,
            shelf,
            ring.epoch,
            self.config.levers,
            known,
        );
        if reconnect {
            pull.track_reconnect();
            self.reconnect_inventory
                .as_mut()
                .expect("open reconnect")
                .track(id);
        }
        let mut discovery = Discovery::new(Lookup::new(shelf.key(), ring.candidates.clone()), pull);
        discovery.priority = priority;
        self.pulls.insert(id, discovery);
        Ok(id)
    }

    fn begin_parent_listing(
        &mut self,
        ring: ReaderPullRing,
        shelf: Shelf,
    ) -> Result<(), StepError> {
        let id = self.allocate_pull_id()?;
        let pull = Pull::new(
            id,
            ring.context,
            shelf,
            ring.epoch,
            self.config.levers,
            vec![],
        )
        .listing_only();
        self.pulls.insert(
            id,
            Discovery::new(Lookup::new(shelf.key(), ring.candidates), pull),
        );
        self.depth_work.track_parent(id);
        Ok(())
    }

    fn begin_registrations(
        &mut self,
        key: RingKey,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let ladders = self.registration_ladders()?;
        self.retain_registration_ladders(&ladders);
        for ladder in ladders {
            self.registration_discovery(key, ladder);
        }
        self.advance_registrations(key, entropy)
    }

    pub(super) fn ensure_write_ladder_for_custody(
        &mut self,
        placements: BTreeSet<Shelf>,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let mut effects = Vec::new();
        if placements.is_empty() {
            return Ok(effects);
        }
        let mut rings: Vec<_> = self.rings.keys().copied().collect();
        rings.sort_by_key(|key| (key.connection.0, key.family == AddressFamily::Ipv6));
        for key in rings {
            if !matches!(
                self.rings[&key].ring.phase(),
                RingPhase::Ready | RingPhase::Registering
            ) {
                continue;
            }
            let mut started = false;
            for &placement in &placements {
                started |= self.ensure_write_ladder(key, placement)?;
            }
            if started {
                effects.extend(self.advance_registrations(key, entropy)?);
            }
        }
        Ok(effects)
    }

    fn own_card_receipt_span() -> u64 {
        Self::ttl()
            .as_secs()
            .div_ceil(v0::NETWORK_EPOCH_HOURS * 3600)
    }

    fn earliest_own_card_epoch(&self, current: u64) -> u64 {
        let span = Self::own_card_receipt_span();
        self.state
            .held
            .iter()
            .map(|(_, _, received)| Self::network_epoch_at(*received).saturating_sub(span))
            .chain(
                self.state
                    .inbound_knocks
                    .iter()
                    .map(|row| row.opened.posted_epoch),
            )
            .chain(
                self.state
                    .accepted_knocks
                    .iter()
                    .map(|row| row.accept_epoch),
            )
            .chain(
                self.state
                    .outbound_knocks
                    .iter()
                    .filter_map(|row| row.posted_epochs.first().copied()),
            )
            .fold(current.saturating_sub(span), u64::min)
    }

    pub(super) fn refresh_own_card_shelves(&mut self, current: u64) {
        if self.state.self_identity.is_some() {
            // Without an earlier local record, recirculation delays beyond the
            // receipt span across reopen depend on the open box-lifetime issue
            // (SPEC_GAPS.md row 14), not a wider search of the 12-bit shelves.
            self.extend_own_card_shelves(self.earliest_own_card_epoch(current), current);
        }
    }

    pub(super) fn note_own_card_receipt(&mut self, received: WallTime) {
        if self.state.self_identity.is_none() {
            return;
        }
        let current = Self::network_epoch(self.last_clock);
        let span = Self::own_card_receipt_span();
        let first = self
            .own_card_first_epoch
            .unwrap_or_else(|| self.earliest_own_card_epoch(current))
            .min(Self::network_epoch_at(received).saturating_sub(span))
            .min(current.saturating_sub(span));
        self.extend_own_card_shelves(first, current);
    }

    fn extend_own_card_shelves(&mut self, earliest: u64, current: u64) {
        let first = earliest.min(self.own_card_first_epoch.unwrap_or(earliest));
        let last = current.max(self.own_card_last_epoch.unwrap_or(current));
        if self.own_card_first_epoch == Some(first) && self.own_card_last_epoch == Some(last) {
            return;
        }
        let identity = self
            .state
            .self_identity
            .as_ref()
            .expect("own card installed");
        let card = identity.card();
        let backward = first..self.own_card_first_epoch.unwrap_or(first);
        let forward = self.own_card_last_epoch.map_or(first, |epoch| epoch + 1)..=last;
        for epoch in backward.chain(forward) {
            let shelf =
                card_shelf(&card, epoch, M1_CARD_DEPTH).expect("canonical card at fixed depth");
            self.own_card_shelves.insert(shelf);
        }
        self.own_card_first_epoch = Some(first);
        self.own_card_last_epoch = Some(last);
    }

    fn own_card_placement(&self, placement: Shelf) -> Result<bool, StepError> {
        if self.state.self_identity.is_some() && self.own_card_first_epoch.is_none() {
            return Err(StepError::InvalidInput);
        }
        Ok(self.own_card_shelves.contains(&placement))
    }

    pub(super) fn registration_rungs(&self, placement: Shelf) -> Result<Vec<Shelf>, StepError> {
        if placement.depth() == M1_CARD_DEPTH && self.own_card_placement(placement)? {
            // The registration publishes the original write depth at every
            // ancestor. Keep the copy without advertising its ladder.
            return Ok(Vec::new());
        }
        Ok(placement.ancestors(self.kcontrol.minimum_depth()))
    }

    fn ensure_write_ladder(&mut self, key: RingKey, placement: Shelf) -> Result<bool, StepError> {
        let ring = &self.rings[&key].ring;
        let (context, epoch) = (ring.context(), ring.epoch());
        let mut started = false;
        for ancestor in self.registration_rungs(placement)? {
            let ladder = (ancestor, placement.depth());
            if !self.registration_lookups.contains_key(&(key, ladder))
                && !self.registrations.has_ladder(context, epoch, ladder)
            {
                self.registration_discovery(key, ladder);
                started = true;
            }
        }
        Ok(started)
    }
}
