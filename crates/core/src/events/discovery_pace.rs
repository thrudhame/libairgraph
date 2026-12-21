//! Per-generation admission for reader and registration directory walks.
use super::*;

const DISCOVERY_IN_FLIGHT: usize = v0::DEVICE_CONNECTIONS * v0::LOOKUP_ALPHA;
const DISCOVERY_BACKGROUND_IN_FLIGHT: usize = DISCOVERY_IN_FLIGHT - v0::LOOKUP_ALPHA;

#[derive(Default)]
pub(super) struct DiscoveryPace {
    rings: HashMap<GenerationContext, Waiters>,
}

#[derive(Default)]
struct Waiters {
    // One queue for both background consumer kinds. A consumer that gets
    // more work after its turn rejoins at the tail.
    fifo: VecDeque<DirectoryConsumer>,
    background_turn: bool,
}

impl DiscoveryPace {
    pub(super) fn retire(&mut self, context: GenerationContext) {
        self.rings.remove(&context);
    }
}

#[derive(Default)]
struct Occupancy {
    background: usize,
    interactive: usize,
}

impl Occupancy {
    fn room(&self, priority: PullPriority) -> usize {
        let total = DISCOVERY_IN_FLIGHT - (self.background + self.interactive);
        match priority {
            PullPriority::Background => total.min(DISCOVERY_BACKGROUND_IN_FLIGHT - self.background),
            PullPriority::Interactive => total,
        }
    }
}

impl Node {
    fn directory_occupancy(&self, context: GenerationContext) -> Occupancy {
        let mut used = Occupancy::default();
        for (&(owner, _, _), token) in &self.directory_flights {
            if owner != context {
                continue;
            }
            let Pending::Directory(flight) = &self.attempts[token].purpose else {
                unreachable!("directory flight owner");
            };
            match flight.priority {
                PullPriority::Background => used.background += 1,
                PullPriority::Interactive => used.interactive += 1,
            }
        }
        used
    }

    fn directory_walk(
        &self,
        context: GenerationContext,
        consumer: DirectoryConsumer,
    ) -> Option<(&Lookup, NodeId, PullPriority)> {
        match consumer {
            DirectoryConsumer::Reader(id) => {
                let work = self
                    .pulls
                    .get(&id)
                    .filter(|work| work.pull.context == context)?;
                Some((&work.lookup, work.pull.shelf.key(), work.priority))
            }
            DirectoryConsumer::Registration(ladder) => {
                let work = self.registration_lookups.get(&(context.ring, ladder))?;
                Some((&work.walk.lookup, ladder.0.key(), PullPriority::Background))
            }
        }
    }

    pub(super) fn advance_directory(
        &mut self,
        context: GenerationContext,
        consumer: DirectoryConsumer,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let (_, target, priority) = self
            .directory_walk(context, consumer)
            .expect("live directory walk");
        let used = self.directory_occupancy(context);
        let mut grant = used.room(priority);
        if self
            .discovery_pace
            .rings
            .get(&context)
            .is_some_and(|wait| !wait.fifo.is_empty())
        {
            // The refill pump owns the shared slots once there is a queue.
            // A new or promoted interactive walk can still use its reserve.
            grant = match priority {
                PullPriority::Background => 0,
                PullPriority::Interactive => {
                    grant.min(v0::LOOKUP_ALPHA.saturating_sub(used.interactive))
                }
            };
        }
        self.issue_directory(context, consumer, target, priority, grant, entropy)
    }

    fn issue_directory(
        &mut self,
        context: GenerationContext,
        consumer: DirectoryConsumer,
        target: NodeId,
        priority: PullPriority,
        mut grant: usize,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let lookup = match consumer {
            DirectoryConsumer::Reader(id) => &mut self.pulls.get_mut(&id).expect("reader").lookup,
            DirectoryConsumer::Registration(ladder) => {
                &mut self
                    .registration_lookups
                    .get_mut(&(context.ring, ladder))
                    .expect("registration")
                    .walk
                    .lookup
            }
        };
        let mut blocked = false;
        let peers = lookup.advance_lookup_admitted(v0::LOOKUP_ALPHA, |peer| {
            if self
                .directory_flights
                .contains_key(&(context, peer, target))
            {
                return true;
            }
            if grant == 0 {
                blocked = true;
                return false;
            }
            grant -= 1;
            true
        });
        if blocked {
            let fifo = &mut self.discovery_pace.rings.entry(context).or_default().fifo;
            if !fifo.contains(&consumer) {
                fifo.push_back(consumer);
            }
        } else if let Some(wait) = self.discovery_pace.rings.get_mut(&context) {
            wait.fifo.retain(|entry| *entry != consumer);
        }
        let mut effects = Vec::new();
        for peer in peers {
            let own = self.rings[&context.ring].ring.peer();
            let namer = match consumer {
                DirectoryConsumer::Reader(id) => Contact {
                    peer,
                    namer: self.pulls[&id].namers.get(&peer).copied(),
                    first_hand: false,
                }
                .independent_namer(own),
                DirectoryConsumer::Registration(ladder) => self.registration_lookups
                    [&(context.ring, ladder)]
                    .walk
                    .namer(peer, own),
            };
            let route = self
                .route_for(
                    context,
                    peer.id,
                    Some(Route {
                        namer,
                        ..Route::direct(peer)
                    }),
                )
                .expect("live directory route");
            effects.extend(self.query_directory(
                context.ring,
                route.peer,
                target,
                DirectorySubscriber {
                    consumer,
                    namer: route.namer,
                },
                priority,
                entropy,
            )?);
        }
        Ok(effects)
    }

    pub(super) fn refill_directory(
        &mut self,
        entropy: &mut dyn Entropy,
    ) -> Result<Effects, StepError> {
        let mut contexts: Vec<_> = self
            .discovery_pace
            .rings
            .iter()
            .filter_map(|(&context, wait)| (!wait.fifo.is_empty()).then_some(context))
            .collect();
        contexts.sort_by_key(|context| {
            (
                context.ring.connection.0,
                context.ring.family == AddressFamily::Ipv6,
            )
        });
        let mut effects = Vec::new();
        for context in contexts {
            if self.context_for(context.ring) != Some(context) {
                self.discovery_pace.retire(context);
                continue;
            }
            let mut used = self.directory_occupancy(context);
            // Only discovery issuance runs here. It cannot advance a pull,
            // settle rejoin, or enter the refill pump recursively.
            while let Some((consumer, target, priority)) =
                self.next_directory_waiter(context, &used)
            {
                self.discovery_pace
                    .rings
                    .get_mut(&context)
                    .unwrap()
                    .fifo
                    .retain(|entry| *entry != consumer);
                let next = self.issue_directory(
                    context,
                    consumer,
                    target,
                    priority,
                    used.room(priority).min(1),
                    entropy,
                )?;
                if !next.is_empty() {
                    match priority {
                        PullPriority::Background => used.background += 1,
                        PullPriority::Interactive => used.interactive += 1,
                    }
                    self.discovery_pace
                        .rings
                        .get_mut(&context)
                        .unwrap()
                        .background_turn = priority == PullPriority::Interactive;
                    effects.extend(next);
                }
            }
            let mut live =
                std::mem::take(&mut self.discovery_pace.rings.get_mut(&context).unwrap().fifo);
            live.retain(|consumer| {
                self.directory_walk(context, *consumer)
                    .is_some_and(|(lookup, _, _)| lookup.has_unqueried())
            });
            self.discovery_pace.rings.get_mut(&context).unwrap().fifo = live;
        }
        Ok(effects)
    }

    fn next_directory_waiter(
        &self,
        context: GenerationContext,
        used: &Occupancy,
    ) -> Option<(DirectoryConsumer, NodeId, PullPriority)> {
        let wait = &self.discovery_pace.rings[&context];
        // The reserve goes to interactive work first. In contested shared
        // space, alternate so a sustained wake backlog cannot starve the FIFO.
        let prefer_background = wait.background_turn
            && used.interactive >= v0::LOOKUP_ALPHA
            && used.room(PullPriority::Background) != 0;
        wait.fifo
            .iter()
            .filter_map(|&consumer| {
                let (lookup, target, priority) = self.directory_walk(context, consumer)?;
                let room = used.room(priority) != 0;
                lookup
                    .can_issue(v0::LOOKUP_ALPHA, |peer| {
                        room || self
                            .directory_flights
                            .contains_key(&(context, peer, target))
                    })
                    .then_some((consumer, target, priority))
            })
            .min_by_key(|&(_, _, priority)| {
                (priority == PullPriority::Background) != prefer_background
            })
    }
}
