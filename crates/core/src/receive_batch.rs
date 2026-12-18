//! Local inventory and finite processing groups. No mover policy lives here.
use crate::contract::{RingKey, WallTime};
use crate::pull::PullId;
use crate::tenant::VerifiedBox;
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

pub(crate) type Digest = [u8; 32];

#[derive(Clone)]
pub(crate) struct BodyWork {
    pub boxed: VerifiedBox,
    pub received: WallTime,
    pub replay: bool,
}

#[derive(Default)]
pub(crate) struct ReconnectInventory {
    waiting: HashSet<RingKey>,
    pulls: HashSet<PullId>,
    retained: BTreeMap<Digest, BodyWork>,
    answers: BTreeMap<Digest, (BodyWork, BTreeSet<(u64, Digest)>)>,
    holders: BTreeSet<(u64, Digest)>,
}

impl ReconnectInventory {
    pub fn custody_hashes(&self) -> impl Iterator<Item = Digest> + '_ {
        self.retained
            .values()
            .map(|body| body.boxed.body_hash())
            .chain(
                self.answers
                    .values()
                    .map(|(body, _)| body.boxed.body_hash()),
            )
    }

    pub fn has_work(&self) -> bool {
        !self.retained.is_empty() || !self.answers.is_empty()
    }

    pub fn new(rings: impl IntoIterator<Item = RingKey>) -> Self {
        Self {
            waiting: rings.into_iter().collect(),
            ..Self::default()
        }
    }

    pub fn begin_ring(&mut self, ring: RingKey) -> bool {
        self.waiting.remove(&ring)
    }

    pub fn track(&mut self, pull: PullId) {
        self.pulls.insert(pull);
    }

    pub fn progress(&mut self, pull: PullId, holders: &HashSet<Digest>, done: bool) {
        self.holders
            .extend(holders.iter().map(|&holder| (pull.0, holder)));
        if done {
            self.pulls.remove(&pull);
        }
    }

    pub fn retire_ring(&mut self, ring: RingKey) {
        self.waiting.remove(&ring);
    }

    pub fn retain_body(&mut self, body: BodyWork) {
        self.retained.entry(body.boxed.id()).or_insert(body);
    }

    pub fn record_answer(
        &mut self,
        body: BodyWork,
        candidates: impl IntoIterator<Item = PullId>,
        holder: Digest,
    ) -> Option<BodyWork> {
        let mut causes = candidates
            .into_iter()
            .filter(|id| self.pulls.contains(id))
            .peekable();
        if causes.peek().is_none() {
            return Some(body);
        }
        let entry = self
            .answers
            .entry(body.boxed.id())
            .or_insert((body, BTreeSet::new()));
        entry.1.extend(causes.map(|pull| (pull.0, holder)));
        None
    }

    pub fn ready(&self, mut open: impl FnMut(PullId) -> bool) -> bool {
        self.waiting.is_empty() && !self.pulls.iter().copied().any(&mut open)
    }

    pub fn finish(mut self) -> (VecDeque<BodyWork>, Vec<BodyWork>) {
        let mut later = Vec::new();
        for (id, (body, causes)) in self.answers {
            if !causes.is_disjoint(&self.holders) {
                self.retained.entry(id).or_insert(body);
            } else if !self.retained.contains_key(&id) {
                later.push(body);
            }
        }
        (self.retained.into_values().collect(), later)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{
        AddressFamily, ConnectionId, Generation, GenerationContext, NetworkOutcome, RequestId,
        RequestToken,
    };
    use crate::directory::{Listing, ListingEntry};
    use crate::pull::{AskKind, AskPool, Pull, ReachProgress, ReaderLevers, Reservation};
    use crate::tenant::Shelf;
    use std::collections::HashMap;
    use std::time::Duration;

    fn shelf() -> Shelf {
        Shelf::cut(0, [0; 32]).unwrap()
    }

    fn body(n: u8) -> BodyWork {
        BodyWork {
            boxed: VerifiedBox::inline([n; 32], shelf(), vec![n]),
            received: WallTime(Duration::ZERO),
            replay: false,
        }
    }

    const RING: RingKey = RingKey {
        connection: ConnectionId(1),
        family: AddressFamily::Ipv4,
    };
    const MEMBER: Digest = [1; 32];
    const OTHER_MEMBER: Digest = [2; 32];
    const HOLDER: Digest = [3; 32];
    const ORPHAN: Digest = [4; 32];
    const LATE: Digest = [5; 32];

    fn reader(id: u64, known: Vec<Digest>) -> Pull {
        Pull::new(
            PullId(id),
            GenerationContext {
                ring: RING,
                generation: Generation(1),
            },
            shelf(),
            1,
            ReaderLevers {
                ask_while_discovering: true,
                withhold: false,
            },
            known,
        )
    }

    fn listing(holder: Digest, orphan: Option<Digest>) -> Listing {
        Listing {
            entries: vec![ListingEntry {
                id: holder,
                write_depth: 0,
            }],
            holder: orphan,
        }
    }

    fn track(inventory: &mut ReconnectInventory, pull: &mut Pull) {
        assert!(!inventory.ready(|_| false));
        assert!(inventory.begin_ring(pull.context.ring));
        pull.track_reconnect();
        inventory.track(pull.id);
    }

    fn progress(inventory: &mut ReconnectInventory, pull: &mut Pull) -> bool {
        let id = pull.id;
        let (holders, done) = pull.reconnect_progress().unwrap();
        inventory.progress(id, holders, done);
        done
    }

    fn answer(
        inventory: &mut ReconnectInventory,
        pull: &Pull,
        holder: Digest,
        n: u8,
    ) -> Option<BodyWork> {
        // Same candidate filter as Node::queue_received_box.
        inventory.record_answer(
            body(n),
            [pull.id]
                .into_iter()
                .filter(|_| pull.reconnect_may_include(holder)),
            holder,
        )
    }

    fn ask_holder(pool: &mut AskPool, pull: &mut Pull, holder: Digest, id: u8) -> RequestToken {
        let ask = pull
            .resume_pull([id; 16])
            .into_iter()
            .find(|ask| ask.remote == holder && matches!(ask.kind, AskKind::Get { .. }))
            .expect("holder GET");
        let token = RequestToken {
            context: pull.context,
            id: RequestId([id; 32]),
        };
        assert_eq!(
            pool.reserve_remote_ask(pull.id, ask, token),
            Reservation::Started(token)
        );
        pull.holder_issued(holder, [id; 16]);
        token
    }

    fn ids(bodies: impl IntoIterator<Item = BodyWork>) -> Vec<u8> {
        bodies.into_iter().map(|body| body.boxed.id()[0]).collect()
    }

    #[test]
    fn reconnect_includes_background_continuation_and_final_data_before_holder_completion() {
        let mut inventory = ReconnectInventory::new([RING]);
        let mut pull = reader(1, Vec::new());
        track(&mut inventory, &mut pull);
        inventory.retain_body(body(1));
        pull.discover_members(&[MEMBER, OTHER_MEMBER], true);
        pull.index_issued(MEMBER);
        pull.index_issued(OTHER_MEMBER);
        pull.observe_listing(listing(HOLDER, None));
        pull.finish_index(MEMBER);
        assert!(!progress(&mut inventory, &mut pull));

        let mut pool = AskPool::new(2);
        let first = ask_holder(&mut pool, &mut pull, HOLDER, 1);
        assert_eq!(
            pool.offer_reach_event(first, NetworkOutcome::FinalDelivered),
            ReachProgress::Advance
        );
        pull.holder_moved_background(HOLDER);
        assert_eq!(pool.foreground(), 0);
        assert!(pool.owns(pull.id));
        assert!(!pull.finish_if_terminal(&pool));
        assert!(!progress(&mut inventory, &mut pull));
        assert_eq!(pool.close(first), vec![pull.id]);
        assert!(answer(&mut inventory, &pull, HOLDER, 2).is_none());
        assert!(!pull.observe_data(HOLDER, true, false, true, [2; 16]));
        assert!(!pull.writes_released());
        assert!(!progress(&mut inventory, &mut pull));

        // All INDEX results count, even though all requests had already been issued.
        pull.observe_listing(Listing {
            entries: Vec::new(),
            holder: Some(ORPHAN),
        });
        pull.finish_index(OTHER_MEMBER);
        assert!(!progress(&mut inventory, &mut pull));
        assert!(!inventory.ready(|_| true));
        let continuation = ask_holder(&mut pool, &mut pull, HOLDER, 2);
        assert_eq!(pool.close(continuation), vec![pull.id]);
        // Import the final nonempty DATA before equal fingerprints close the holder.
        assert!(answer(&mut inventory, &pull, HOLDER, 3).is_none());
        assert!(pull.observe_data(HOLDER, true, true, true, [3; 16]));
        assert!(!progress(&mut inventory, &mut pull));
        assert!(!inventory.ready(|_| true));
        assert_eq!(
            answer(&mut inventory, &pull, HOLDER, 4).unwrap().boxed.id(),
            [4; 32]
        );

        let empty = ask_holder(&mut pool, &mut pull, ORPHAN, 3);
        assert_eq!(pool.close(empty), vec![pull.id]);
        assert!(
            !pull.observe_data(ORPHAN, false, false, true, [3; 16]),
            "own writes already released"
        );
        assert!(!pull.reconnect_may_include(ORPHAN));
        assert!(progress(&mut inventory, &mut pull));
        assert!(inventory.ready(|_| true));
        let (initial, later) = inventory.finish();
        assert_eq!(ids(initial), [1, 2, 3]);
        assert!(later.is_empty());
    }

    #[test]
    fn reconnect_excludes_unlisted_and_later_listing_replies() {
        let mut inventory = ReconnectInventory::new([RING]);
        let mut initial_pull = reader(1, vec![LATE]);
        track(&mut inventory, &mut initial_pull);
        initial_pull.discover_members(&[MEMBER], true);
        initial_pull.index_issued(MEMBER);
        let mut pool = AskPool::new(1);
        let old_contact = ask_holder(&mut pool, &mut initial_pull, LATE, 1);
        assert_eq!(pool.close(old_contact), vec![initial_pull.id]);
        // An old contact can answer during discovery, but is not an initial holder
        // unless the current edition lists it. Do not put its early DATA in the cut.
        assert!(answer(&mut inventory, &initial_pull, LATE, 1).is_none());
        assert!(!initial_pull.observe_data(LATE, true, false, true, [2; 16]));
        initial_pull.observe_listing(listing(HOLDER, None));
        initial_pull.finish_index(MEMBER);
        assert!(!progress(&mut inventory, &mut initial_pull));
        assert!(!initial_pull.reconnect_may_include(LATE));

        let mut later_pull = reader(2, Vec::new());
        assert!(
            !inventory.begin_ring(RING),
            "only the first pass is tracked"
        );
        later_pull.observe_listing(listing(LATE, None));
        assert_eq!(
            answer(&mut inventory, &later_pull, LATE, 2)
                .unwrap()
                .boxed
                .id(),
            [2; 32]
        );
        assert!(answer(&mut inventory, &initial_pull, HOLDER, 3).is_none());
        assert!(initial_pull.observe_data(HOLDER, true, true, true, [3; 16]));
        assert!(progress(&mut inventory, &mut initial_pull));
        let (initial, later) = inventory.finish();
        assert_eq!(ids(initial), [3]);
        assert_eq!(ids(later), [1]);
    }

    #[test]
    fn reconnect_retains_earlier_data_when_sleep_or_epoch_removes_pending_pull() {
        for sleep in [true, false] {
            let waiting_ring = RingKey {
                family: AddressFamily::Ipv6,
                ..RING
            };
            let mut inventory = ReconnectInventory::new([RING, waiting_ring]);
            let mut pull = reader(1, Vec::new());
            track(&mut inventory, &mut pull);
            pull.discover_members(&[MEMBER], true);
            pull.index_issued(MEMBER);
            pull.observe_listing(listing(HOLDER, None));
            pull.finish_index(MEMBER);
            assert!(!progress(&mut inventory, &mut pull));
            let mut pool = AskPool::new(1);
            let first = ask_holder(&mut pool, &mut pull, HOLDER, 1);
            assert_eq!(pool.close(first), vec![pull.id]);
            assert!(answer(&mut inventory, &pull, HOLDER, 1).is_none());
            assert!(!pull.observe_data(HOLDER, true, false, true, [2; 16]));
            let pending = ask_holder(&mut pool, &mut pull, HOLDER, 2);
            let ctx = pull.context;
            let mut live = HashMap::from([(pull.id, pull)]);
            assert!(!inventory.ready(|id| live.contains_key(&id)));

            // Model the Node's removal of the pull and its outstanding requests.
            inventory.retire_ring(waiting_ring);
            if sleep {
                pool.cancel_pull(PullId(1));
                live.clear();
            } else {
                pool.retire(ctx);
                live.retain(|_, pull| pull.context != ctx);
            }
            assert!(pool.close(pending).is_empty());
            assert!(inventory.ready(|id| live.contains_key(&id)));
            let (initial, later) = inventory.finish();
            assert_eq!(ids(initial), [1]);
            assert!(later.is_empty());
        }
    }
}
