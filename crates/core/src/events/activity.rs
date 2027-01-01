//! Metadata only. Neither the observer nor draining it drives protocol work.
use super::*;
use airgraph_crypto::digest::body_hash;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrimaryKind {
    Invitation,
    Key,
}

impl PrimaryOwner {
    pub(super) fn kind(self) -> PrimaryKind {
        match self {
            Self::Knock(_) => PrimaryKind::Invitation,
            Self::OwnKey => PrimaryKind::Key,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct BoxReference {
    pub shelf: Shelf,
    pub body: [u8; 32],
}

impl BoxReference {
    fn new(shelf: Shelf, boxed: &VerifiedBox) -> Self {
        Self {
            shelf,
            body: boxed.body_hash(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActivityFact {
    Created(BoxReference),
    Received(BoxReference),
    Recognized([u8; 32]),
    Sent(BoxReference),
}

pub(super) fn created(facts: &mut Option<Vec<ActivityFact>>, shelf: Shelf, boxed: &VerifiedBox) {
    if let Some(facts) = facts {
        facts.push(ActivityFact::Created(BoxReference::new(shelf, boxed)));
    }
}

pub(super) fn received(facts: &mut Option<Vec<ActivityFact>>, shelf: Shelf, boxed: &VerifiedBox) {
    if let Some(facts) = facts {
        facts.push(ActivityFact::Received(BoxReference::new(shelf, boxed)));
    }
}

impl Node {
    pub fn enable_activity(&mut self) {
        self.activity.get_or_insert_with(Vec::new);
    }

    pub fn take_activity(&mut self) -> Vec<ActivityFact> {
        self.activity
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    }

    /// Read only after settling foreground store work, including disk refusals.
    pub fn activity_holdings(&self) -> impl Iterator<Item = BoxReference> + '_ {
        self.archive_holdings()
            .iter()
            .map(|(shelf, boxed, _)| BoxReference::new(*shelf, boxed))
            .chain(
                self.rings
                    .values()
                    .flat_map(|work| work.directory.mailbox().holdings())
                    .map(|(shelf, boxed)| BoxReference::new(shelf, boxed)),
            )
    }

    pub(super) fn observe_accepted_deposit(
        &mut self,
        verb: &Verb,
        peer: NodeId,
        primary: Option<PrimaryPost>,
    ) {
        if self.activity.is_none() && self.observations.is_none() {
            return;
        }
        // Both local deposit paths issue a single exact box per attempt.
        let Verb::Deposit {
            shelf,
            epoch,
            boxes,
            ..
        } = verb
        else {
            return;
        };
        let [bytes] = boxes.as_slice() else { return };
        if *epoch != Self::network_epoch(self.last_clock) {
            return;
        }
        let reference = BoxReference {
            shelf: Shelf::from_placement(*shelf),
            body: body_hash(bytes),
        };
        if let Some(post) = primary {
            let Some(boxed) = self.sealed_posts.get(&post) else {
                return;
            };
            if boxed.body_hash() != reference.body || post.epoch != *epoch {
                return;
            }
            let id = boxed.id();
            self.observe(|| PolicyObservation::PrimaryAccepted {
                id,
                shelf: reference.shelf,
                peer,
                epoch: *epoch,
                kind: post.owner.kind(),
            });
        }
        if let Some(facts) = &mut self.activity {
            facts.push(ActivityFact::Sent(reference));
        }
    }
}
