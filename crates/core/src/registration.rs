//! Registration obligations are current-context and current-destination only.
use crate::book::Contact;
use crate::contract::{
    AddressFamily, DeadlineToken, GenerationContext, Peer, RequestToken, RingKey,
};
use crate::reach::{RouteEvidence, updated_route};
use crate::seats::{Seat, stripe_member};
use crate::tenant::Shelf;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobState {
    Pending,
    Waiting(RequestToken),
    Accepted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistrationJob {
    pub context: GenerationContext,
    pub epoch: u64,
    pub shelf: Shelf,
    pub write_depth: u16,
    pub member: Peer,
    pub state: JobState,
}

pub(crate) type Ladder = (Shelf, u16);
type RegistrationKey = ((u64, u8), Ladder, [u8; 32]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Initial {
    Unscheduled,
    Armed(DeadlineToken),
    Spent,
}

#[derive(Debug)]
struct SelectedJob {
    job: RegistrationJob,
    initial: Initial,
    route: Contact,
}

#[derive(Debug, Default)]
pub struct Registrations {
    jobs: BTreeMap<RegistrationKey, SelectedJob>,
}

fn ring_order(ring: RingKey) -> (u64, u8) {
    (
        ring.connection.0,
        if ring.family == AddressFamily::Ipv4 {
            4
        } else {
            6
        },
    )
}

impl Registrations {
    pub(crate) fn is_empty(&self) -> bool {
        self.jobs.is_empty()
    }
    pub fn jobs(&self) -> Vec<RegistrationJob> {
        self.jobs.values().map(|entry| entry.job).collect()
    }
    pub(crate) fn update_local_member(&mut self, context: GenerationContext, own: Peer) {
        for entry in self.jobs.values_mut() {
            if entry.job.context == context && entry.job.member.id == own.id {
                entry.replace_route(Contact {
                    peer: own,
                    namer: None,
                    first_hand: false,
                });
            }
        }
    }
    pub fn begin_attempt(&mut self, shelf: Shelf, member: [u8; 32], token: RequestToken) -> bool {
        let Some(entry) = self.jobs.values_mut().find(|entry| {
            entry.job.context == token.context
                && entry.job.shelf == shelf
                && entry.job.member.id == member
                && entry.job.state == JobState::Pending
                && entry.initial == Initial::Spent
        }) else {
            return false;
        };
        entry.job.state = JobState::Waiting(token);
        true
    }
    pub fn refresh_seats(
        &mut self,
        context: GenerationContext,
        epoch: u64,
        shelf: Shelf,
        write_depth: u16,
        writer: [u8; 32],
        seats: &[Seat],
    ) {
        self.select_members(
            context,
            epoch,
            (shelf, write_depth),
            seats
                .iter()
                .filter_map(|seat| Some((stripe_member(seat, &writer)?, None))),
            Initial::Spent,
        );
    }

    pub(crate) fn select_current(
        &mut self,
        context: GenerationContext,
        epoch: u64,
        ladder: Ladder,
        members: impl Iterator<Item = (Peer, Option<Peer>)>,
    ) {
        self.select_members(context, epoch, ladder, members, Initial::Unscheduled);
    }

    fn select_members(
        &mut self,
        context: GenerationContext,
        epoch: u64,
        ladder: Ladder,
        members: impl Iterator<Item = (Peer, Option<Peer>)>,
        initial: Initial,
    ) {
        let members: Vec<_> = members.collect();
        let order = ring_order(context.ring);
        self.jobs.retain(|(ring, held, _), entry| {
            let job = entry.job;
            *ring != order
                || (job.context == context
                    && job.epoch == epoch
                    && (*held != ladder || members.iter().any(|(peer, _)| *peer == job.member)))
        });
        for (member, namer) in members {
            let route = Contact {
                peer: member,
                namer,
                first_hand: false,
            };
            let entry = self
                .jobs
                .entry((order, ladder, member.id))
                .or_insert(SelectedJob {
                    job: RegistrationJob {
                        context,
                        epoch,
                        shelf: ladder.0,
                        write_depth: ladder.1,
                        member,
                        state: JobState::Pending,
                    },
                    initial,
                    route: updated_route(None, RouteEvidence::Replace(route)),
                });
            if namer.is_some() {
                entry.replace_route(route);
            }
        }
    }

    pub(crate) fn unscheduled(&self, context: GenerationContext) -> BTreeSet<Ladder> {
        self.jobs
            .values()
            .filter(|entry| entry.job.context == context && entry.initial == Initial::Unscheduled)
            .map(|entry| (entry.job.shelf, entry.job.write_depth))
            .collect()
    }

    pub(crate) fn arm_initial(
        &mut self,
        context: GenerationContext,
        ladder: Ladder,
        token: DeadlineToken,
    ) {
        for entry in self.jobs.values_mut().filter(|entry| {
            entry.job.context == context
                && (entry.job.shelf, entry.job.write_depth) == ladder
                && entry.initial == Initial::Unscheduled
        }) {
            entry.initial = Initial::Armed(token);
        }
    }

    pub(crate) fn has_initial(&self, token: DeadlineToken) -> bool {
        self.jobs
            .values()
            .any(|entry| entry.initial == Initial::Armed(token))
    }

    pub(crate) fn has_ladder(
        &self,
        context: GenerationContext,
        epoch: u64,
        ladder: Ladder,
    ) -> bool {
        let order = ring_order(context.ring);
        self.jobs
            .range((order, ladder, [0; 32])..=(order, ladder, [u8::MAX; 32]))
            .any(|(_, entry)| entry.job.context == context && entry.job.epoch == epoch)
    }

    pub(crate) fn eligible(
        &self,
        context: GenerationContext,
        initial: Option<DeadlineToken>,
    ) -> Vec<(RegistrationJob, Option<Peer>)> {
        let gate = initial.map_or(Initial::Spent, Initial::Armed);
        self.jobs
            .values()
            .filter(|entry| {
                entry.job.context == context
                    && entry.job.state == JobState::Pending
                    && entry.initial == gate
            })
            .map(|entry| (entry.job, entry.route.namer))
            .collect()
    }

    pub(crate) fn begin_scheduled(
        &mut self,
        job: RegistrationJob,
        initial: Option<DeadlineToken>,
        token: RequestToken,
    ) {
        let entry = self
            .jobs
            .get_mut(&(
                ring_order(token.context.ring),
                (job.shelf, job.write_depth),
                job.member.id,
            ))
            .expect("selected job");
        debug_assert_eq!(entry.job, job);
        debug_assert_eq!(
            entry.initial,
            initial.map_or(Initial::Spent, Initial::Armed)
        );
        entry.initial = Initial::Spent;
        entry.job.state = JobState::Waiting(token);
    }

    pub(crate) fn has_attempt(&self, token: RequestToken) -> bool {
        self.jobs
            .values()
            .any(|entry| entry.job.state == JobState::Waiting(token))
    }

    pub(crate) fn retain_ladders(&mut self, held: &BTreeSet<Ladder>) {
        self.jobs.retain(|(_, ladder, _), _| held.contains(ladder));
    }

    /// Only an explicit existing pull/wake opportunity spends pending retries.
    pub fn opportunity(
        &mut self,
        context: GenerationContext,
        mut next_token: impl FnMut() -> RequestToken,
    ) -> Vec<RegistrationJob> {
        self.eligible(context, None)
            .into_iter()
            .map(|(mut job, _)| {
                let token = next_token();
                self.begin_scheduled(job, None, token);
                job.state = JobState::Waiting(token);
                job
            })
            .collect()
    }

    pub fn observe_confirmation(&mut self, token: RequestToken, accepted: bool) -> bool {
        self.observe_result(token, accepted).is_some()
    }

    pub(crate) fn observe_result(
        &mut self,
        token: RequestToken,
        accepted: bool,
    ) -> Option<RegistrationJob> {
        let entry = self.jobs.values_mut().find(|entry| {
            entry.job.context == token.context && entry.job.state == JobState::Waiting(token)
        })?;
        let previous = entry.job;
        entry.job.state = if accepted {
            JobState::Accepted
        } else {
            JobState::Pending
        };
        Some(previous)
    }

    pub fn release_shelf(&mut self, shelf: Shelf) {
        self.jobs.retain(|(_, (held, _), _), _| *held != shelf);
    }
    pub fn retire_context(&mut self, context: GenerationContext) {
        self.jobs.retain(|_, entry| entry.job.context != context);
    }
    pub fn retire(&mut self) {
        self.jobs.clear();
    }
}

impl SelectedJob {
    fn replace_route(&mut self, route: Contact) {
        self.route = updated_route(Some(self.route), RouteEvidence::Replace(route));
        self.job.member = self.route.peer;
    }
}
