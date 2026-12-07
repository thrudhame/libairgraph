//! Registration obligations are current-context and current-destination only.
use crate::contract::{AddressFamily, GenerationContext, Peer, RequestToken, RingKey};
use crate::seats::{Seat, stripe_member};
use crate::tenant::Shelf;
use std::collections::BTreeMap;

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

type RegistrationKey = ((u64, u8), Shelf, [u8; 32]);

#[derive(Debug, Default)]
pub struct Registrations {
    jobs: BTreeMap<RegistrationKey, RegistrationJob>,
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
    pub fn jobs(&self) -> Vec<RegistrationJob> {
        self.jobs.values().copied().collect()
    }
    pub fn begin_attempt(&mut self, shelf: Shelf, member: [u8; 32], token: RequestToken) -> bool {
        let Some(job) = self
            .jobs
            .get_mut(&(ring_order(token.context.ring), shelf, member))
        else {
            return false;
        };
        if job.context != token.context || job.state != JobState::Pending {
            return false;
        }
        job.state = JobState::Waiting(token);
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
        let members: Vec<_> = seats
            .iter()
            .filter_map(|seat| stripe_member(seat, &writer))
            .collect();
        self.jobs.retain(|(ring, held, id), job| {
            *ring != ring_order(context.ring)
                || (job.context == context
                    && job.epoch == epoch
                    && (*held != shelf || members.iter().any(|member| member.id == *id)))
        });
        for member in members {
            let job = self
                .jobs
                .entry((ring_order(context.ring), shelf, member.id))
                .or_insert(RegistrationJob {
                    context,
                    epoch,
                    shelf,
                    write_depth,
                    member,
                    state: JobState::Pending,
                });
            if job.member != member || job.write_depth != write_depth {
                *job = RegistrationJob {
                    context,
                    epoch,
                    shelf,
                    write_depth,
                    member,
                    state: JobState::Pending,
                };
            }
        }
    }
    /// Only the initial scheduling or an EXISTING pull/wake opportunity calls
    /// this method. There is no registration retry deadline or private cadence.
    pub fn opportunity(
        &mut self,
        context: GenerationContext,
        mut next_token: impl FnMut() -> RequestToken,
    ) -> Vec<RegistrationJob> {
        let mut send = Vec::new();
        for job in self
            .jobs
            .values_mut()
            .filter(|job| job.context == context && job.state == JobState::Pending)
        {
            job.state = JobState::Waiting(next_token());
            send.push(*job);
        }
        send
    }
    pub fn observe_confirmation(&mut self, token: RequestToken, accepted: bool) -> bool {
        let Some(job) = self
            .jobs
            .values_mut()
            .find(|job| job.context == token.context && job.state == JobState::Waiting(token))
        else {
            return false;
        };
        job.state = if accepted {
            JobState::Accepted
        } else {
            JobState::Pending
        };
        true
    }
    pub fn release_shelf(&mut self, shelf: Shelf) {
        self.jobs.retain(|(_, held, _), _| *held != shelf);
    }
    pub fn retire_context(&mut self, context: GenerationContext) {
        self.jobs.retain(|_, job| job.context != context);
    }
    pub fn retire(&mut self) {
        self.jobs.clear();
    }
}
