use super::*;
use crate::first_contact::{CandidateRoot, TerminalKnock};

impl Snapshot {
    pub(super) fn requester_id_in_use(&self, id: NodeId) -> bool {
        self.pending_contacts.iter().any(|row| row.request_id == id)
            || self
                .outbound_knocks
                .iter()
                .any(|row| row.thread.keys.thread_id == id || row.request_id == Some(id))
            || self
                .terminal_knocks
                .iter()
                .any(|row| row.thread_id == id || row.request_id == Some(id))
    }
}

impl Node {
    pub(in crate::events) fn finish_live_contact(
        &mut self,
        index: usize,
        sweep: &CardSweep,
    ) -> Result<Option<Effects>, StepError> {
        let live = &self.state.outbound_knocks[index];
        let Some(terminal) = TerminalKnock::observe(
            live,
            Self::network_epoch(self.last_clock),
            sweep,
            self.state
                .self_identity
                .as_ref()
                .ok_or(StepError::InvalidInput)?,
            &self.state.acceptance_candidates,
        )
        .map_err(|_| StepError::InvalidInput)?
        else {
            return Ok(None);
        };
        let id = terminal.thread_id;
        let mut removed = Vec::new();
        for (index, candidate) in std::mem::take(&mut self.state.acceptance_candidates)
            .into_iter()
            .enumerate()
        {
            if candidate.thread_id == id && candidate.root == CandidateRoot::Pending {
                removed.push((index, candidate));
            } else {
                self.state.acceptance_candidates.push(candidate);
            }
        }
        let live = self.state.outbound_knocks.remove(index);
        self.state.terminal_knocks.push(terminal);
        let result = self.persist(AfterDurable::Scrub(Vec::new()));
        if result.is_err() {
            self.state.terminal_knocks.pop();
            self.state.outbound_knocks.insert(index, live);
            for (position, candidate) in removed {
                self.state.acceptance_candidates.insert(position, candidate);
            }
            return result.map(Some);
        }
        let pending = removed
            .iter()
            .map(|(_, c)| c.accepted.keys.conv_id)
            .collect();
        self.retire_knock_work(id, pending);
        result.map(Some)
    }

    fn retire_knock_work(&mut self, id: NodeId, pending: HashSet<ConversationId>) {
        let owner = PrimaryOwner::Knock(id);
        self.knock_deposits.retain(|deposit| deposit.thread != id);
        self.sealed_posts.retain(|post, _| post.owner != owner);
        self.confirmed_posts.retain(|post| post.owner != owner);
        let mut retired = HashSet::new();
        self.copy_work.retain(|copy, work| {
            if copy.primary == Some(owner) {
                retired.insert(work.consumer);
                self.copy_consumers.remove(&work.consumer);
                return false;
            }
            true
        });
        self.attempts.retain(|_, attempt| match attempt.purpose {
            Pending::CopyFind(copy, _) => copy.primary != Some(owner),
            Pending::PrimaryDeposit(post) => post.owner != owner,
            _ => true,
        });
        self.reply_pulls.retain(|pull, owners| {
            owners.retain(|reply| reply.thread != id);
            if owners.is_empty() && self.reply_only_pulls.contains(pull) {
                retired.insert(*pull);
            }
            !owners.is_empty()
        });
        self.candidate_pulls.retain(|pull, work| {
            work.owners.retain(|conv, _| !pending.contains(conv));
            if work.owners.is_empty() && work.exclusive {
                retired.insert(*pull);
            }
            !work.owners.is_empty()
        });
        self.candidate_retained
            .retain(|(conv, _)| !pending.contains(conv));
        for conv in pending {
            self.candidate_read_cut.remove(&conv);
            self.candidate_bodies.remove(&conv);
        }
        self.prune_candidate_witnesses();
        if self.candidate_bodies.is_empty() && self.candidate_retained.is_empty() {
            self.deadlines
                .retain(|_, task| !matches!(task, Task::CandidateWitness));
        }
        self.retire_reader_pulls(retired);
        let mut empty = Vec::new();
        for (&key, resolution) in &mut self.contact_resolutions {
            resolution.consumers.retain(|consumer| match consumer {
                ResolutionConsumer::Reader(waiter) => {
                    self.pulls.contains_key(&waiter.consumer)
                        || self.copy_consumers.contains_key(&waiter.consumer)
                }
                ResolutionConsumer::Recover(token) => self.attempts.contains_key(token),
                _ => true,
            });
            if resolution.consumers.is_empty() {
                empty.push(key);
            }
        }
        for key in empty {
            self.retire_contact_resolution(key);
        }
    }
}
