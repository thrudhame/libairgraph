//! Bounded logical messages. Part ACKs never mean final recipient acceptance.

use crate::{
    MoverError,
    session::{AuthenticatedFrame, ValidatedPath},
};
use airgraph_wire::mover_frame::{Frame, FrameKind, SelectiveAck};
use airgraph_wire::schema::Digest;
use airgraph_wire::v0::*;
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MessageKey {
    pub session: [u8; 16],
    pub token: Digest,
    pub reply: bool,
    pub round: u64,
}

pub fn pack_parts(bytes: &[u8]) -> Result<Vec<Vec<u8>>, MoverError> {
    if bytes.is_empty() || bytes.len() > REASSEMBLY_BYTES {
        return Err(MoverError::Limit);
    }
    Ok(bytes
        .chunks(PART_PAYLOAD_BYTES)
        .map(<[u8]>::to_vec)
        .collect())
}

pub fn retransmission_timeout(rtt: Duration) -> Duration {
    rtt.saturating_mul(2)
        .max(Duration::from_millis(MIN_RTO_MILLIS))
}

pub(crate) fn shrink_excess_capacity(len: usize, capacity: usize, shrink: impl FnOnce(usize)) {
    if capacity > len.saturating_mul(4).max(256) {
        shrink(len.saturating_mul(2).max(64));
    }
}

#[derive(Debug)]
struct Partial {
    path: ValidatedPath,
    length: usize,
    chunks: Vec<Option<Vec<u8>>>,
    received: usize,
    lifetime: AssemblyLifetime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AssemblyLifetime {
    Request(Duration),
    // The mover schedules the exact outbound request's existing deadline.
    ReplyTo(MessageKey),
}

impl AssemblyLifetime {
    fn deadline(self) -> Option<Duration> {
        match self {
            Self::Request(at) => Some(at),
            Self::ReplyTo(_) => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    New,
    Existing,
    AlreadyComplete,
}

#[derive(Debug)]
pub enum Assembly {
    Pending(SelectiveAck),
    Complete { bytes: Vec<u8>, ack: SelectiveAck },
    Duplicate(SelectiveAck),
}

#[derive(Debug, Default)]
pub struct Reassembler {
    pending: HashMap<MessageKey, Partial>,
    completed: VecDeque<Completed>,
    finished: HashMap<MessageKey, (usize, ValidatedPath)>,
    retained_requests: HashMap<MessageKey, RetainedRequest>,
    used: HashSet<MessageKey>,
    reserved: usize,
}

#[derive(Debug)]
struct Completed {
    key: MessageKey,
    lifetime: AssemblyLifetime,
    bytes: Vec<u8>,
}

#[derive(Debug)]
enum RetainedRequest {
    RelayUntil(Duration),
    QueuedReply,
}

impl RetainedRequest {
    fn deadline(&self) -> Option<Duration> {
        match self {
            Self::RelayUntil(at) => Some(*at),
            Self::QueuedReply => None,
        }
    }
}

impl Reassembler {
    #[cfg(test)]
    pub(crate) fn replay_capacities(&self) -> (usize, usize) {
        (self.finished.capacity(), self.used.capacity())
    }

    pub fn reserved_bytes(&self) -> usize {
        self.reserved
    }
    pub fn next_deadline(&self) -> Option<Duration> {
        self.pending
            .values()
            .filter_map(|p| p.lifetime.deadline())
            .chain(self.completed.iter().filter_map(|p| p.lifetime.deadline()))
            .chain(
                self.retained_requests
                    .values()
                    .filter_map(RetainedRequest::deadline),
            )
            .min()
    }
    pub(crate) fn pending(&self, key: &MessageKey) -> bool {
        self.pending.contains_key(key)
    }
    pub(crate) fn dispatch_pending(&self, key: &MessageKey) -> bool {
        self.completed.iter().any(|p| &p.key == key)
    }
    pub(crate) fn owns_pending_reply(
        &self,
        key: MessageKey,
        path: ValidatedPath,
        request: MessageKey,
    ) -> bool {
        let lifetime = AssemblyLifetime::ReplyTo(request);
        self.pending
            .get(&key)
            .is_some_and(|partial| partial.path == path && partial.lifetime == lifetime)
            || (self.finished.get(&key).is_some_and(|(_, p)| *p == path)
                && self
                    .completed
                    .iter()
                    .any(|p| p.key == key && p.lifetime == lifetime))
    }
    #[cfg(test)]
    pub(crate) fn completed_messages_for_test(&self) -> usize {
        self.completed.len()
    }

    pub(crate) fn active_messages(&self) -> usize {
        self.pending.len() + self.completed.len() + self.retained_requests.len()
    }

    /// Transfer the charge just released by receive(), before returning to
    /// an owner that can admit another OPEN. Keep the existing replay record.
    pub(crate) fn defer_completed(
        &mut self,
        key: MessageKey,
        bytes: Vec<u8>,
        reply_to: Option<MessageKey>,
        opened_at: Duration,
    ) {
        debug_assert!(self.finished.contains_key(&key));
        self.reserved += bytes.len();
        debug_assert!(self.reserved <= REASSEMBLY_BYTES);
        self.completed.push_back(Completed {
            key,
            lifetime: match reply_to {
                Some(request) => AssemblyLifetime::ReplyTo(request),
                None => AssemblyLifetime::Request(
                    opened_at.saturating_add(Duration::from_secs(REQUEST_LIFETIME_SECS)),
                ),
            },
            bytes,
        });
    }

    pub(crate) fn completed_head(&self) -> Option<(MessageKey, &[u8])> {
        let head = self.completed.front()?;
        Some((head.key, &head.bytes))
    }

    pub(crate) fn take_completed(&mut self) -> Option<(MessageKey, Vec<u8>)> {
        let head = self.completed.pop_front()?;
        self.reserved -= head.bytes.len();
        Some((head.key, head.bytes))
    }

    /// Move a just-completed request's existing admission to its carrier
    /// owner. Assembly bytes have already been released.
    pub(crate) fn retain_request(&mut self, key: MessageKey, deadline: Duration) {
        debug_assert!(!key.reply && !self.pending.contains_key(&key));
        self.retained_requests
            .insert(key, RetainedRequest::RelayUntil(deadline));
    }

    /// Keep the exact count charge, not the receive assembly deadline. The
    /// reply's body and reverse owner are now the mover send queue's custody.
    pub(crate) fn retain_for_queued_reply(&mut self, key: MessageKey) {
        debug_assert!(!key.reply && !self.pending.contains_key(&key));
        self.retained_requests
            .insert(key, RetainedRequest::QueuedReply);
    }

    pub(crate) fn release_request(&mut self, key: MessageKey) {
        self.retained_requests.remove(&key);
    }
    #[cfg(test)]
    pub(crate) fn deadline_for_test(&self, key: &MessageKey) -> Option<Duration> {
        self.pending.get(key)?.lifetime.deadline()
    }
    /// Admit a request that has already passed path validation. The legacy
    /// RTT argument does not affect the receive lifetime.
    pub fn admit(
        &mut self,
        key: MessageKey,
        length: usize,
        path: ValidatedPath,
        now: Duration,
        _rtt: Duration,
    ) -> Result<Admission, MoverError> {
        self.admit_request(key, length, path, now, now)
    }

    pub(crate) fn admit_request(
        &mut self,
        key: MessageKey,
        length: usize,
        path: ValidatedPath,
        now: Duration,
        opened_at: Duration,
    ) -> Result<Admission, MoverError> {
        self.admit_with_lifetime(key, length, path, now, || {
            let deadline = opened_at
                .checked_add(Duration::from_secs(REQUEST_LIFETIME_SECS))
                .ok_or(MoverError::Exhausted)?;
            Ok(AssemblyLifetime::Request(deadline))
        })
    }

    pub(crate) fn admit_reply(
        &mut self,
        key: MessageKey,
        length: usize,
        path: ValidatedPath,
        now: Duration,
        request: MessageKey,
    ) -> Result<Admission, MoverError> {
        self.admit_with_lifetime(key, length, path, now, || {
            Ok(AssemblyLifetime::ReplyTo(request))
        })
    }

    fn admit_with_lifetime(
        &mut self,
        key: MessageKey,
        length: usize,
        path: ValidatedPath,
        now: Duration,
        lifetime: impl FnOnce() -> Result<AssemblyLifetime, MoverError>,
    ) -> Result<Admission, MoverError> {
        if key.session != path.session() {
            return Err(MoverError::WrongPeer);
        }
        if !path.is_current(now) {
            return Err(MoverError::Expired);
        }
        if length == 0 || length > REASSEMBLY_BYTES {
            return Err(MoverError::Limit);
        }
        if let Some(partial) = self.pending.get(&key) {
            return if partial.length == length && partial.path == path {
                Ok(Admission::Existing)
            } else {
                Err(MoverError::Conflict)
            };
        }
        if let Some((previous, old_path)) = self.finished.get(&key) {
            return if *previous == length && *old_path == path {
                Ok(Admission::AlreadyComplete)
            } else {
                Err(MoverError::Conflict)
            };
        }
        if self.used.contains(&key) {
            return Err(MoverError::Replay);
        }
        let session_count = self
            .pending
            .keys()
            .chain(self.completed.iter().map(|item| &item.key))
            .chain(self.retained_requests.keys())
            .filter(|k| k.session == key.session)
            .count();
        if session_count >= MAX_SESSION_MESSAGES
            || self
                .reserved
                .checked_add(length)
                .is_none_or(|n| n > REASSEMBLY_BYTES)
        {
            return Err(MoverError::Limit);
        }
        let count = length.div_ceil(PART_PAYLOAD_BYTES);
        let lifetime = lifetime()?;
        self.pending.insert(
            key,
            Partial {
                path,
                length,
                chunks: vec![None; count],
                received: 0,
                lifetime,
            },
        );
        self.used.insert(key);
        self.reserved += length;
        Ok(Admission::New)
    }
    pub fn receive(
        &mut self,
        authenticated: &AuthenticatedFrame,
        _now: Duration,
    ) -> Result<Assembly, MoverError> {
        let frame = authenticated.frame();
        let reply = match frame.kind {
            FrameKind::RequestPart => false,
            FrameKind::ReplyPart => true,
            _ => return Err(MoverError::InvalidState),
        };
        let key = MessageKey {
            session: frame.session,
            token: frame.token,
            reply,
            round: part_round(frame)?,
        };
        if let Some((length, path)) = self.finished.get(&key) {
            if *path != authenticated.path() {
                return Err(MoverError::WrongPeer);
            }
            check_part(frame, *length)?;
            let count = length.div_ceil(PART_PAYLOAD_BYTES);
            return Ok(Assembly::Duplicate(complete_ack(frame.part_index, count)));
        }
        let partial = self.pending.get_mut(&key).ok_or(MoverError::Unvalidated)?;
        if partial.path != authenticated.path() {
            return Err(MoverError::WrongPeer);
        }
        // Apply readable parts to retained state without running maintenance.
        check_part(frame, partial.length)?;
        let slot = &mut partial.chunks[usize::from(frame.part_index)];
        if let Some(previous) = slot {
            if *previous != frame.payload[PART_ROUND_BYTES..] {
                return Err(MoverError::Conflict);
            }
            return Ok(Assembly::Duplicate(partial_ack(partial, frame.part_index)));
        }
        *slot = Some(frame.payload[PART_ROUND_BYTES..].to_vec());
        partial.received += 1;
        let ack = partial_ack(partial, frame.part_index);
        if partial.received != partial.chunks.len() {
            return Ok(Assembly::Pending(ack));
        }
        let partial = self.pending.remove(&key).ok_or(MoverError::InvalidState)?;
        self.reserved -= partial.length;
        let bytes = reassemble_message(partial.chunks, partial.length)?;
        self.finished.insert(key, (bytes.len(), partial.path));
        Ok(Assembly::Complete { bytes, ack })
    }
    pub fn expire(&mut self, now: Duration) -> Vec<MessageKey> {
        let mut expired =
            self.reclaim_partial(|_, p| p.lifetime.deadline().is_some_and(|at| now >= at));
        expired
            .extend(self.reclaim_completed(|p| p.lifetime.deadline().is_some_and(|at| now >= at)));
        self.retained_requests.retain(|key, retained| {
            if retained.deadline().is_some_and(|at| now >= at) {
                expired.push(*key);
                false
            } else {
                true
            }
        });
        expired
    }
    pub(crate) fn retire_replies_to(&mut self, request: MessageKey) -> Vec<MessageKey> {
        // Keep used keys until session retirement; cancellation cannot reopen
        // a discarded prefix even if another route later matches the OPEN.
        let lifetime = AssemblyLifetime::ReplyTo(request);
        let mut retired = self.reclaim_partial(|_, p| p.lifetime == lifetime);
        retired.extend(self.reclaim_completed(|p| p.lifetime == lifetime));
        retired
    }
    pub(crate) fn reject_completed_reply(&mut self, reply: MessageKey) {
        debug_assert!(reply.reply);
        // The bytes did not authenticate the semantic result. Keep the ask
        // and its deadline, but allow the valid transfer to arrive afresh.
        self.finished.remove(&reply);
        self.used.remove(&reply);
    }
    pub fn retire_session(&mut self, session: [u8; 16]) {
        self.reclaim_partial(|k, _| k.session == session);
        self.reclaim_completed(|p| p.key.session == session);
        self.finished.retain(|k, _| k.session != session);
        self.retained_requests.retain(|k, _| k.session != session);
        self.used.retain(|k| k.session != session);
        shrink_excess_capacity(self.finished.len(), self.finished.capacity(), |target| {
            self.finished.shrink_to(target);
        });
        shrink_excess_capacity(self.used.len(), self.used.capacity(), |target| {
            self.used.shrink_to(target);
        });
    }
    pub(crate) fn cancel_request(&mut self, key: MessageKey) {
        // The ingress session can outlive a carried request's reverse path.
        // Release only the pending bytes, keeping the ingress replay fence.
        debug_assert!(!key.reply);
        self.release_request(key);
        if let Some(partial) = self.pending.remove(&key) {
            self.reserved -= partial.length;
        }
        self.cancel_completed(key);
    }

    pub(crate) fn cancel_completed(&mut self, key: MessageKey) {
        self.reclaim_completed(|p| p.key == key);
    }

    fn reclaim_completed(
        &mut self,
        mut matches: impl FnMut(&Completed) -> bool,
    ) -> Vec<MessageKey> {
        let mut removed = Vec::new();
        self.completed.retain(|item| {
            if matches(item) {
                self.reserved -= item.bytes.len();
                removed.push(item.key);
                false
            } else {
                true
            }
        });
        removed
    }
    fn reclaim_partial(
        &mut self,
        mut matches: impl FnMut(&MessageKey, &Partial) -> bool,
    ) -> Vec<MessageKey> {
        let mut removed = Vec::new();
        self.pending.retain(|key, partial| {
            if matches(key, partial) {
                self.reserved -= partial.length;
                removed.push(*key);
                false
            } else {
                true
            }
        });
        removed
    }
}

fn check_part(frame: &Frame, length: usize) -> Result<(), MoverError> {
    let count = length.div_ceil(PART_PAYLOAD_BYTES);
    if usize::from(frame.part_count) != count || usize::from(frame.part_index) >= count {
        return Err(MoverError::Conflict);
    }
    let offset = usize::from(frame.part_index) * PART_PAYLOAD_BYTES;
    let expected = PART_PAYLOAD_BYTES.min(length - offset);
    if frame.payload.len() != expected + PART_ROUND_BYTES {
        return Err(MoverError::Conflict);
    }
    Ok(())
}

pub fn part_round(frame: &Frame) -> Result<u64, MoverError> {
    let bytes = frame
        .payload
        .get(..PART_ROUND_BYTES)
        .ok_or(MoverError::InvalidState)?;
    Ok(u64::from_be_bytes(
        bytes.try_into().map_err(|_| MoverError::InvalidState)?,
    ))
}

fn partial_ack(partial: &Partial, index: u16) -> SelectiveAck {
    let base = (usize::from(index) / MOVER_WINDOW) * MOVER_WINDOW;
    let mut bits = 0;
    for offset in 0..MOVER_WINDOW {
        if partial
            .chunks
            .get(base + offset)
            .is_some_and(Option::is_some)
        {
            bits |= 1u64 << offset;
        }
    }
    SelectiveAck {
        base: base as u16,
        bits,
    }
}

fn complete_ack(index: u16, count: usize) -> SelectiveAck {
    let base = (usize::from(index) / MOVER_WINDOW) * MOVER_WINDOW;
    let remaining = (count - base).min(MOVER_WINDOW);
    SelectiveAck {
        base: base as u16,
        bits: if remaining == 64 {
            u64::MAX
        } else {
            (1u64 << remaining) - 1
        },
    }
}

pub fn reassemble_message(
    chunks: Vec<Option<Vec<u8>>>,
    length: usize,
) -> Result<Vec<u8>, MoverError> {
    if length == 0
        || length > REASSEMBLY_BYTES
        || chunks.len() != length.div_ceil(PART_PAYLOAD_BYTES)
    {
        return Err(MoverError::Limit);
    }
    let mut bytes = Vec::with_capacity(length);
    for (index, chunk) in chunks.into_iter().enumerate() {
        let chunk = chunk.ok_or(MoverError::InvalidState)?;
        let expected = PART_PAYLOAD_BYTES.min(length - index * PART_PAYLOAD_BYTES);
        if chunk.len() != expected {
            return Err(MoverError::Conflict);
        }
        bytes.extend(chunk);
    }
    Ok(bytes)
}

#[derive(Debug)]
struct SentPart {
    bytes: Vec<u8>,
    attempts: u8,
    last_sent: Option<Duration>,
    acknowledged: bool,
}

#[derive(Debug)]
pub struct SendWindow {
    parts: Vec<SentPart>,
    rto: Duration,
}

#[derive(Debug, PartialEq, Eq)]
pub struct OutboundPart {
    pub index: u16,
    pub count: u16,
    pub bytes: Vec<u8>,
}

impl SendWindow {
    pub fn new(bytes: &[u8], rtt: Duration) -> Result<Self, MoverError> {
        Ok(Self {
            parts: pack_parts(bytes)?
                .into_iter()
                .map(|bytes| SentPart {
                    bytes,
                    attempts: 0,
                    last_sent: None,
                    acknowledged: false,
                })
                .collect(),
            rto: retransmission_timeout(rtt),
        })
    }
    pub fn complete(&self) -> bool {
        self.parts.iter().all(|p| p.acknowledged)
    }
    /// Compare the exact packed bytes, not just the retransmit subset. The
    /// original parts remain immutable even after their ACK bits are set.
    pub(crate) fn same_body(&self, bytes: &[u8]) -> bool {
        let chunks = bytes.chunks(PART_PAYLOAD_BYTES);
        self.parts.len() == chunks.len()
            && self
                .parts
                .iter()
                .zip(chunks)
                .all(|(part, chunk)| part.bytes == chunk)
    }
    pub(crate) fn into_unsent_body(self) -> Option<Vec<u8>> {
        if self.parts.iter().any(|part| part.attempts != 0) {
            return None;
        }
        let mut bytes = Vec::with_capacity(self.parts.iter().map(|part| part.bytes.len()).sum());
        for part in self.parts {
            bytes.extend(part.bytes);
        }
        Some(bytes)
    }
    pub fn next_deadline(&self) -> Option<Duration> {
        self.parts
            .iter()
            .filter(|p| !p.acknowledged)
            .filter_map(|p| p.last_sent.and_then(|last| last.checked_add(self.rto)))
            .min()
    }
    pub fn acknowledge(&mut self, ack: SelectiveAck) -> Result<(), MoverError> {
        let base = usize::from(ack.base);
        if !base.is_multiple_of(MOVER_WINDOW) || base >= self.parts.len() {
            return Err(MoverError::Conflict);
        }
        // Check every set bit before mutating any state.
        for offset in 0..MOVER_WINDOW {
            if ack.bits & (1u64 << offset) != 0 {
                let part = self.parts.get(base + offset).ok_or(MoverError::Conflict)?;
                if part.attempts == 0 {
                    return Err(MoverError::Conflict);
                }
            }
        }
        for offset in 0..MOVER_WINDOW {
            if ack.bits & (1u64 << offset) != 0 {
                self.parts[base + offset].acknowledged = true;
            }
        }
        Ok(())
    }
    /// Karn-style sampling: never infer RTT from a retransmitted part or from
    /// an ACK bit already accounted for. No peer-provided clock is consumed.
    pub fn acknowledge_at(
        &mut self,
        ack: SelectiveAck,
        now: Duration,
    ) -> Result<Option<Duration>, MoverError> {
        let sample = self.parts.iter().enumerate().find_map(|(index, part)| {
            (!part.acknowledged && part.attempts == 1 && ack.acknowledges(index as u16))
                .then(|| part.last_sent.and_then(|sent| now.checked_sub(sent)))
                .flatten()
        });
        self.acknowledge(ack)?;
        if let Some(sample) = sample {
            self.rto = retransmission_timeout(sample);
        }
        Ok(sample)
    }
    pub fn poll(&mut self, now: Duration) -> Result<Vec<OutboundPart>, MoverError> {
        let Some(base) = self.parts.iter().position(|p| !p.acknowledged) else {
            return Ok(vec![]);
        };
        let count = self.parts.len();
        let mut ready = Vec::new();
        for (index, part) in self
            .parts
            .iter_mut()
            .enumerate()
            .skip(base)
            .take(MOVER_WINDOW)
        {
            if part.acknowledged {
                continue;
            }
            let due = part
                .last_sent
                .is_none_or(|last| now >= last && now - last >= self.rto);
            if !due {
                continue;
            }
            if part.attempts > MOVER_RETRIES {
                return Err(MoverError::Exhausted);
            }
            part.attempts += 1;
            part.last_sent = Some(now);
            ready.push(OutboundPart {
                index: index as u16,
                count: count as u16,
                bytes: part.bytes.clone(),
            });
        }
        Ok(ready)
    }
}

#[cfg(test)]
mod send_tests {
    use super::*;

    #[test]
    fn exact_body_comparison_includes_acked_prefix_and_unacked_suffix() {
        let bytes = vec![42; PART_PAYLOAD_BYTES + 2];
        let mut window = SendWindow::new(&bytes, Duration::ZERO).unwrap();
        window.poll(Duration::ZERO).unwrap();
        window
            .acknowledge(SelectiveAck { base: 0, bits: 1 })
            .unwrap();
        assert!(window.same_body(&bytes));
        for index in [0, PART_PAYLOAD_BYTES + 1] {
            let mut changed = bytes.clone();
            changed[index] ^= 1;
            assert!(!window.same_body(&changed));
        }
        assert!(!window.same_body(&bytes[..bytes.len() - 1]));
        window
            .acknowledge(SelectiveAck { base: 0, bits: 3 })
            .unwrap();
        assert!(window.complete() && window.same_body(&bytes));
    }
}
