//! Family-specific sockets and one owned bounded mover. No routing/tenancy policy.
//!
//! Provider reference: socket2 0.6.1 Socket::new/set_only_v6/bind/nonblocking and
//! Tokio 1 UdpSocket::from_std/send_to/recv_from (including its UDP echo example).
//! Source pass only: real socket tests are written, not run.

use crate::MoverError;
use crate::parts::{
    Admission, Assembly, MessageKey, Reassembler, SendWindow, part_round, retransmission_timeout,
};
use crate::session::{
    AuthenticatedFrame, CookieJar, Initiator, OriginProbe, ReversePath, Session, accept_confirm,
    classify_delivery, validate_reverse_path,
};
use airgraph_core::contract::*;
use airgraph_wire::codec::{Value, decode_strict, encode_canonical};
use airgraph_wire::mover_frame::{Frame, FrameKind, MessageOpen, SelectiveAck, decode_frame};
use airgraph_wire::schema::{Digest, Response, Verb, b, decode_verb, tuple};
use airgraph_wire::v0::*;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;

pub fn bind_family(address: SocketAddr) -> Result<UdpSocket, MoverError> {
    let domain = if address.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    Ok(UdpSocket::from_std(socket.into())?)
}

#[derive(Debug)]
pub struct Datagram {
    pub to: SocketAddr,
    pub bytes: Vec<u8>,
}

#[derive(Debug)]
pub enum MoverEvent {
    Network(NetworkEnvelope),
    Completion(NetworkCompletion),
    ObservedPointer {
        context: GenerationContext,
        pointer: SocketAddr,
    },
    ValidatedSession {
        context: GenerationContext,
        peer: Peer,
        session: Option<[u8; 16]>,
    },
}

#[derive(Debug, Default)]
pub struct MoverOutput {
    pub datagrams: Vec<Datagram>,
    pub events: Vec<MoverEvent>,
}

#[derive(Debug)]
pub(crate) enum QueueAdmission {
    Queued,
    AtCapacity(Option<Box<NetworkCompletion>>),
}

fn abandoned_send(metadata: NetworkMetadata, reply: bool) -> Option<NetworkCompletion> {
    // Replies do not own a core attempt; only the peer can decide to retry.
    (!reply).then_some(NetworkCompletion {
        metadata,
        outcome: NetworkOutcome::GaveUp,
    })
}

impl MoverOutput {
    fn packet(&mut self, to: SocketAddr, frame: Frame) -> Result<(), MoverError> {
        self.datagrams.push(Datagram {
            to,
            bytes: frame.encode()?,
        });
        Ok(())
    }
    fn append(&mut self, mut other: Self) {
        self.datagrams.append(&mut other.datagrams);
        self.events.append(&mut other.events);
    }
}

#[derive(Debug)]
struct HandshakeAttempt {
    initiator: Option<Initiator>,
    last: Option<Duration>,
    attempts: u8,
    confirm: Option<Frame>,
}

#[derive(Debug)]
struct Queued {
    metadata: NetworkMetadata,
    body: Vec<u8>,
    reply: bool,
    forwarded_for: Option<SocketAddr>,
    round: u64,
}

#[derive(Debug)]
struct Outbound {
    metadata: NetworkMetadata,
    open: MessageOpen,
    window: SendWindow,
    admitted: bool,
    open_last: Option<Duration>,
    open_attempts: u8,
    reply: bool,
    // Keep ownership after all parts are ACKed. ACK is not final acceptance.
    delivery_last: Option<Duration>,
    outcome: Option<NetworkOutcome>,
    born: Duration,
}

#[derive(Debug)]
struct Incoming {
    metadata: NetworkMetadata,
    open: MessageOpen,
    reply: bool,
    path: ReversePath,
    accepted: Option<bool>,
    body_delivered: bool,
    forward: bool,
    carrier_refusal: Option<NetworkMetadata>,
}

struct IncomingOpen {
    metadata: NetworkMetadata,
    open: MessageOpen,
    reply: bool,
    carrier_refusal: Option<NetworkMetadata>,
}

#[derive(Debug)]
struct PendingOrigin {
    open: MessageOpen,
    key: MessageKey,
    metadata: NetworkMetadata,
    probe: OriginProbe,
    last: Option<Duration>,
    attempts: u8,
}

#[derive(Debug)]
struct AttemptOwner {
    metadata: NetworkMetadata,
    last: Duration,
}

#[derive(Debug)]
pub struct UdpMover {
    socket: Option<UdpSocket>,
    bind: SocketAddr,
    cookies: CookieJar,
    owner: Option<(GenerationContext, Digest)>,
    sessions: HashMap<[u8; 16], Session>,
    peers: HashMap<SocketAddr, [u8; 16]>,
    handshakes: HashMap<SocketAddr, HandshakeAttempt>,
    queued: VecDeque<Queued>,
    queued_bytes: usize,
    outgoing_bytes: usize,
    outgoing: HashMap<MessageKey, Outbound>,
    incoming: HashMap<MessageKey, Incoming>,
    pending_origins: HashMap<MessageKey, PendingOrigin>,
    rounds: HashMap<RequestToken, (u64, Duration)>,
    session_sent: HashMap<[u8; 16], usize>,
    attempt_owners: HashMap<RequestToken, AttemptOwner>,
    assembly: Reassembler,
    announced: HashMap<(GenerationContext, Peer), [u8; 16]>,
    invalidations: Vec<MoverEvent>,
}

impl UdpMover {
    /// Offline construction binds no socket. Starting is explicit after recovery.
    pub fn offline(bind: SocketAddr) -> Result<Self, MoverError> {
        Ok(Self {
            socket: None,
            bind,
            cookies: CookieJar::generate()?,
            owner: None,
            sessions: HashMap::new(),
            peers: HashMap::new(),
            handshakes: HashMap::new(),
            queued: VecDeque::new(),
            queued_bytes: 0,
            outgoing_bytes: 0,
            outgoing: HashMap::new(),
            incoming: HashMap::new(),
            pending_origins: HashMap::new(),
            rounds: HashMap::new(),
            session_sent: HashMap::new(),
            attempt_owners: HashMap::new(),
            assembly: Reassembler::default(),
            announced: HashMap::new(),
            invalidations: Vec::new(),
        })
    }
    pub fn start(&mut self) -> Result<SocketAddr, MoverError> {
        if self.socket.is_some() {
            return Err(MoverError::InvalidState);
        }
        let socket = bind_family(self.bind)?;
        let address = socket.local_addr()?;
        self.bind = address;
        self.socket = Some(socket);
        Ok(address)
    }
    pub fn activate(
        &mut self,
        context: GenerationContext,
        local_id: Digest,
    ) -> Result<(), MoverError> {
        let ipv4 = matches!(context.ring.family, AddressFamily::Ipv4);
        if ipv4 != self.bind.is_ipv4() {
            return Err(MoverError::WrongPeer);
        }
        if self.owner != Some((context, local_id)) {
            self.retire_requests();
            self.owner = Some((context, local_id));
        }
        Ok(())
    }
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.socket
            .as_ref()
            .and_then(|socket| socket.local_addr().ok())
    }
    pub fn active_context(&self) -> Option<GenerationContext> {
        self.owner.map(|(context, _)| context)
    }
    pub fn reassembly_bytes(&self) -> usize {
        self.assembly.reserved_bytes()
    }
    #[cfg(test)]
    pub(crate) fn fill_queue_byte_budget_for_test(&mut self) {
        assert!(self.queued.is_empty() && self.outgoing.is_empty());
        self.queued_bytes = REASSEMBLY_BYTES;
    }
    pub fn suspend_network(&mut self) -> Result<(), MoverError> {
        self.socket.take();
        self.owner = None;
        self.retire_requests();
        self.sessions.clear();
        self.peers.clear();
        self.handshakes.clear();
        self.session_sent.clear();
        // Retire cookies too: a pre-sleep confirm cannot revive an old session.
        self.cookies = CookieJar::generate()?;
        Ok(())
    }
    fn retire_requests(&mut self) {
        for ((context, peer), _) in self.announced.drain() {
            self.invalidations.push(MoverEvent::ValidatedSession {
                context,
                peer,
                session: None,
            });
        }
        self.queued.clear();
        self.queued_bytes = 0;
        self.outgoing_bytes = 0;
        self.outgoing.clear();
        self.incoming.clear();
        self.pending_origins.clear();
        self.rounds.clear();
        self.attempt_owners.clear();
        self.assembly = Reassembler::default();
    }
    pub fn take_session_events(&mut self) -> Vec<MoverEvent> {
        std::mem::take(&mut self.invalidations)
    }
    fn announce_session(
        &mut self,
        context: GenerationContext,
        peer: Peer,
        session: [u8; 16],
        output: &mut MoverOutput,
    ) {
        if self.announced.insert((context, peer), session) != Some(session) {
            output.events.push(MoverEvent::ValidatedSession {
                context,
                peer,
                session: Some(session),
            });
        }
    }
    fn session_id(&self, peer: SocketAddr, now: Duration) -> Option<[u8; 16]> {
        self.peers.get(&peer).copied().filter(|id| {
            self.sessions.get(id).is_some_and(|s| s.is_current(now))
                && self.session_sent.get(id).copied().unwrap_or(0) < MAX_SESSION_MESSAGES
        })
    }
    fn try_ensure_handshake(
        &mut self,
        peer: SocketAddr,
        now: Duration,
    ) -> Result<bool, MoverError> {
        if self.session_id(peer, now).is_some() || self.handshakes.contains_key(&peer) {
            return Ok(true);
        }
        if self.handshakes.len() + self.sessions.len() >= MAX_SESSIONS {
            return Ok(false);
        }
        self.handshakes.insert(
            peer,
            HandshakeAttempt {
                initiator: Some(Initiator::begin(peer, now)?),
                last: None,
                attempts: 0,
                confirm: None,
            },
        );
        Ok(true)
    }
    pub fn queue(&mut self, envelope: NetworkEnvelope, now: Duration) -> Result<(), MoverError> {
        match self.queue_effect(envelope, now)? {
            QueueAdmission::Queued => Ok(()),
            QueueAdmission::AtCapacity(_) => Err(MoverError::Limit),
        }
    }
    pub(crate) fn queue_effect(
        &mut self,
        envelope: NetworkEnvelope,
        now: Duration,
    ) -> Result<QueueAdmission, MoverError> {
        if self.socket.is_none() {
            return Err(MoverError::Offline);
        }
        let (context, local) = self.owner.ok_or(MoverError::Unvalidated)?;
        if envelope.metadata.request.context != context {
            return Err(MoverError::Expired);
        }
        let verb = decode_verb(envelope.body.as_slice()).ok();
        let reply = if verb.is_some() {
            false
        } else {
            Response::decode(envelope.body.as_slice())?;
            true
        };
        let mut metadata = envelope.metadata;
        let mut track_owner = false;
        if !reply && metadata.origin.id == local {
            if let Some(Verb::Forward { to, .. }) = &verb {
                let original = self
                    .attempt_owners
                    .get(&metadata.request)
                    .ok_or(MoverError::UnknownRequest)?
                    .metadata;
                if original.recipient.pointer != *to {
                    return Err(MoverError::WrongPeer);
                }
                metadata = NetworkMetadata {
                    recipient: original.recipient,
                    path: NetworkPath::Carried {
                        carrier: metadata.recipient,
                    },
                    ..metadata
                };
            } else {
                track_owner = true;
            }
        }
        let (round, next_round) = if reply || metadata.origin.id != local {
            let reverse = metadata.reverse_path.ok_or(MoverError::Unvalidated)?;
            let round = self
                .incoming
                .iter()
                .find(|(_, incoming)| {
                    incoming.path.token() == reverse
                        && incoming.metadata.request == metadata.request
                })
                .map(|(key, _)| key.round)
                .ok_or(MoverError::UnknownRequest)?;
            (round, None)
        } else {
            let round = self
                .rounds
                .get(&metadata.request)
                .map(|(round, _)| *round)
                .unwrap_or(0);
            (
                round,
                Some(round.checked_add(1).ok_or(MoverError::Exhausted)?),
            )
        };
        let forwarded_for = if reply {
            let reverse = metadata.reverse_path.ok_or(MoverError::Unvalidated)?;
            let incoming = self
                .incoming
                .values()
                .find(|incoming| {
                    incoming.path.token() == reverse
                        && incoming.metadata.request == metadata.request
                })
                .ok_or(MoverError::UnknownRequest)?;
            // Replies use the validated origin path, never an effect-supplied
            // reverse pointer. Keep the original ask's local correlation.
            metadata.origin = Peer {
                id: local,
                pointer: self.bind,
            };
            metadata.recipient = incoming.path.origin();
            metadata.path = NetworkPath::Direct;
            None
        } else if metadata.origin.id != local {
            let reverse = metadata.reverse_path.ok_or(MoverError::Unvalidated)?;
            let inbound = self
                .incoming
                .values()
                .find(|incoming| {
                    incoming.path.token() == reverse
                        && incoming.metadata.request == metadata.request
                })
                .ok_or(MoverError::Unvalidated)?;
            if inbound.path.origin() != metadata.origin {
                return Err(MoverError::WrongPeer);
            }
            // forwarded_for comes from the validated observed inbound path.
            Some(inbound.path.origin().pointer)
        } else {
            None
        };
        let target = if reply || forwarded_for.is_some() {
            metadata.recipient.pointer
        } else {
            match metadata.path {
                NetworkPath::Direct => metadata.recipient.pointer,
                NetworkPath::Carried { carrier } => carrier.pointer,
            }
        };
        if target.is_ipv4() != self.bind.is_ipv4() {
            return Err(MoverError::WrongPeer);
        }
        let body_len = envelope.body.len();
        if body_len == 0 || body_len > REASSEMBLY_BYTES {
            return Err(MoverError::Limit);
        }
        let bytes = self
            .queued_bytes
            .checked_add(self.outgoing_bytes)
            .and_then(|n| n.checked_add(body_len))
            .ok_or(MoverError::InvalidState)?;
        // Validate first, then admit all resources before changing request state.
        let tracking_limit = MAX_SESSION_MESSAGES * MAX_SESSIONS;
        if (track_owner
            && self.attempt_owners.len() >= tracking_limit
            && !self.attempt_owners.contains_key(&metadata.request))
            || (next_round.is_some()
                && self.rounds.len() >= tracking_limit
                && !self.rounds.contains_key(&metadata.request))
            || bytes > REASSEMBLY_BYTES
            || self.queued.len() + self.outgoing.len() >= MAX_SESSION_MESSAGES
            || !self.try_ensure_handshake(target, now)?
        {
            // The effect's metadata still names the recipient core chose (the
            // carrier itself for a fallback), not our rewritten wire route.
            return Ok(QueueAdmission::AtCapacity(
                abandoned_send(envelope.metadata, reply).map(Box::new),
            ));
        }
        if track_owner {
            self.attempt_owners.insert(
                metadata.request,
                AttemptOwner {
                    metadata,
                    last: now,
                },
            );
        }
        if let Some(next) = next_round {
            self.rounds.insert(metadata.request, (next, now));
        }
        self.queued_bytes += body_len;
        self.queued.push_back(Queued {
            metadata,
            body: envelope.body.into_vec(),
            reply,
            forwarded_for,
            round,
        });
        Ok(QueueAdmission::Queued)
    }
    /// Raw IO only; ingestion samples the clocks after the await in the driver.
    pub async fn receive_datagram(&self) -> Result<(Vec<u8>, SocketAddr), MoverError> {
        let socket = self.socket.as_ref().ok_or(MoverError::Offline)?;
        // A +1 byte buffer detects a too-large UDP datagram instead of accepting
        // a valid prefix of a truncated oversized packet.
        let mut bytes = vec![0; MAX_DATAGRAM_BYTES + 1];
        let (length, observed) = socket.recv_from(&mut bytes).await?;
        if length > MAX_DATAGRAM_BYTES {
            return Err(MoverError::Limit);
        }
        bytes.truncate(length);
        Ok((bytes, observed))
    }
    pub(crate) fn poll_datagram(
        &self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(Vec<u8>, SocketAddr), MoverError>> {
        let Some(socket) = self.socket.as_ref() else {
            return Poll::Pending;
        };
        let mut bytes = [0; MAX_DATAGRAM_BYTES + 1];
        let mut buffer = ReadBuf::new(&mut bytes);
        match socket.poll_recv_from(cx, &mut buffer) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error.into())),
            Poll::Ready(Ok(observed)) => {
                let filled = buffer.filled();
                if filled.len() > MAX_DATAGRAM_BYTES {
                    Poll::Ready(Err(MoverError::Limit))
                } else {
                    Poll::Ready(Ok((filled.to_vec(), observed)))
                }
            }
        }
    }
    pub(crate) fn try_datagram(&self) -> Result<Option<(Vec<u8>, SocketAddr)>, MoverError> {
        let Some(socket) = self.socket.as_ref() else {
            return Ok(None);
        };
        let mut bytes = vec![0; MAX_DATAGRAM_BYTES + 1];
        match socket.try_recv_from(&mut bytes) {
            Ok((length, observed)) => {
                if length > MAX_DATAGRAM_BYTES {
                    return Err(MoverError::Limit);
                }
                bytes.truncate(length);
                Ok(Some((bytes, observed)))
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
    pub async fn dispatch(&self, datagrams: &[Datagram]) -> Result<(), MoverError> {
        let socket = self.socket.as_ref().ok_or(MoverError::Offline)?;
        for datagram in datagrams {
            if datagram.to.is_ipv4() != self.bind.is_ipv4()
                || datagram.bytes.len() > MAX_DATAGRAM_BYTES
            {
                return Err(MoverError::WrongPeer);
            }
            let sent = socket.send_to(&datagram.bytes, datagram.to).await?;
            if sent != datagram.bytes.len() {
                return Err(MoverError::Io(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "partial UDP send",
                )));
            }
        }
        Ok(())
    }
    pub fn ingest(
        &mut self,
        bytes: &[u8],
        observed: SocketAddr,
        wall_secs: u64,
        now: Duration,
    ) -> Result<MoverOutput, MoverError> {
        if self.socket.is_none() {
            return Err(MoverError::Offline);
        }
        if observed.is_ipv4() != self.bind.is_ipv4() {
            return Err(MoverError::WrongPeer);
        }
        let frame = decode_frame(bytes)?;
        let mut output = MoverOutput::default();
        match frame.kind {
            FrameKind::Hello => {
                let challenge = self
                    .cookies
                    .challenge(self.bind, observed, &frame, wall_secs)?;
                output.packet(observed, challenge)?;
                return Ok(output);
            }
            FrameKind::Challenge => {
                let handshake = self
                    .handshakes
                    .get_mut(&observed)
                    .ok_or(MoverError::UnknownRequest)?;
                let confirm = handshake
                    .initiator
                    .as_mut()
                    .ok_or(MoverError::InvalidState)?
                    .accept_challenge(observed, &frame, now)?;
                handshake.confirm = Some(confirm.clone());
                handshake.last = Some(now);
                handshake.attempts = 1;
                output.packet(observed, confirm)?;
                return Ok(output);
            }
            FrameKind::Confirm => {
                // Check an echoed cookie/key proof before any session allocation.
                let (candidate, ready) = accept_confirm(
                    &mut self.cookies,
                    self.bind,
                    observed,
                    &frame,
                    wall_secs,
                    now,
                )?;
                if let Some(existing) = self.sessions.get_mut(&candidate.id()) {
                    if existing.peer() != observed {
                        return Err(MoverError::WrongPeer);
                    }
                    // Lost ready: preserve replay state and resend on the old
                    // session with a fresh sequence, never replace a live owner.
                    let ready = existing.control(FrameKind::Ready, [0; 32], vec![], now)?;
                    output.packet(observed, ready)?;
                } else {
                    if self.sessions.len() >= MAX_SESSIONS {
                        return Err(MoverError::Limit);
                    }
                    let id = candidate.id();
                    self.peers.insert(observed, id);
                    self.sessions.insert(id, candidate);
                    output.packet(observed, ready)?;
                }
                return Ok(output);
            }
            FrameKind::Ready if self.handshakes.contains_key(&observed) => {
                let mut handshake = self
                    .handshakes
                    .remove(&observed)
                    .ok_or(MoverError::UnknownRequest)?;
                let initiator = handshake.initiator.take().ok_or(MoverError::InvalidState)?;
                let session = initiator.finish_ready(observed, &frame, now)?;
                if self.sessions.len() >= MAX_SESSIONS {
                    return Err(MoverError::Limit);
                }
                if let (Some((context, _)), Some(pointer)) = (self.owner, session.observed_local())
                {
                    output
                        .events
                        .push(MoverEvent::ObservedPointer { context, pointer });
                }
                self.peers.insert(observed, session.id());
                self.sessions.insert(session.id(), session);
                output.append(self.tick(now)?);
                return Ok(output);
            }
            _ => {}
        }
        let session = self
            .sessions
            .get_mut(&frame.session)
            .ok_or(MoverError::Unvalidated)?;
        let authenticated = session.authenticate(observed, &frame, now)?;
        match frame.kind {
            FrameKind::RequestOpen | FrameKind::ReplyOpen => self.receive_open(&authenticated, now),
            FrameKind::MessageAdmitted => {
                let (reply, round) = decode_transfer(&frame.payload)?;
                let key = MessageKey {
                    session: frame.session,
                    token: frame.token,
                    reply,
                    round,
                };
                self.outgoing
                    .get_mut(&key)
                    .ok_or(MoverError::UnknownRequest)?
                    .admitted = true;
                self.tick(now)
            }
            FrameKind::RequestPart | FrameKind::ReplyPart => self.receive_part(&authenticated, now),
            FrameKind::SelectiveAck => {
                if frame.payload.len() != 19 {
                    return Err(MoverError::InvalidState);
                }
                let (reply, round) = decode_transfer(&frame.payload[..9])?;
                let key = MessageKey {
                    session: frame.session,
                    token: frame.token,
                    reply,
                    round,
                };
                let outgoing = self
                    .outgoing
                    .get_mut(&key)
                    .ok_or(MoverError::UnknownRequest)?;
                let sample = outgoing
                    .window
                    .acknowledge_at(SelectiveAck::decode(&frame.payload[9..])?, now)?;
                if let Some(sample) = sample {
                    self.sessions
                        .get_mut(&frame.session)
                        .ok_or(MoverError::Unvalidated)?
                        .record_rtt(sample);
                }
                self.tick(now)
            }
            FrameKind::OriginChallenge => {
                let value = decode_strict(&frame.payload)?;
                let fields = tuple(&value, 4)?;
                let token: Digest = fields[0].fixed()?;
                let id: Digest = fields[1].fixed()?;
                fields[2].fixed::<32>()?;
                fields[3].uint()?;
                if token != frame.token || self.owner.is_none_or(|(_, local)| id != local) {
                    return Err(MoverError::WrongPeer);
                }
                let response = self
                    .sessions
                    .get_mut(&frame.session)
                    .ok_or(MoverError::Unvalidated)?
                    .control(FrameKind::OriginProof, frame.token, frame.payload, now)?;
                output.packet(observed, response)?;
                Ok(output)
            }
            FrameKind::OriginProof => {
                let value = decode_strict(&frame.payload)?;
                let fields = tuple(&value, 4)?;
                let round = fields[3].uint()?;
                let key = self
                    .pending_origins
                    .keys()
                    .find(|key| key.token == frame.token && key.round == round)
                    .copied()
                    .ok_or(MoverError::UnknownRequest)?;
                let pending = self
                    .pending_origins
                    .remove(&key)
                    .ok_or(MoverError::UnknownRequest)?;
                let session = self
                    .sessions
                    .get(&frame.session)
                    .ok_or(MoverError::Unvalidated)?;
                let path = match validate_reverse_path(pending.probe, session, &authenticated, now)
                {
                    Ok(path) => path,
                    Err(_) => return self.refuse_origin(pending.key, pending.metadata, now),
                };
                self.admit_incoming(
                    pending.key,
                    IncomingOpen {
                        open: pending.open,
                        metadata: pending.metadata,
                        reply: false,
                        carrier_refusal: None,
                    },
                    path,
                    now,
                )
            }
            FrameKind::FinalDelivered | FrameKind::IntermediateAccepted | FrameKind::Refused => {
                self.receive_delivery(&authenticated, now)
            }
            FrameKind::Ready => Ok(output),
            _ => Err(MoverError::InvalidState),
        }
    }
    fn receive_open(
        &mut self,
        authenticated: &AuthenticatedFrame,
        now: Duration,
    ) -> Result<MoverOutput, MoverError> {
        let frame = authenticated.frame();
        let open = MessageOpen::decode(&frame.payload)?;
        let reply = frame.kind == FrameKind::ReplyOpen;
        let key = MessageKey {
            session: frame.session,
            token: frame.token,
            reply,
            round: open.round,
        };
        let (context, local) = self.owner.ok_or(MoverError::Unvalidated)?;
        if open.recipient_id != local && open.recipient_id != [0; 32] {
            return Err(MoverError::WrongPeer);
        }
        if reply && open.recipient_id == [0; 32] {
            return Err(MoverError::WrongPeer);
        }
        if let Some(incoming) = self.incoming.get(&key) {
            if incoming.open != open {
                return Err(MoverError::Conflict);
            }
            let mut output = MoverOutput::default();
            let response = self
                .sessions
                .get_mut(&frame.session)
                .ok_or(MoverError::Unvalidated)?
                .control(
                    FrameKind::MessageAdmitted,
                    frame.token,
                    transfer_bytes(reply, key.round),
                    now,
                )?;
            output.packet(authenticated.path().peer(), response)?;
            if let Some(accepted) = incoming.accepted {
                output.append(self.delivery_for(key, accepted, now)?);
            }
            return Ok(output);
        }
        let remote = Peer {
            id: open.sender_id,
            pointer: open.forwarded_for.unwrap_or(authenticated.path().peer()),
        };
        let mut carrier_refusal = None;
        let metadata = if reply {
            if open.forwarded_for.is_some() {
                return Err(MoverError::Unvalidated);
            }
            let owned=self.outgoing.iter_mut().find(|(key,outgoing)|key.round==open.round&&!outgoing.reply&&outgoing.metadata.request.id.0==frame.token&&outgoing.metadata.request.context==context&&((outgoing.metadata.recipient.pointer==remote.pointer&&(outgoing.metadata.recipient.id==remote.id||outgoing.metadata.recipient.id==[0;32]))||matches!(outgoing.metadata.path,NetworkPath::Carried{carrier}if carrier==remote))).map(|(_,outgoing)|outgoing).ok_or(MoverError::UnknownRequest)?;
            // Unknown bootstrap id is resolved only at the exact dialled,
            // authenticated pointer. Preserve the original local generation.
            if matches!(owned.metadata.path,NetworkPath::Carried{carrier}if carrier==remote) {
                carrier_refusal = Some(owned.metadata);
            }
            NetworkMetadata {
                origin: remote,
                recipient: owned.metadata.origin,
                path: NetworkPath::Direct,
                ..owned.metadata
            }
        } else {
            NetworkMetadata {
                request: RequestToken {
                    context,
                    id: RequestId(frame.token),
                },
                origin: remote,
                recipient: Peer {
                    id: local,
                    pointer: self.bind,
                },
                path: if let Some(carrier_id) = open.carrier_id {
                    NetworkPath::Carried {
                        carrier: Peer {
                            id: carrier_id,
                            pointer: authenticated.path().peer(),
                        },
                    }
                } else {
                    NetworkPath::Direct
                },
                origin_validation: OriginValidation::Unvalidated,
                reverse_path: None,
            }
        };
        if let Some(origin) = open.forwarded_for {
            if self.pending_origins.len() >= MAX_SESSION_MESSAGES {
                return Err(MoverError::Limit);
            }
            if self.pending_origins.contains_key(&key) {
                return Ok(MoverOutput::default());
            }
            let NetworkPath::Carried { carrier } = metadata.path else {
                return Err(MoverError::InvalidState);
            };
            let probe = OriginProbe::begin(metadata.request, remote, carrier, key.round, now)?;
            if !self.try_ensure_handshake(origin, now)? {
                return Err(MoverError::Limit);
            }
            self.pending_origins.insert(
                key,
                PendingOrigin {
                    open,
                    key,
                    metadata,
                    probe,
                    last: None,
                    attempts: 0,
                },
            );
            return self.tick(now);
        }
        let session = self
            .sessions
            .get(&frame.session)
            .ok_or(MoverError::Unvalidated)?;
        let path = ReversePath::direct(metadata.request, remote, session, now)?;
        self.admit_incoming(
            key,
            IncomingOpen {
                open,
                metadata,
                reply,
                carrier_refusal,
            },
            path,
            now,
        )
    }
    fn admit_incoming(
        &mut self,
        key: MessageKey,
        incoming: IncomingOpen,
        path: ReversePath,
        now: Duration,
    ) -> Result<MoverOutput, MoverError> {
        let IncomingOpen {
            open,
            mut metadata,
            reply,
            carrier_refusal,
        } = incoming;
        if self.incoming.len() >= MAX_SESSION_MESSAGES * MAX_SESSIONS {
            return Err(MoverError::Limit);
        }
        let session = self
            .sessions
            .get(&key.session)
            .ok_or(MoverError::Unvalidated)?;
        let admission =
            self.assembly
                .admit(key, open.body_bytes, session.path(now)?, now, session.rtt())?;
        if admission != Admission::New && admission != Admission::Existing {
            return Err(MoverError::Replay);
        }
        metadata.origin_validation = OriginValidation::ReturnRoutable;
        metadata.reverse_path = Some(path.token());
        let mut output = MoverOutput::default();
        if let Some(carrier) = path.carrier() {
            self.announce_session(metadata.request.context, carrier, key.session, &mut output);
        }
        self.announce_session(
            metadata.request.context,
            path.origin(),
            path.path().session(),
            &mut output,
        );
        self.incoming.insert(
            key,
            Incoming {
                metadata,
                open,
                reply,
                path,
                accepted: None,
                body_delivered: false,
                forward: false,
                carrier_refusal,
            },
        );
        let session = self
            .sessions
            .get_mut(&key.session)
            .ok_or(MoverError::Unvalidated)?;
        let frame = session.control(
            FrameKind::MessageAdmitted,
            key.token,
            transfer_bytes(reply, key.round),
            now,
        )?;
        output.packet(session.peer(), frame)?;
        Ok(output)
    }
    fn receive_part(
        &mut self,
        authenticated: &AuthenticatedFrame,
        now: Duration,
    ) -> Result<MoverOutput, MoverError> {
        let frame = authenticated.frame();
        let reply = frame.kind == FrameKind::ReplyPart;
        let key = MessageKey {
            session: frame.session,
            token: frame.token,
            reply,
            round: part_round(frame)?,
        };
        let result = self.assembly.receive(authenticated, now)?;
        let (ack, bytes) = match result {
            Assembly::Pending(ack) | Assembly::Duplicate(ack) => (ack, None),
            Assembly::Complete { bytes, ack } => (ack, Some(bytes)),
        };
        let mut output = MoverOutput::default();
        let mut payload = transfer_bytes(reply, key.round);
        payload.extend(ack.encode());
        let session = self
            .sessions
            .get_mut(&frame.session)
            .ok_or(MoverError::Unvalidated)?;
        let acknowledgement =
            session.control(FrameKind::SelectiveAck, frame.token, payload, now)?;
        output.packet(session.peer(), acknowledgement)?;
        if let Some(bytes) = bytes {
            let response = if reply {
                Some(Response::decode(&bytes)?)
            } else {
                None
            };
            let decoded = if reply {
                None
            } else {
                Some(decode_verb(&bytes)?)
            };
            let forward = decoded
                .as_ref()
                .is_some_and(|verb| matches!(verb, Verb::Forward { .. }));
            let incoming = self
                .incoming
                .get_mut(&key)
                .ok_or(MoverError::UnknownRequest)?;
            if incoming.open.recipient_id == [0; 32]
                && !matches!(decoded, Some(Verb::FindNode { .. } | Verb::Ping))
            {
                return Err(MoverError::WrongPeer);
            }
            if incoming.body_delivered {
                return Err(MoverError::Replay);
            }
            incoming.body_delivered = true;
            incoming.forward = forward;
            if let Some(original) = incoming.carrier_refusal {
                // A carrier's refusal is a mover outcome for the original ask,
                // never a semantic answer impersonating the final recipient.
                if !matches!(response, Some(Response::Refused { .. })) {
                    return Err(MoverError::WrongPeer);
                }
                output
                    .events
                    .push(MoverEvent::Completion(NetworkCompletion {
                        metadata: original,
                        outcome: NetworkOutcome::Refused,
                    }));
                let retired = self
                    .outgoing
                    .iter()
                    .filter_map(|(out_key, outgoing)| {
                        (outgoing.metadata.request == original.request
                            && out_key.round == key.round)
                            .then_some(*out_key)
                    })
                    .collect::<Vec<_>>();
                for retired in retired {
                    self.remove_outgoing(retired);
                }
            } else {
                output.events.push(MoverEvent::Network(NetworkEnvelope {
                    metadata: incoming.metadata,
                    body: BoundedBytes::new(bytes, ByteLimit(REASSEMBLY_BYTES))
                        .map_err(|_| MoverError::Limit)?,
                }));
            }
        }
        Ok(output)
    }
    /// Driver calls only after the real core accepts the complete request input.
    /// Intermediate helper handling never emits FinalDelivered.
    pub fn finish_request(
        &mut self,
        metadata: NetworkMetadata,
        accepted: bool,
        now: Duration,
    ) -> Result<MoverOutput, MoverError> {
        let reverse = metadata.reverse_path.ok_or(MoverError::Unvalidated)?;
        let key = self
            .incoming
            .iter()
            .find(|(_, incoming)| {
                incoming.path.token() == reverse
                    && incoming.metadata == metadata
                    && incoming.body_delivered
            })
            .map(|(key, _)| *key)
            .ok_or(MoverError::UnknownRequest)?;
        if self
            .incoming
            .get(&key)
            .is_some_and(|incoming| incoming.reply)
        {
            // A real semantic reply closes mover retention for that ask. Core
            // separately accounts for every shared/waiting pull consumer.
            let retired = self
                .outgoing
                .iter()
                .filter_map(|(out_key, outgoing)| {
                    (!outgoing.reply
                        && outgoing.metadata.request == metadata.request
                        && out_key.round == key.round)
                        .then_some(*out_key)
                })
                .collect::<Vec<_>>();
            for retired in retired {
                self.remove_outgoing(retired);
            }
            return Ok(MoverOutput::default());
        }
        self.incoming
            .get_mut(&key)
            .ok_or(MoverError::UnknownRequest)?
            .accepted = Some(accepted);
        self.delivery_for(key, accepted, now)
    }
    fn delivery_for(
        &mut self,
        key: MessageKey,
        accepted: bool,
        now: Duration,
    ) -> Result<MoverOutput, MoverError> {
        let incoming = self.incoming.get(&key).ok_or(MoverError::UnknownRequest)?;
        let (_, local) = self.owner.ok_or(MoverError::Unvalidated)?;
        // Original recipient id differs at a helper: core receives FORWARD and
        // subsequently carries a separate inner verb to its final recipient.
        let intermediate = incoming.forward;
        let kind = if !accepted {
            FrameKind::Refused
        } else if intermediate {
            FrameKind::IntermediateAccepted
        } else {
            FrameKind::FinalDelivered
        };
        let session_id = incoming.path.path().session();
        let payload = encode_canonical(&Value::Array(vec![
            b(&local),
            b(&incoming.metadata.origin.id),
            Value::Uint(key.round),
        ]));
        let session = self
            .sessions
            .get_mut(&session_id)
            .ok_or(MoverError::Unvalidated)?;
        let frame = session.control(kind, key.token, payload, now)?;
        let mut output = MoverOutput::default();
        output.packet(session.peer(), frame)?;
        Ok(output)
    }
    fn refuse_origin(
        &mut self,
        key: MessageKey,
        metadata: NetworkMetadata,
        now: Duration,
    ) -> Result<MoverOutput, MoverError> {
        let (_, local) = self.owner.ok_or(MoverError::Unvalidated)?;
        let session = self
            .sessions
            .get_mut(&key.session)
            .ok_or(MoverError::Unvalidated)?;
        let payload = encode_canonical(&Value::Array(vec![
            b(&local),
            b(&metadata.origin.id),
            Value::Uint(key.round),
        ]));
        let frame = session.control(FrameKind::Refused, key.token, payload, now)?;
        let mut output = MoverOutput::default();
        output.packet(session.peer(), frame)?;
        Ok(output)
    }
    fn receive_delivery(
        &mut self,
        authenticated: &AuthenticatedFrame,
        now: Duration,
    ) -> Result<MoverOutput, MoverError> {
        let frame = authenticated.frame();
        let value = decode_strict(&frame.payload)?;
        let fields = tuple(&value, 3)?;
        let round = fields[2].uint()?;
        let by = Peer {
            id: fields[0].fixed()?,
            pointer: authenticated.path().peer(),
        };
        let origin: Digest = fields[1].fixed()?;
        let (context, _) = self.owner.ok_or(MoverError::Unvalidated)?;
        let outgoing = self
            .outgoing
            .iter_mut()
            .find(|(key, outgoing)| {
                key.round == round
                    && !outgoing.reply
                    && outgoing.metadata.request.id.0 == frame.token
                    && outgoing.metadata.request.context == context
                    && outgoing.metadata.origin.id == origin
            })
            .map(|(_, outgoing)| outgoing)
            .ok_or(MoverError::UnknownRequest)?;
        let checked_metadata = if outgoing.metadata.recipient.id == [0; 32]
            && outgoing.metadata.recipient.pointer == by.pointer
        {
            NetworkMetadata {
                recipient: by,
                ..outgoing.metadata
            }
        } else {
            outgoing.metadata
        };
        let outcome = classify_delivery(&checked_metadata, by, frame.kind)?
            .ok_or(MoverError::InvalidState)?;
        if outgoing.outcome == Some(outcome) {
            return Ok(MoverOutput::default());
        }
        if outgoing.outcome == Some(NetworkOutcome::FinalDelivered) {
            return Err(MoverError::InvalidState);
        }
        outgoing.outcome = Some(outcome);
        outgoing.delivery_last = Some(now);
        Ok(MoverOutput {
            datagrams: vec![],
            events: vec![MoverEvent::Completion(NetworkCompletion {
                metadata: outgoing.metadata,
                outcome,
            })],
        })
    }
    pub fn tick(&mut self, now: Duration) -> Result<MoverOutput, MoverError> {
        if self.socket.is_none() {
            return Err(MoverError::Offline);
        }
        let mut output = MoverOutput {
            datagrams: Vec::new(),
            events: self.take_session_events(),
        };
        let rto = retransmission_timeout(Duration::ZERO);
        let expired = self
            .sessions
            .iter()
            .filter_map(|(id, s)| (!s.is_current(now)).then_some(*id))
            .collect::<Vec<_>>();
        for id in expired {
            let facts = self
                .announced
                .iter()
                .filter_map(|((context, peer), session)| {
                    (*session == id).then_some((*context, *peer))
                })
                .collect::<Vec<_>>();
            for (context, peer) in facts {
                self.announced.remove(&(context, peer));
                output.events.push(MoverEvent::ValidatedSession {
                    context,
                    peer,
                    session: None,
                });
            }
            self.sessions.remove(&id);
            self.session_sent.remove(&id);
            self.peers.retain(|_, value| *value != id);
            self.assembly.retire_session(id);
            self.incoming
                .retain(|key, incoming| key.session != id && incoming.path.path().session() != id);
            self.pending_origins.retain(|key, _| key.session != id);
            let keys = self
                .outgoing
                .keys()
                .filter(|key| key.session == id)
                .copied()
                .collect::<Vec<_>>();
            for key in keys {
                if let Some(outgoing) = self.remove_outgoing(key)
                    && !outgoing.reply
                {
                    output
                        .events
                        .push(MoverEvent::Completion(NetworkCompletion {
                            metadata: outgoing.metadata,
                            outcome: NetworkOutcome::GaveUp,
                        }));
                }
            }
        }
        self.rounds.retain(|_, (_, last)| {
            now >= *last && now - *last < Duration::from_secs(REQUEST_LIFETIME_SECS)
        });
        self.attempt_owners.retain(|_, attempt| {
            now >= attempt.last && now - attempt.last < Duration::from_secs(REQUEST_LIFETIME_SECS)
        });
        let mut failed = Vec::new();
        for (peer, attempt) in &mut self.handshakes {
            if attempt
                .last
                .is_some_and(|last| now >= last && now - last < rto)
            {
                continue;
            }
            if attempt.attempts > MOVER_RETRIES {
                failed.push(*peer);
                continue;
            }
            let frame = if let Some(confirm) = &attempt.confirm {
                confirm.clone()
            } else {
                attempt
                    .initiator
                    .as_ref()
                    .ok_or(MoverError::InvalidState)?
                    .hello()
                    .clone()
            };
            output.packet(*peer, frame)?;
            attempt.attempts += 1;
            attempt.last = Some(now);
        }
        for peer in failed {
            self.handshakes.remove(&peer);
            let mut keep = VecDeque::new();
            while let Some(queued) = self.queued.pop_front() {
                let target = queued_target(&queued);
                if target == peer {
                    self.queued_bytes -= queued.body.len();
                    output
                        .events
                        .push(MoverEvent::Completion(NetworkCompletion {
                            metadata: queued.metadata,
                            outcome: NetworkOutcome::DirectUnreachable,
                        }));
                } else {
                    keep.push_back(queued);
                }
            }
            self.queued = keep;
            let refused = self
                .pending_origins
                .iter()
                .filter_map(|(key, pending)| {
                    (pending.probe.origin().pointer == peer).then_some(*key)
                })
                .collect::<Vec<_>>();
            for key in refused {
                if let Some(pending) = self.pending_origins.remove(&key) {
                    output.append(self.refuse_origin(key, pending.metadata, now)?);
                }
            }
        }
        let mut wait = VecDeque::new();
        while let Some(queued) = self.queued.pop_front() {
            let target = queued_target(&queued);
            let Some(session) = self.session_id(target, now) else {
                if self.try_ensure_handshake(target, now)? {
                    wait.push_back(queued);
                } else {
                    self.queued_bytes -= queued.body.len();
                    output.events.extend(
                        abandoned_send(queued.metadata, queued.reply).map(MoverEvent::Completion),
                    );
                }
                continue;
            };
            let key = MessageKey {
                session,
                token: queued.metadata.request.id.0,
                reply: queued.reply,
                round: queued.round,
            };
            if self.outgoing.contains_key(&key) {
                return Err(MoverError::Conflict);
            }
            let (_, local) = self.owner.ok_or(MoverError::Unvalidated)?;
            let wire_recipient = if queued.forwarded_for.is_none() && !queued.reply {
                match queued.metadata.path {
                    NetworkPath::Direct => queued.metadata.recipient.id,
                    NetworkPath::Carried { carrier } => carrier.id,
                }
            } else {
                queued.metadata.recipient.id
            };
            let open = MessageOpen {
                sender_id: queued.metadata.origin.id,
                recipient_id: wire_recipient,
                forwarded_for: queued.forwarded_for,
                carrier_id: queued.forwarded_for.map(|_| local),
                body_bytes: queued.body.len(),
                round: key.round,
            };
            let rtt = self
                .sessions
                .get(&session)
                .ok_or(MoverError::Unvalidated)?
                .rtt();
            let window = SendWindow::new(&queued.body, rtt)?;
            self.queued_bytes -= queued.body.len();
            self.outgoing_bytes += queued.body.len();
            *self.session_sent.entry(session).or_default() += 1;
            self.outgoing.insert(
                key,
                Outbound {
                    metadata: queued.metadata,
                    open,
                    window,
                    admitted: false,
                    open_last: None,
                    open_attempts: 0,
                    reply: queued.reply,
                    delivery_last: None,
                    outcome: None,
                    born: now,
                },
            );
        }
        self.queued = wait;
        let mut give_up = Vec::new();
        for (key, outgoing) in &mut self.outgoing {
            if now < outgoing.born
                || now - outgoing.born >= Duration::from_secs(REQUEST_LIFETIME_SECS)
            {
                give_up.push(*key);
                continue;
            }
            let session = self
                .sessions
                .get_mut(&key.session)
                .ok_or(MoverError::Unvalidated)?;
            let rto = retransmission_timeout(session.rtt());
            if !outgoing.admitted {
                if outgoing
                    .open_last
                    .is_some_and(|last| now >= last && now - last < rto)
                {
                    continue;
                }
                if outgoing.open_attempts > MOVER_RETRIES {
                    give_up.push(*key);
                    continue;
                }
                let kind = if outgoing.reply {
                    FrameKind::ReplyOpen
                } else {
                    FrameKind::RequestOpen
                };
                let frame = session.control(kind, key.token, outgoing.open.encode()?, now)?;
                output.packet(session.peer(), frame)?;
                outgoing.open_attempts += 1;
                outgoing.open_last = Some(now);
                continue;
            }
            let parts = match outgoing.window.poll(now) {
                Ok(parts) => parts,
                Err(MoverError::Exhausted) => {
                    give_up.push(*key);
                    continue;
                }
                Err(error) => return Err(error),
            };
            for part in parts {
                let mut payload = key.round.to_be_bytes().to_vec();
                payload.extend(part.bytes);
                let frame = Frame {
                    kind: if outgoing.reply {
                        FrameKind::ReplyPart
                    } else {
                        FrameKind::RequestPart
                    },
                    session: key.session,
                    sequence: 0,
                    token: key.token,
                    part_index: part.index,
                    part_count: part.count,
                    payload,
                    mac: None,
                };
                let frame = session.sign_frame(frame, now)?;
                output.packet(session.peer(), frame)?;
            }
            if outgoing.reply && outgoing.window.complete() {
                give_up.push(*key);
                continue;
            }
            if outgoing.window.complete() && outgoing.delivery_last.is_none() {
                // Re-open asks for the receiver's cached acceptance receipt if
                // final delivery was lost; never manufacture it from part ACKs.
                if outgoing
                    .open_last
                    .is_none_or(|last| now >= last && now - last >= rto)
                {
                    if outgoing.open_attempts > MOVER_RETRIES {
                        give_up.push(*key);
                        continue;
                    }
                    let kind = if outgoing.reply {
                        FrameKind::ReplyOpen
                    } else {
                        FrameKind::RequestOpen
                    };
                    let frame = session.control(kind, key.token, outgoing.open.encode()?, now)?;
                    output.packet(session.peer(), frame)?;
                    outgoing.open_attempts += 1;
                    outgoing.open_last = Some(now);
                }
            }
        }
        for key in give_up {
            if let Some(outgoing) = self.remove_outgoing(key)
                && !outgoing.reply
            {
                output
                    .events
                    .push(MoverEvent::Completion(NetworkCompletion {
                        metadata: outgoing.metadata,
                        outcome: NetworkOutcome::GaveUp,
                    }));
            }
        }
        let origin_tokens = self.pending_origins.keys().copied().collect::<Vec<_>>();
        for token in origin_tokens {
            let pointer = self.pending_origins[&token].probe.origin().pointer;
            let Some(id) = self.session_id(pointer, now) else {
                continue;
            };
            let rto = retransmission_timeout(
                self.sessions.get(&id).ok_or(MoverError::Unvalidated)?.rtt(),
            );
            let pending = self
                .pending_origins
                .get_mut(&token)
                .ok_or(MoverError::UnknownRequest)?;
            if pending
                .last
                .is_some_and(|last| now >= last && now - last < rto)
            {
                continue;
            }
            if pending.attempts > MOVER_RETRIES {
                let metadata = pending.metadata;
                self.pending_origins.remove(&token);
                output.append(self.refuse_origin(token, metadata, now)?);
                continue;
            }
            let frame = self
                .sessions
                .get_mut(&id)
                .ok_or(MoverError::Unvalidated)?
                .control(
                    FrameKind::OriginChallenge,
                    token.token,
                    pending.probe.payload(),
                    now,
                )?;
            output.packet(pointer, frame)?;
            pending.last = Some(now);
            pending.attempts += 1;
        }
        for expired in self.assembly.expire(now) {
            self.incoming.remove(&expired);
        }
        Ok(output)
    }
    fn remove_outgoing(&mut self, key: MessageKey) -> Option<Outbound> {
        let outgoing = self.outgoing.remove(&key)?;
        self.outgoing_bytes -= outgoing.open.body_bytes;
        Some(outgoing)
    }
    pub fn next_deadline(&self, now: Duration) -> Option<Duration> {
        self.socket.as_ref()?;
        let rto = retransmission_timeout(Duration::ZERO);
        let handshake = self
            .handshakes
            .values()
            .map(|h| h.last.and_then(|last| last.checked_add(rto)).unwrap_or(now));
        let outgoing = self.outgoing.iter().filter_map(|(key, o)| {
            let rto = retransmission_timeout(self.sessions.get(&key.session)?.rtt());
            let expiry = o
                .born
                .checked_add(Duration::from_secs(REQUEST_LIFETIME_SECS))?;
            let progress = if o.delivery_last.is_some() {
                None
            } else if !o.admitted || o.window.complete() {
                o.open_last
                    .and_then(|last| last.checked_add(rto))
                    .or(Some(now))
            } else {
                o.window.next_deadline()
            };
            Some(progress.map_or(expiry, |at| at.min(expiry)))
        });
        let origins = self.pending_origins.values().filter_map(|o| {
            let id = self.session_id(o.probe.origin().pointer, now)?;
            let rto = retransmission_timeout(self.sessions.get(&id)?.rtt());
            Some(o.last.and_then(|last| last.checked_add(rto)).unwrap_or(now))
        });
        handshake
            .chain(outgoing)
            .chain(origins)
            .chain(self.sessions.values().map(Session::expires_at))
            .chain(self.assembly.next_deadline())
            .min()
    }
}

fn queued_target(queued: &Queued) -> SocketAddr {
    if queued.reply || queued.forwarded_for.is_some() {
        queued.metadata.recipient.pointer
    } else {
        match queued.metadata.path {
            NetworkPath::Direct => queued.metadata.recipient.pointer,
            NetworkPath::Carried { carrier } => carrier.pointer,
        }
    }
}

fn decode_direction(bytes: &[u8]) -> Result<bool, MoverError> {
    match bytes {
        [0] => Ok(false),
        [1] => Ok(true),
        _ => Err(MoverError::InvalidState),
    }
}

fn transfer_bytes(reply: bool, round: u64) -> Vec<u8> {
    let mut bytes = vec![u8::from(reply)];
    bytes.extend(round.to_be_bytes());
    bytes
}
fn decode_transfer(bytes: &[u8]) -> Result<(bool, u64), MoverError> {
    if bytes.len() != 9 {
        return Err(MoverError::InvalidState);
    }
    Ok((
        decode_direction(&bytes[..1])?,
        u64::from_be_bytes(
            bytes[1..]
                .try_into()
                .map_err(|_| MoverError::InvalidState)?,
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn queue_refusal_leaves_request_tracking_unchanged() {
        let mut mover = UdpMover::offline("127.0.0.1:0".parse().unwrap()).unwrap();
        let local = mover.start().unwrap();
        let metadata = NetworkMetadata {
            request: RequestToken {
                context: GenerationContext {
                    ring: RingKey {
                        connection: ConnectionId(1),
                        family: AddressFamily::Ipv4,
                    },
                    generation: Generation(1),
                },
                id: RequestId([1; 32]),
            },
            origin: Peer {
                id: [2; 32],
                pointer: local,
            },
            recipient: Peer {
                id: [3; 32],
                pointer: "127.0.0.2:19000".parse().unwrap(),
            },
            path: NetworkPath::Direct,
            origin_validation: OriginValidation::Unvalidated,
            reverse_path: None,
        };
        mover
            .activate(metadata.request.context, metadata.origin.id)
            .unwrap();
        mover.fill_queue_byte_budget_for_test();
        let ping = |metadata| NetworkEnvelope {
            metadata,
            body: BoundedBytes::new(Verb::Ping.encode().unwrap(), ByteLimit(64)).unwrap(),
        };
        let now = Duration::from_secs(1);
        let refused = NetworkCompletion {
            metadata,
            outcome: NetworkOutcome::GaveUp,
        };
        assert!(matches!(
            mover.queue_effect(ping(metadata), now).unwrap(),
            QueueAdmission::AtCapacity(Some(completion)) if *completion == refused
        ));
        assert!(mover.rounds.is_empty());
        assert!(mover.attempt_owners.is_empty());
        assert!(mover.handshakes.is_empty());
        assert!(mover.queued.is_empty());

        let previous = Duration::ZERO;
        mover.rounds.insert(metadata.request, (1, previous));
        mover.attempt_owners.insert(
            metadata.request,
            AttemptOwner {
                metadata,
                last: previous,
            },
        );
        assert!(matches!(
            mover.queue(ping(metadata), now),
            Err(MoverError::Limit)
        ));
        assert_eq!(mover.rounds[&metadata.request], (1, previous));
        assert_eq!(mover.attempt_owners[&metadata.request].last, previous);
        let wrong_family = NetworkMetadata {
            recipient: Peer {
                pointer: "[::1]:19000".parse().unwrap(),
                ..metadata.recipient
            },
            ..metadata
        };
        assert!(matches!(
            mover.queue_effect(ping(wrong_family), now),
            Err(MoverError::WrongPeer)
        ));
    }
}
