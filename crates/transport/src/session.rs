//! Stateless observed-tuple cookie, ephemeral agreement and authenticated paths.
//! This authenticates reachability, not an Airgraph persona or an on-path peer.

use crate::MoverError;
use airgraph_core::contract::{
    NetworkMetadata, NetworkOutcome, NetworkPath, Peer, RequestToken, ReversePathToken,
};
use airgraph_crypto::agreement::{EphemeralPublic, EphemeralSecret};
use airgraph_crypto::digest::{hash_canonical, hkdf_sha256, mac_raw, verify_mac_raw};
use airgraph_crypto::{Secret, fill_random};
use airgraph_wire::codec::{Value, decode_strict, encode_canonical};
use airgraph_wire::mover_frame::{CarriedResultProof, Frame, FrameKind};
use airgraph_wire::schema::{Digest, b, parse_pointer, pointer_value, tuple};
use airgraph_wire::v0::*;
use std::net::SocketAddr;
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Debug, Default)]
pub struct ReplayWindow {
    highest: Option<u64>,
    bits: u64,
}

impl ReplayWindow {
    pub fn accept(&mut self, sequence: u64) -> Result<(), MoverError> {
        match self.highest {
            None => {
                self.highest = Some(sequence);
                self.bits = 1;
            }
            Some(highest) if sequence > highest => {
                let shift = sequence - highest;
                self.bits = if shift >= REPLAY_WINDOW as u64 {
                    1
                } else {
                    (self.bits << shift) | 1
                };
                self.highest = Some(sequence);
            }
            Some(highest) => {
                let behind = highest - sequence;
                if behind >= REPLAY_WINDOW as u64 || self.bits & (1u64 << behind) != 0 {
                    return Err(MoverError::Replay);
                }
                self.bits |= 1u64 << behind;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub epoch: u64,
    pub nonce: Digest,
    pub initiator_public: Digest,
    pub responder_public: Digest,
    pub cookie: Digest,
    pub observed: SocketAddr,
}

impl Challenge {
    fn value(&self) -> Value {
        Value::Array(vec![
            Value::Uint(self.epoch),
            b(&self.nonce),
            b(&self.initiator_public),
            b(&self.responder_public),
            b(&self.cookie),
            pointer_value(self.observed),
        ])
    }
    pub fn encode(&self) -> Vec<u8> {
        encode_canonical(&self.value())
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, MoverError> {
        let value = decode_strict(bytes)?;
        let a = tuple(&value, 6)?;
        Ok(Self {
            epoch: a[0].uint()?,
            nonce: a[1].fixed()?,
            initiator_public: a[2].fixed()?,
            responder_public: a[3].fixed()?,
            cookie: a[4].fixed()?,
            observed: parse_pointer(&a[5])?,
        })
    }
}

#[derive(Debug)]
pub struct CookieJar {
    epoch: Option<u64>,
    current: Secret<32>,
    previous: Option<(u64, Secret<32>)>,
    accepted: std::collections::HashMap<[u8; 16], u64>,
}

impl CookieJar {
    pub fn generate() -> Result<Self, MoverError> {
        let mut bytes = Zeroizing::new([0; 32]);
        fill_random(bytes.as_mut())?;
        Ok(Self {
            epoch: None,
            current: Secret::new(*bytes),
            previous: None,
            accepted: Default::default(),
        })
    }
    fn rotate(&mut self, wall_secs: u64) -> Result<(), MoverError> {
        let epoch = wall_secs / COOKIE_EPOCH_SECS;
        match self.epoch {
            None => self.epoch = Some(epoch),
            Some(current) if epoch != current => {
                let mut bytes = Zeroizing::new([0; 32]);
                fill_random(bytes.as_mut())?;
                let old = std::mem::replace(&mut self.current, Secret::new(*bytes));
                self.previous = (epoch.checked_sub(current) == Some(1)).then_some((current, old));
                self.epoch = Some(epoch);
                if epoch < current {
                    // Revisiting an epoch starts with fresh keys and no
                    // accepted records from its earlier use.
                    self.accepted.clear();
                } else {
                    let previous = self.previous.as_ref().map(|(epoch, _)| *epoch);
                    self.accepted
                        .retain(|_, accepted| *accepted == epoch || Some(*accepted) == previous);
                }
            }
            _ => {}
        }
        Ok(())
    }
    fn epoch_key(&self, epoch: u64) -> Result<&Secret<32>, MoverError> {
        if self.epoch == Some(epoch) {
            return Ok(&self.current);
        }
        self.previous
            .as_ref()
            .filter(|(previous, _)| *previous == epoch)
            .map(|(_, key)| key)
            .ok_or(MoverError::Expired)
    }
    // Reserve the replay record before installing a responder session. It
    // survives key retirement only while the original Confirm cookie is valid.
    pub(crate) fn record_confirm(&mut self, session: &Session) -> Result<(), MoverError> {
        let epoch = session.cookie_epoch.ok_or(MoverError::InvalidState)?;
        if self.accepted.contains_key(&session.id) {
            return Err(MoverError::Replay);
        }
        // Use the existing replay-state budget. Do not evict valid guards.
        if self.accepted.len() >= MAX_SESSIONS * MAX_SESSION_MESSAGES {
            return Err(MoverError::Limit);
        }
        self.accepted.insert(session.id, epoch);
        Ok(())
    }
    fn responder_secret(
        &self,
        key: &Secret<32>,
        local: SocketAddr,
        observed: SocketAddr,
        session: &[u8; 16],
        nonce: &Digest,
        public: &Digest,
    ) -> EphemeralSecret {
        let message = encode_canonical(&Value::Array(vec![
            Value::Text("AGW0 responder ephemeral".into()),
            pointer_value(local),
            pointer_value(observed),
            b(session),
            b(nonce),
            b(public),
        ]));
        EphemeralSecret::from_bytes(Secret::new(mac_raw(key.as_bytes(), &message)))
    }
    fn cookie_preimage(
        local: SocketAddr,
        observed: SocketAddr,
        session: &[u8; 16],
        challenge: &Challenge,
    ) -> Vec<u8> {
        encode_canonical(&Value::Array(vec![
            Value::Text("AGW0 cookie".into()),
            pointer_value(local),
            pointer_value(observed),
            b(session),
            Value::Uint(challenge.epoch),
            b(&challenge.nonce),
            b(&challenge.initiator_public),
            b(&challenge.responder_public),
        ]))
    }
    /// No session, helper or reassembly state is created by a hello.
    pub fn challenge(
        &mut self,
        local: SocketAddr,
        observed: SocketAddr,
        hello: &Frame,
        wall_secs: u64,
    ) -> Result<Frame, MoverError> {
        self.rotate(wall_secs)?;
        if hello.kind != FrameKind::Hello
            || hello.mac.is_some()
            || hello.sequence != 0
            || hello.token != [0; 32]
            || hello.payload.len() + FRAME_HEADER_BYTES != HELLO_BYTES
        {
            return Err(MoverError::InvalidState);
        }
        if local.is_ipv4() != observed.is_ipv4() {
            return Err(MoverError::WrongPeer);
        }
        let nonce = hello.payload[..32]
            .try_into()
            .map_err(|_| MoverError::InvalidState)?;
        let initiator_public = hello.payload[32..64]
            .try_into()
            .map_err(|_| MoverError::InvalidState)?;
        let epoch = wall_secs / COOKIE_EPOCH_SECS;
        let key = self.epoch_key(epoch)?;
        let secret = self.responder_secret(
            key,
            local,
            observed,
            &hello.session,
            &nonce,
            &initiator_public,
        );
        let mut challenge = Challenge {
            epoch,
            nonce,
            initiator_public,
            responder_public: *secret.public_key().as_bytes(),
            cookie: [0; 32],
            observed,
        };
        challenge.cookie = mac_raw(
            key.as_bytes(),
            &Self::cookie_preimage(local, observed, &hello.session, &challenge),
        );
        let frame = control(
            FrameKind::Challenge,
            hello.session,
            [0; 32],
            challenge.encode(),
        );
        if frame.encode()?.len() > HELLO_BYTES {
            return Err(MoverError::Limit);
        }
        Ok(frame)
    }
}

/// Cookie verification binds the source observed NOW, not any payload assertion.
pub fn verify_cookie(
    jar: &CookieJar,
    local: SocketAddr,
    observed: SocketAddr,
    session: &[u8; 16],
    challenge: &Challenge,
    wall_secs: u64,
) -> Result<(), MoverError> {
    let current = wall_secs / COOKIE_EPOCH_SECS;
    if challenge.epoch > current || current - challenge.epoch > 1 {
        return Err(MoverError::Expired);
    }
    if challenge.observed != observed || local.is_ipv4() != observed.is_ipv4() {
        return Err(MoverError::WrongPeer);
    }
    let key = jar.epoch_key(challenge.epoch)?;
    verify_mac_raw(
        key.as_bytes(),
        &CookieJar::cookie_preimage(local, observed, session, challenge),
        &challenge.cookie,
    )?;
    let expected = jar.responder_secret(
        key,
        local,
        observed,
        session,
        &challenge.nonce,
        &challenge.initiator_public,
    );
    // The cookie already authenticates this public value; public equality is not
    // a secret comparison. MAC equality stays in s2's constant-time primitive.
    if expected.public_key().as_bytes() != &challenge.responder_public {
        return Err(MoverError::InvalidState);
    }
    Ok(())
}

#[derive(Debug)]
pub struct Session {
    id: [u8; 16],
    peer: SocketAddr,
    observed_local: Option<SocketAddr>,
    send_key: Secret<32>,
    receive_key: Secret<32>,
    next_sequence: u64,
    replay: ReplayWindow,
    born: Duration,
    activity: Duration,
    last_inbound: Option<Duration>,
    cookie_epoch: Option<u64>,
    confirmed: bool,
    superseded: Option<Duration>,
    rtt: Duration,
}

impl Session {
    #[cfg(test)]
    pub(crate) fn slot_fixture(id: [u8; 16], peer: SocketAddr, now: Duration) -> Self {
        Self {
            id,
            peer,
            observed_local: None,
            send_key: Secret::new([0; 32]),
            receive_key: Secret::new([0; 32]),
            next_sequence: 0,
            replay: ReplayWindow::default(),
            born: now,
            activity: now,
            last_inbound: None,
            cookie_epoch: None,
            confirmed: false,
            superseded: None,
            rtt: Duration::ZERO,
        }
    }

    pub fn id(&self) -> [u8; 16] {
        self.id
    }
    pub fn peer(&self) -> SocketAddr {
        self.peer
    }
    pub fn observed_local(&self) -> Option<SocketAddr> {
        self.observed_local
    }
    pub fn rtt(&self) -> Duration {
        self.rtt
    }
    pub fn record_rtt(&mut self, sample: Duration) {
        self.rtt = sample;
    }
    pub(crate) fn age(&self, now: Duration) -> Duration {
        now.saturating_sub(self.born)
    }
    pub(crate) fn activity(&self) -> Duration {
        self.activity
    }
    pub(crate) fn last_inbound(&self) -> Option<Duration> {
        self.last_inbound
    }
    pub(crate) fn expires_at(&self) -> Duration {
        self.born
            .saturating_add(Duration::from_secs(SESSION_LIFETIME_SECS))
    }
    pub(crate) fn confirm_peer_using(&mut self) -> bool {
        !std::mem::replace(&mut self.confirmed, true)
    }
    pub(crate) fn peer_is_using(&self) -> bool {
        self.confirmed
    }
    pub(crate) fn supersede(&mut self, now: Duration) {
        self.superseded.get_or_insert(now);
    }
    pub(crate) fn drain_deadline(&self) -> Option<Duration> {
        // The predecessor can still receive a retry for earlier work. Start
        // its receipt window at the observed switch or last authenticated use.
        self.superseded.map(|at| {
            at.max(self.activity)
                .saturating_add(Duration::from_secs(REQUEST_LIFETIME_SECS))
        })
    }
    pub fn is_current(&self, now: Duration) -> bool {
        now >= self.born && now - self.born < Duration::from_secs(SESSION_LIFETIME_SECS)
    }
    pub fn authenticate(
        &mut self,
        observed: SocketAddr,
        frame: &Frame,
        now: Duration,
    ) -> Result<AuthenticatedFrame, MoverError> {
        if observed != self.peer || frame.session != self.id {
            return Err(MoverError::WrongPeer);
        }
        if !self.is_current(now) {
            return Err(MoverError::Expired);
        }
        if !frame.kind.authenticated() {
            return Err(MoverError::Unvalidated);
        }
        let mac = frame.mac.as_ref().ok_or(MoverError::Unvalidated)?;
        verify_mac_raw(
            self.receive_key.as_bytes(),
            &frame.authenticated_bytes()?,
            mac,
        )?;
        self.replay.accept(frame.sequence)?;
        let path = self.path(now)?;
        self.activity = now;
        self.last_inbound = Some(now);
        Ok(AuthenticatedFrame {
            frame: frame.clone(),
            path,
        })
    }
    pub fn sign_frame(&mut self, mut frame: Frame, now: Duration) -> Result<Frame, MoverError> {
        if !self.is_current(now) {
            return Err(MoverError::Expired);
        }
        if !frame.kind.authenticated() {
            return Err(MoverError::InvalidState);
        }
        frame.session = self.id;
        frame.sequence = self.next_sequence;
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or(MoverError::Exhausted)?;
        frame.mac = Some(mac_raw(
            self.send_key.as_bytes(),
            &frame.authenticated_bytes()?,
        ));
        self.activity = now;
        Ok(frame)
    }
    pub fn control(
        &mut self,
        kind: FrameKind,
        token: Digest,
        payload: Vec<u8>,
        now: Duration,
    ) -> Result<Frame, MoverError> {
        self.sign_frame(control(kind, self.id, token, payload), now)
    }
    pub(crate) fn path(&self, now: Duration) -> Result<ValidatedPath, MoverError> {
        if !self.is_current(now) {
            return Err(MoverError::Expired);
        }
        Ok(ValidatedPath {
            session: self.id,
            peer: self.peer,
            expires: self
                .born
                .saturating_add(Duration::from_secs(SESSION_LIFETIME_SECS)),
        })
    }

    pub(crate) fn seal_result(
        &self,
        result: ResultContext,
        now: Duration,
    ) -> Result<CarriedResultProof, MoverError> {
        self.path(now)?;
        Ok(CarriedResultProof {
            session: self.id,
            tag: mac_raw(self.send_key.as_bytes(), &result.preimage(self.id)),
        })
    }

    pub(crate) fn verifies_result(
        &self,
        result: ResultContext,
        proof: CarriedResultProof,
        now: Duration,
    ) -> bool {
        proof.session == self.id
            && self.is_current(now)
            && verify_mac_raw(
                self.receive_key.as_bytes(),
                &result.preimage(self.id),
                &proof.tag,
            )
            .is_ok()
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ResultContext {
    pub origin: Digest,
    pub final_peer: Digest,
    pub token: Digest,
    pub round: u64,
    pub body_digest: Digest,
}

impl ResultContext {
    fn preimage(self, session: [u8; SESSION_ID_BYTES]) -> Vec<u8> {
        encode_canonical(&Value::Array(vec![
            Value::Text("airgraph:carried-result:v0".into()),
            b(&session),
            b(&self.origin),
            b(&self.final_peer),
            b(&self.token),
            Value::Uint(self.round),
            b(&self.body_digest),
        ]))
    }
}

/// Capability created only after a checked handshake, never from a caller's
/// SocketAddr/metadata. Parts cannot bypass path checks by setting an enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedPath {
    session: [u8; 16],
    peer: SocketAddr,
    expires: Duration,
}
impl ValidatedPath {
    pub fn session(&self) -> [u8; 16] {
        self.session
    }
    pub fn peer(&self) -> SocketAddr {
        self.peer
    }
    pub(crate) fn is_current(&self, now: Duration) -> bool {
        now < self.expires
    }
}

/// Private construction proves MAC, observed tuple, expiry and sequence checks.
#[derive(Debug)]
pub struct AuthenticatedFrame {
    frame: Frame,
    path: ValidatedPath,
}
impl AuthenticatedFrame {
    pub fn frame(&self) -> &Frame {
        &self.frame
    }
    pub fn path(&self) -> ValidatedPath {
        self.path
    }
}

fn session_keys(
    shared: &Secret<32>,
    id: [u8; 16],
    challenge: &Challenge,
) -> Result<(Secret<32>, Secret<32>), MoverError> {
    let transcript = Value::Array(vec![
        Value::Text("AGW0 transcript".into()),
        b(&id),
        challenge.value(),
    ]);
    let digest = hash_canonical(&transcript)?;
    let initiator = hkdf_sha256::<32>(&digest, shared.as_bytes(), b"AGW0 initiator -> responder")?;
    let responder = hkdf_sha256::<32>(&digest, shared.as_bytes(), b"AGW0 responder -> initiator")?;
    Ok((initiator, responder))
}

pub fn control(kind: FrameKind, session: [u8; 16], token: Digest, payload: Vec<u8>) -> Frame {
    Frame {
        kind,
        session,
        sequence: 0,
        token,
        part_index: 0,
        part_count: 1,
        payload,
        mac: None,
    }
}

#[derive(Debug)]
pub struct Initiator {
    id: [u8; 16],
    nonce: Digest,
    secret: EphemeralSecret,
    peer: SocketAddr,
    hello: Frame,
    pending: Option<Session>,
    born: Duration,
}

impl Initiator {
    pub fn begin(peer: SocketAddr, now: Duration) -> Result<Self, MoverError> {
        let mut id = [0; 16];
        fill_random(&mut id)?;
        let mut nonce = [0; 32];
        fill_random(&mut nonce)?;
        let secret = EphemeralSecret::generate()?;
        let mut payload = vec![0; HELLO_BYTES - FRAME_HEADER_BYTES];
        fill_random(&mut payload)?;
        payload[..32].copy_from_slice(&nonce);
        payload[32..64].copy_from_slice(secret.public_key().as_bytes());
        Ok(Self {
            id,
            nonce,
            secret,
            peer,
            hello: control(FrameKind::Hello, id, [0; 32], payload),
            pending: None,
            born: now,
        })
    }
    pub fn id(&self) -> [u8; 16] {
        self.id
    }
    pub(crate) fn age(&self, now: Duration) -> Duration {
        now.saturating_sub(self.born)
    }
    pub fn hello(&self) -> &Frame {
        &self.hello
    }
    pub fn accept_challenge(
        &mut self,
        observed: SocketAddr,
        frame: &Frame,
        now: Duration,
    ) -> Result<Frame, MoverError> {
        if observed != self.peer
            || frame.kind != FrameKind::Challenge
            || frame.session != self.id
            || frame.token != [0; 32]
            || frame.sequence != 0
        {
            return Err(MoverError::WrongPeer);
        }
        if now < self.born || now - self.born >= Duration::from_secs(COOKIE_EPOCH_SECS) {
            return Err(MoverError::Expired);
        }
        let challenge = Challenge::decode(&frame.payload)?;
        if challenge.nonce != self.nonce
            || challenge.initiator_public != *self.secret.public_key().as_bytes()
        {
            return Err(MoverError::WrongPeer);
        }
        let shared = self
            .secret
            .agree_ephemeral(&EphemeralPublic::from_bytes(challenge.responder_public))?;
        let (send_key, receive_key) = session_keys(&shared, self.id, &challenge)?;
        let mut session = Session {
            id: self.id,
            peer: self.peer,
            observed_local: Some(challenge.observed),
            send_key,
            receive_key,
            next_sequence: 0,
            replay: ReplayWindow::default(),
            born: now,
            activity: now,
            last_inbound: None,
            cookie_epoch: None,
            confirmed: false,
            superseded: None,
            rtt: now.saturating_sub(self.born),
        };
        let confirm = session.control(FrameKind::Confirm, [0; 32], challenge.encode(), now)?;
        self.pending = Some(session);
        Ok(confirm)
    }
    pub fn finish_ready(
        mut self,
        observed: SocketAddr,
        frame: &Frame,
        now: Duration,
    ) -> Result<Session, MoverError> {
        if frame.kind != FrameKind::Ready || frame.token != [0; 32] || !frame.payload.is_empty() {
            return Err(MoverError::InvalidState);
        }
        let mut session = self.pending.take().ok_or(MoverError::Unvalidated)?;
        session.authenticate(observed, frame, now)?;
        Ok(session)
    }
}

pub fn accept_confirm(
    jar: &mut CookieJar,
    local: SocketAddr,
    observed: SocketAddr,
    frame: &Frame,
    wall_secs: u64,
    now: Duration,
) -> Result<(Session, Frame), MoverError> {
    jar.rotate(wall_secs)?;
    if frame.kind != FrameKind::Confirm || frame.token != [0; 32] || frame.sequence != 0 {
        return Err(MoverError::InvalidState);
    }
    let challenge = Challenge::decode(&frame.payload)?;
    verify_cookie(jar, local, observed, &frame.session, &challenge, wall_secs)?;
    let key = jar.epoch_key(challenge.epoch)?;
    let secret = jar.responder_secret(
        key,
        local,
        observed,
        &frame.session,
        &challenge.nonce,
        &challenge.initiator_public,
    );
    let shared =
        secret.agree_ephemeral(&EphemeralPublic::from_bytes(challenge.initiator_public))?;
    let (receive_key, send_key) = session_keys(&shared, frame.session, &challenge)?;
    let mut session = Session {
        id: frame.session,
        peer: observed,
        observed_local: None,
        send_key,
        receive_key,
        next_sequence: 0,
        replay: ReplayWindow::default(),
        born: now,
        activity: now,
        last_inbound: None,
        cookie_epoch: Some(challenge.epoch),
        confirmed: false,
        superseded: None,
        rtt: Duration::ZERO,
    };
    session.authenticate(observed, frame, now)?;
    let ready = session.control(FrameKind::Ready, [0; 32], vec![], now)?;
    Ok((session, ready))
}

#[derive(Debug)]
pub struct ReversePath {
    pub(crate) request: RequestToken,
    pub(crate) origin: Peer,
    pub(crate) carrier: Option<Peer>,
    pub(crate) path: ValidatedPath,
    pub(crate) reverse: ReversePathToken,
}

impl ReversePath {
    pub fn request(&self) -> RequestToken {
        self.request
    }
    pub fn origin(&self) -> Peer {
        self.origin
    }
    pub fn carrier(&self) -> Option<Peer> {
        self.carrier
    }
    pub fn path(&self) -> ValidatedPath {
        self.path
    }
    pub fn token(&self) -> ReversePathToken {
        self.reverse
    }
    pub(crate) fn direct(
        request: RequestToken,
        origin: Peer,
        session: &Session,
        now: Duration,
    ) -> Result<Self, MoverError> {
        if session.peer() != origin.pointer {
            return Err(MoverError::WrongPeer);
        }
        let mut token = [0; 32];
        fill_random(&mut token)?;
        Ok(Self {
            request,
            origin,
            carrier: None,
            path: session.path(now)?,
            reverse: ReversePathToken(token),
        })
    }
}

#[derive(Debug)]
pub struct OriginProbe {
    request: RequestToken,
    origin: Peer,
    carrier: Peer,
    nonce: Digest,
    born: Duration,
    round: u64,
}

impl OriginProbe {
    pub fn begin(
        request: RequestToken,
        origin: Peer,
        carrier: Peer,
        round: u64,
        now: Duration,
    ) -> Result<Self, MoverError> {
        if origin.pointer == carrier.pointer {
            return Err(MoverError::WrongPeer);
        }
        let mut nonce = [0; 32];
        fill_random(&mut nonce)?;
        Ok(Self {
            request,
            origin,
            carrier,
            nonce,
            born: now,
            round,
        })
    }
    pub fn origin(&self) -> Peer {
        self.origin
    }
    pub fn payload(&self) -> Vec<u8> {
        encode_canonical(&Value::Array(vec![
            b(&self.request.id.0),
            b(&self.origin.id),
            b(&self.nonce),
            Value::Uint(self.round),
        ]))
    }
}

pub fn validate_reverse_path(
    probe: OriginProbe,
    session: &Session,
    authenticated: &AuthenticatedFrame,
    now: Duration,
) -> Result<ReversePath, MoverError> {
    let proof = authenticated.frame();
    if authenticated.path() != session.path(now)?
        || proof.kind != FrameKind::OriginProof
        || proof.session != session.id()
        || proof.token != probe.request.id.0
        || proof.payload != probe.payload()
    {
        return Err(MoverError::WrongPeer);
    }
    if now < probe.born || now - probe.born >= Duration::from_secs(COOKIE_EPOCH_SECS) {
        return Err(MoverError::Expired);
    }
    if session.peer() != probe.origin.pointer {
        return Err(MoverError::WrongPeer);
    }
    let mut reverse = [0; 32];
    fill_random(&mut reverse)?;
    Ok(ReversePath {
        request: probe.request,
        origin: probe.origin,
        carrier: Some(probe.carrier),
        path: session.path(now)?,
        reverse: ReversePathToken(reverse),
    })
}

/// No caller-controlled metadata can turn an ACK/carrier into final acceptance.
pub fn classify_delivery(
    metadata: &NetworkMetadata,
    observed: Peer,
    kind: FrameKind,
) -> Result<Option<NetworkOutcome>, MoverError> {
    match kind {
        FrameKind::SelectiveAck | FrameKind::MessageAdmitted => Ok(None),
        FrameKind::IntermediateAccepted => match metadata.path {
            NetworkPath::Carried { carrier } if carrier == observed => {
                Ok(Some(NetworkOutcome::IntermediateAccepted { by: carrier }))
            }
            _ => Err(MoverError::WrongPeer),
        },
        FrameKind::FinalDelivered if observed == metadata.recipient => {
            Ok(Some(NetworkOutcome::FinalDelivered))
        }
        FrameKind::Refused
            if observed == metadata.recipient
                || matches!(metadata.path,NetworkPath::Carried{carrier} if carrier==observed) =>
        {
            Ok(Some(NetworkOutcome::Refused))
        }
        _ => Err(MoverError::WrongPeer),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_rollback_completes_a_fresh_handshake_and_discards_old_state() {
        let local = "127.0.0.1:1701".parse().unwrap();
        let observed = "127.0.0.1:1700".parse().unwrap();
        let now = Duration::ZERO;
        let mut jar = CookieJar::generate().unwrap();
        let complete_handshake = |jar: &mut CookieJar, wall_secs, now| {
            let mut initiator = Initiator::begin(local, now).unwrap();
            let challenge = jar
                .challenge(local, observed, initiator.hello(), wall_secs)
                .expect("a valid Hello must get a challenge even after a wall-clock rollback");
            let confirm = initiator.accept_challenge(local, &challenge, now).unwrap();
            let (responder, ready) =
                accept_confirm(jar, local, observed, &confirm, wall_secs, now).unwrap();
            jar.record_confirm(&responder).unwrap();
            let established = initiator.finish_ready(local, &ready, now).unwrap();
            assert_eq!(established.id(), responder.id());
            confirm
        };

        let earlier = complete_handshake(&mut jar, COOKIE_EPOCH_SECS, now);
        complete_handshake(&mut jar, 2 * COOKIE_EPOCH_SECS, now);
        assert_eq!(jar.accepted.len(), 2);
        assert!(jar.previous.is_some());

        let later = now + Duration::from_secs(1);
        let fresh = complete_handshake(&mut jar, COOKIE_EPOCH_SECS, later);
        assert_eq!(jar.epoch, Some(1));
        assert!(jar.previous.is_none());
        assert_eq!(jar.accepted.len(), 1);
        assert_eq!(jar.accepted.get(&fresh.session), Some(&1));
        assert!(
            accept_confirm(
                &mut jar,
                local,
                observed,
                &earlier,
                COOKIE_EPOCH_SECS,
                later
            )
            .is_err()
        );
    }
}
