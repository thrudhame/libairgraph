//! Validated-session scoped naming. No listing or bare id creates a route.
use crate::contract::{
    GenerationContext, NetworkOutcome, OriginValidation, Peer, RequestToken, WallTime,
};
use crate::seats::NodeId;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequesterSession {
    pub requester: Peer,
    pub session: [u8; 16],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeUpdate {
    Replaced,
    Extended,
    Busy,
    Unvalidated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardRefusal {
    Unvalidated,
    MissingScope,
    Unnamed,
    Loop,
    Busy,
    HopLimit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForwardAdmission {
    pub target: Peer,
    pub forwarded_for: Peer,
    pub hops_left: u8,
}

#[derive(Debug)]
struct Scope {
    born: WallTime,
    last: WallTime,
    named: Vec<Peer>,
}

#[derive(Debug)]
pub struct Helper {
    context: GenerationContext,
    own: Peer,
    cap: usize,
    absolute: Duration,
    idle: Option<Duration>,
    scopes: HashMap<RequesterSession, Scope>,
}

impl Helper {
    pub fn new(
        context: GenerationContext,
        own: Peer,
        cap: usize,
        absolute: Duration,
        idle: Option<Duration>,
    ) -> Self {
        Self {
            context,
            own,
            cap,
            absolute,
            idle,
            scopes: HashMap::new(),
        }
    }
    pub fn context(&self) -> GenerationContext {
        self.context
    }
    pub fn expire(&mut self, now: WallTime) {
        let absolute = self.absolute;
        let idle = self.idle;
        self.scopes.retain(|_, scope| {
            now.0 < scope.born.0.saturating_add(absolute)
                && idle.is_none_or(|idle| now.0 < scope.last.0.saturating_add(idle))
        });
    }
    /// Only FIND_NODE addressed to this carrier can replace the root.
    pub fn observe_find_node(
        &mut self,
        session: RequesterSession,
        validation: OriginValidation,
        about: NodeId,
        named: &[Peer],
        now: WallTime,
    ) -> ScopeUpdate {
        if validation != OriginValidation::ReturnRoutable {
            return ScopeUpdate::Unvalidated;
        }
        self.expire(now);
        let extends = self
            .scopes
            .get(&session)
            .is_some_and(|scope| scope.named.iter().any(|peer| peer.id == about));
        if !extends {
            self.scopes.insert(
                session,
                Scope {
                    born: now,
                    last: now,
                    named: Vec::new(),
                },
            );
        }
        let scope = self.scopes.get_mut(&session).expect("scope inserted");
        scope.last = now;
        let busy = extend_named(scope, named, self.cap);
        if busy {
            ScopeUpdate::Busy
        } else if extends {
            ScopeUpdate::Extended
        } else {
            ScopeUpdate::Replaced
        }
    }
    /// A carried reply extends the existing root, never interprets the inner
    /// target as a new FIND_NODE addressed to this helper.
    pub fn observe_carried_nodes(
        &mut self,
        session: RequesterSession,
        validation: OriginValidation,
        named: &[Peer],
        now: WallTime,
    ) -> ScopeUpdate {
        if validation != OriginValidation::ReturnRoutable {
            return ScopeUpdate::Unvalidated;
        }
        self.expire(now);
        let Some(scope) = self.scopes.get_mut(&session) else {
            return ScopeUpdate::Unvalidated;
        };
        scope.last = now;
        if extend_named(scope, named, self.cap) {
            ScopeUpdate::Busy
        } else {
            ScopeUpdate::Extended
        }
    }
    pub fn retire_failed_pair(&mut self, session: RequesterSession, peer: Peer) {
        if let Some(scope) = self.scopes.get_mut(&session) {
            scope.named.retain(|named| *named != peer);
        }
    }
    pub fn admit_forward(
        &mut self,
        session: RequesterSession,
        validation: OriginValidation,
        to: SocketAddr,
        hops_left: u8,
        budget_available: bool,
        now: WallTime,
    ) -> Result<ForwardAdmission, ForwardRefusal> {
        if validation != OriginValidation::ReturnRoutable {
            return Err(ForwardRefusal::Unvalidated);
        }
        self.expire(now);
        let scope = self
            .scopes
            .get_mut(&session)
            .ok_or(ForwardRefusal::MissingScope)?;
        scope.last = now;
        if to == self.own.pointer || to == session.requester.pointer {
            return Err(ForwardRefusal::Loop);
        }
        let target = scope
            .named
            .iter()
            .find(|peer| peer.pointer == to)
            .copied()
            .ok_or(ForwardRefusal::Unnamed)?;
        if !budget_available {
            return Err(ForwardRefusal::Busy);
        }
        let hops_left = hops_left.checked_sub(1).ok_or(ForwardRefusal::HopLimit)?;
        Ok(ForwardAdmission {
            target,
            forwarded_for: session.requester,
            hops_left,
        })
    }
    pub fn invalidate(&mut self) {
        self.scopes.clear();
    }
    pub fn invalidate_session(&mut self, session: RequesterSession) {
        self.scopes.remove(&session);
    }
}

fn extend_named(scope: &mut Scope, named: &[Peer], cap: usize) -> bool {
    let mut busy = false;
    for peer in named {
        if scope.named.contains(peer) {
            continue;
        }
        if scope.named.len() == cap {
            busy = true;
            continue;
        }
        scope.named.push(*peer);
    }
    busy
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReachAction {
    Resolve(NodeId),
    Dial(Peer),
    Carry {
        namer: Peer,
        target: Peer,
        hops_left: u8,
    },
    AwaitReply,
    Finished,
    Ignore,
}

#[derive(Debug)]
pub struct Resolution {
    pub token: RequestToken,
    target: NodeId,
    peer: Option<Peer>,
    namer: Option<Peer>,
    valid_until: WallTime,
    finished: bool,
}

impl Resolution {
    pub fn new(token: RequestToken, target: NodeId, valid_until: WallTime) -> Self {
        Self {
            token,
            target,
            peer: None,
            namer: None,
            valid_until,
            finished: false,
        }
    }
    pub fn learned(&mut self, peer: Peer, namer: Option<Peer>, now: WallTime) -> ReachAction {
        if peer.id != self.target || now >= self.valid_until || self.finished {
            return ReachAction::Ignore;
        }
        self.peer = Some(peer);
        self.namer = namer;
        ReachAction::Dial(peer)
    }
    pub fn resolve_or_carry(
        &mut self,
        token: RequestToken,
        outcome: NetworkOutcome,
        hops_left: u8,
        now: WallTime,
    ) -> ReachAction {
        if token != self.token || self.finished || now >= self.valid_until {
            return ReachAction::Ignore;
        }
        match outcome {
            NetworkOutcome::RelayHopHandedOff => ReachAction::Ignore,
            NetworkOutcome::DirectUnreachable => {
                let target = self.peer.take();
                match (target, self.namer.take()) {
                    (Some(target), Some(namer)) if hops_left > 0 => ReachAction::Carry {
                        namer,
                        target,
                        hops_left,
                    },
                    _ => ReachAction::Resolve(self.target),
                }
            }
            NetworkOutcome::IntermediateAccepted { .. } | NetworkOutcome::FinalDelivered => {
                ReachAction::AwaitReply
            }
            NetworkOutcome::CarrierRefused { .. } | NetworkOutcome::Refused => {
                self.peer = None;
                self.namer = None;
                ReachAction::Resolve(self.target)
            }
            NetworkOutcome::GaveUp => {
                self.finished = true;
                ReachAction::Finished
            }
        }
    }
    pub fn replied(&mut self, token: RequestToken) -> ReachAction {
        if self.finished || token != self.token {
            ReachAction::Ignore
        } else {
            self.finished = true;
            ReachAction::Finished
        }
    }
}
