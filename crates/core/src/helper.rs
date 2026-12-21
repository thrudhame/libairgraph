//! Validated-session scoped naming. No listing or bare id creates a route.
use crate::book::Contact;
use crate::contract::{
    GenerationContext, NetworkOutcome, OriginValidation, Peer, RequestToken, WallTime,
};
use crate::reach::{RouteEvidence, updated_route};
use crate::seats::NodeId;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequesterSession {
    pub requester: Peer,
    pub session: [u8; 16],
}

/// A new root on the same live key is a different authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ScopeOwner {
    session: RequesterSession,
    root: u64,
}

impl ScopeOwner {
    pub(crate) fn session_id(self) -> [u8; 16] {
        self.session.session
    }

    pub(crate) fn matches_session(self, session: [u8; 16]) -> bool {
        self.session_id() == session
    }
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
    root: u64,
    born: WallTime,
    last: WallTime,
    named: Vec<Peer>,
    named_at: HashMap<Peer, WallTime>,
}

#[derive(Debug)]
pub struct Helper {
    context: GenerationContext,
    own: Peer,
    cap: usize,
    absolute: Duration,
    idle: Option<Duration>,
    scopes: HashMap<RequesterSession, Scope>,
    next_root: u64,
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
            next_root: 0,
        }
    }
    pub fn context(&self) -> GenerationContext {
        self.context
    }
    pub(crate) fn adopt_own_pointer(&mut self, pointer: SocketAddr) {
        self.own.pointer = pointer;
    }
    pub fn expire(&mut self, now: WallTime) {
        self.expire_roots(now);
    }

    pub(crate) fn expire_roots(&mut self, now: WallTime) -> bool {
        let before = self.scopes.len();
        let absolute = self.absolute;
        let idle = self.idle;
        self.scopes.retain(|_, scope| {
            now.0 < scope.born.0.saturating_add(absolute)
                && idle.is_none_or(|idle| now.0 < scope.last.0.saturating_add(idle))
        });
        self.scopes.len() != before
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
            let root = self.next_root;
            self.next_root = root.checked_add(1).expect("scope roots exhausted");
            self.scopes.insert(
                session,
                Scope {
                    root,
                    born: now,
                    last: now,
                    named: Vec::new(),
                    named_at: HashMap::new(),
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

    /// A protected carried result cannot be trimmed: either every pair gets
    /// recorded in this same scope or none of the result is returned.
    pub(crate) fn prepare_carried_nodes(
        &mut self,
        owner: ScopeOwner,
        named: &[Peer],
        now: WallTime,
    ) -> Result<ScopeOffer, Option<ScopeOwner>> {
        self.expire(now);
        if !self.owns(owner) {
            return Err(None);
        }
        self.prepare_offer(owner.session, false, named, now)
    }

    pub(crate) fn prepare_find_node(
        &mut self,
        session: RequesterSession,
        about: NodeId,
        named: &[Peer],
        now: WallTime,
    ) -> Result<ScopeOffer, Option<ScopeOwner>> {
        self.expire(now);
        let replace = !self
            .scopes
            .get(&session)
            .is_some_and(|scope| scope.named.iter().any(|peer| peer.id == about));
        self.prepare_offer(session, replace, named, now)
    }

    fn prepare_offer(
        &self,
        session: RequesterSession,
        replace: bool,
        named: &[Peer],
        now: WallTime,
    ) -> Result<ScopeOffer, Option<ScopeOwner>> {
        let existing = (!replace).then(|| self.scopes.get(&session)).flatten();
        let unique: std::collections::HashSet<_> = named
            .iter()
            .copied()
            .filter(|peer| !existing.is_some_and(|scope| scope.named.contains(peer)))
            .collect();
        let occupied = existing.map_or(0, |scope| scope.named.len());
        let owner = self.scope_owner(session);
        if unique.len() > self.cap.saturating_sub(occupied) {
            return Err(if replace { None } else { owner });
        }
        Ok(ScopeOffer {
            session,
            owner,
            replace,
            named: named.to_vec(),
            now,
        })
    }

    pub(crate) fn settle_offer(&mut self, offer: ScopeOffer) -> bool {
        if !self.can_settle_offer(&offer) {
            return false;
        }
        let replaced = offer.replace && offer.owner.is_some();
        if offer.replace {
            let root = self.next_root;
            self.next_root = root.checked_add(1).expect("scope roots exhausted");
            self.scopes.insert(
                offer.session,
                Scope {
                    root,
                    born: offer.now,
                    last: offer.now,
                    named: Vec::new(),
                    named_at: HashMap::new(),
                },
            );
        }
        if let Some(scope) = self.scopes.get_mut(&offer.session) {
            scope.last = offer.now;
            let busy = extend_named(scope, &offer.named, self.cap);
            debug_assert!(!busy, "multiple concurrent scope proposals for one session");
        }
        replaced
    }

    pub(crate) fn can_settle_offer(&self, offer: &ScopeOffer) -> bool {
        self.scope_owner(offer.session) == offer.owner
            && self
                .prepare_offer(offer.session, offer.replace, &offer.named, offer.now)
                .is_ok()
    }

    pub(crate) fn oldest_incumbent(&self, owner: ScopeOwner) -> Option<Peer> {
        let scope = self
            .scopes
            .get(&owner.session)
            .filter(|scope| scope.root == owner.root)?;
        scope
            .named
            .iter()
            .copied()
            .filter(|peer| {
                peer.pointer != self.own.pointer && peer.pointer != owner.session.requester.pointer
            })
            // Lose the farther peer when age is tied.
            .min_by_key(|peer| {
                (
                    scope.named_at[peer],
                    std::cmp::Reverse(crate::seats::xor_distance(&self.own.id, &peer.id)),
                )
            })
    }

    pub(crate) fn scope_owner(&self, session: RequesterSession) -> Option<ScopeOwner> {
        Some(ScopeOwner {
            session,
            root: self.scopes.get(&session)?.root,
        })
    }

    pub(crate) fn retain_live_sessions(&mut self, live: impl Fn([u8; 16]) -> bool) {
        self.scopes.retain(|session, _| live(session.session));
    }

    pub(crate) fn owns(&self, owner: ScopeOwner) -> bool {
        self.scope_owner(owner.session) == Some(owner)
    }

    fn scope_for(&mut self, owner: ScopeOwner) -> Option<&mut Scope> {
        self.scopes
            .get_mut(&owner.session)
            .filter(|scope| scope.root == owner.root)
    }

    pub(crate) fn retire_failed_owned_pair(&mut self, owner: ScopeOwner, peer: Peer) {
        if let Some(scope) = self.scope_for(owner) {
            scope.named.retain(|named| *named != peer);
            scope.named_at.remove(&peer);
        }
    }
    pub fn retire_failed_pair(&mut self, session: RequesterSession, peer: Peer) {
        if let Some(scope) = self.scopes.get_mut(&session) {
            scope.named.retain(|named| *named != peer);
            scope.named_at.remove(&peer);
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

pub(crate) struct ScopeOffer {
    session: RequesterSession,
    owner: Option<ScopeOwner>,
    replace: bool,
    named: Vec<Peer>,
    now: WallTime,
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
        scope.named_at.insert(*peer, scope.last);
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
    route: Option<Contact>,
    valid_until: WallTime,
    finished: bool,
}

impl Resolution {
    pub fn new(token: RequestToken, target: NodeId, valid_until: WallTime) -> Self {
        Self {
            token,
            target,
            route: None,
            valid_until,
            finished: false,
        }
    }
    pub fn learned(&mut self, peer: Peer, namer: Option<Peer>, now: WallTime) -> ReachAction {
        if peer.id != self.target || now >= self.valid_until || self.finished {
            return ReachAction::Ignore;
        }
        self.route = Some(updated_route(
            self.route,
            RouteEvidence::Replace(Contact {
                peer,
                namer,
                first_hand: false,
            }),
        ));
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
                let route = self.route.take().map(|route| {
                    updated_route(Some(route), RouteEvidence::DirectFailure(route.peer))
                });
                match route {
                    Some(Contact {
                        peer: target,
                        namer: Some(namer),
                        ..
                    }) if hops_left > 0 => ReachAction::Carry {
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
                self.route = None;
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
