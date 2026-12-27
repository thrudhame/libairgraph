use crate::book::{Book, Contact};
use crate::contract::{NetworkPath, Peer};
use crate::seats::NodeId;

/// Evidence about one exact endpoint. A replacement is the only update that
/// can move an existing owner to another pointer.
#[derive(Clone, Copy)]
pub(crate) enum RouteEvidence {
    Exchange(Peer, NetworkPath),
    Named(Peer, Peer),
    DirectFailure(Peer),
    Replace(Contact),
}

pub(crate) fn updated_route(current: Option<Contact>, evidence: RouteEvidence) -> Contact {
    let peer = match evidence {
        RouteEvidence::Exchange(peer, _)
        | RouteEvidence::Named(peer, _)
        | RouteEvidence::DirectFailure(peer) => peer,
        RouteEvidence::Replace(route) => return route,
    };
    let route = current.unwrap_or(Contact {
        peer,
        namer: None,
        first_hand: false,
    });
    if route.peer != peer {
        return route;
    }
    match evidence {
        RouteEvidence::Exchange(_, NetworkPath::Direct) => Contact {
            namer: None,
            first_hand: true,
            ..route
        },
        RouteEvidence::Exchange(_, NetworkPath::Carried { carrier }) => Contact {
            namer: Some(carrier),
            first_hand: false,
            ..route
        },
        RouteEvidence::Named(_, namer) if !route.first_hand && route.namer.is_none() => Contact {
            namer: Some(namer),
            ..route
        },
        _ => route,
    }
}

/// The peer and the independent node that named this exact pointer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Route {
    pub(crate) peer: Peer,
    pub(crate) namer: Option<Peer>,
    pub(crate) carrier: Option<Peer>,
}

impl Route {
    pub(crate) fn direct(peer: Peer) -> Self {
        Self {
            peer,
            namer: None,
            carrier: None,
        }
    }

    pub(crate) fn from_contact(contact: Contact, own: Peer) -> Self {
        Self {
            namer: contact.independent_namer(own),
            ..Self::direct(contact.peer)
        }
    }

    pub(crate) fn contact(self) -> Contact {
        Contact {
            peer: self.peer,
            namer: self.namer,
            first_hand: false,
        }
    }
}

/// A point lookup may have found a contact the old-wins book could not file.
/// Walks can also supply their own exact candidate and scoped provenance.
pub(crate) fn route_for(
    book: &Book,
    resolved: Option<Contact>,
    own: Peer,
    target: NodeId,
    exact: Option<Route>,
) -> Option<Route> {
    if target == own.id {
        return Some(Route::direct(own));
    }
    let matches = |contact: &Contact| {
        contact.peer.id == target && exact.is_none_or(|route| contact.peer == route.peer)
    };
    exact
        .filter(|route| route.namer.is_some())
        .or_else(|| {
            resolved
                .filter(matches)
                .or_else(|| book.contacts().into_iter().find(matches))
                .map(|contact| Route::from_contact(contact, own))
        })
        .or(exact)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Next {
    Carry(Peer),
    Resolve,
}

pub(crate) fn after_direct_failure(route: Route) -> Next {
    route.namer.map_or(Next::Resolve, Next::Carry)
}

/// A carrier failure is evidence about that hop, not the final target's
/// direct path. Keep earlier direct-target failures independently.
pub(crate) fn failed_path_peer(target: Peer, carrier: Option<Peer>) -> Peer {
    carrier.unwrap_or(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::AddressFamily;

    fn peer(id: u8) -> Peer {
        Peer {
            id: [id; 32],
            pointer: ([192, 0, 2, id], 1700).into(),
        }
    }

    #[test]
    fn routes_keep_the_namer_of_the_exact_contact() {
        let [own, learned, heard_from, direct] = [1, 2, 3, 4].map(peer);
        let mut book = Book::new(own.id, AddressFamily::Ipv4, 4);
        let named = Contact {
            peer: learned,
            namer: Some(heard_from),
            first_hand: false,
        };
        assert_eq!(
            route_for(&book, Some(named), own, learned.id, None),
            Some(Route {
                peer: learned,
                namer: Some(heard_from),
                ..Route::direct(learned)
            })
        );
        book.observe_contact(named);
        book.observe_contact(Contact {
            peer: direct,
            namer: None,
            first_hand: true,
        });
        assert_eq!(
            route_for(&book, None, own, learned.id, None),
            Some(Route {
                peer: learned,
                namer: Some(heard_from),
                ..Route::direct(learned)
            })
        );
        assert_eq!(
            route_for(&book, None, own, direct.id, None),
            Some(Route::direct(direct))
        );
        let alternate = Route::direct(Peer {
            pointer: peer(5).pointer,
            ..learned
        });
        assert_eq!(
            route_for(&book, None, own, learned.id, Some(alternate)),
            Some(alternate)
        );
    }

    #[test]
    fn direct_failure_carries_only_with_a_namer() {
        let target = peer(2);
        let namer = peer(3);
        assert_eq!(after_direct_failure(Route::direct(target)), Next::Resolve);
        assert_eq!(
            after_direct_failure(Route {
                peer: target,
                namer: Some(namer),
                ..Route::direct(target)
            }),
            Next::Carry(namer)
        );
    }

    #[test]
    fn failed_path_exclusions_distinguish_direct_target_and_carrier() {
        let target = peer(2);
        let carrier = peer(3);
        assert_eq!(failed_path_peer(target, None), target);
        assert_eq!(failed_path_peer(target, Some(carrier)), carrier);
        let mut excluded = std::collections::HashSet::new();
        excluded.insert(failed_path_peer(target, Some(carrier)));
        assert!(!excluded.contains(&target));
        excluded.insert(failed_path_peer(target, None));
        excluded.insert(failed_path_peer(target, Some(carrier)));
        assert_eq!(excluded, std::collections::HashSet::from([target, carrier]));
    }

    #[test]
    fn a2_route_evidence_is_exact_and_replaces_the_whole_pair() {
        let [first, helper, next_helper] = [2, 3, 4].map(peer);
        let next = Peer {
            pointer: peer(5).pointer,
            ..first
        };
        let named = updated_route(None, RouteEvidence::Named(first, helper));
        assert_eq!(
            named,
            Contact {
                peer: first,
                namer: Some(helper),
                first_hand: false
            }
        );
        assert_eq!(
            updated_route(Some(named), RouteEvidence::DirectFailure(first)),
            named
        );
        assert_eq!(
            updated_route(
                Some(named),
                RouteEvidence::Exchange(next, NetworkPath::Direct)
            ),
            named,
            "evidence about a different pointer cannot update the saved route"
        );
        let replacement = updated_route(None, RouteEvidence::Named(next, next_helper));
        assert_eq!(
            updated_route(Some(named), RouteEvidence::Replace(replacement)),
            replacement
        );
        let first_hand = updated_route(
            Some(replacement),
            RouteEvidence::Exchange(next, NetworkPath::Direct),
        );
        assert_eq!(
            first_hand,
            Contact {
                peer: next,
                namer: None,
                first_hand: true
            }
        );
        let carried = updated_route(
            Some(first_hand),
            RouteEvidence::Exchange(
                next,
                NetworkPath::Carried {
                    carrier: next_helper,
                },
            ),
        );
        assert_eq!(carried, replacement);
        assert_eq!(
            updated_route(
                Some(carried),
                RouteEvidence::Exchange(next, NetworkPath::Direct)
            ),
            first_hand
        );
    }
}
