use crate::book::{Book, Contact};
use crate::contract::Peer;
use crate::seats::NodeId;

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
            book.contacts()
                .into_iter()
                .find(matches)
                .or_else(|| resolved.filter(matches))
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
}
