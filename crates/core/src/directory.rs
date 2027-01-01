//! Current-only directory and tenant-blind orphan mailbox.
use crate::contract::{OriginValidation, Peer};
use crate::seats::{NodeId, Seat, seat_members, stripe_member, xor_distance};
use crate::tenant::{Shelf, VerifiedBox};
use airgraph_wire::codec::{Value, WireError};
use airgraph_wire::schema::{b, tuple};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[cfg(test)]
thread_local! {
    static REGISTRATION_SHELF_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ListingEntry {
    pub id: NodeId,
    pub write_depth: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    Accepted,
    Duplicate,
    Refused(Vec<NodeId>),
    WrongEdition,
    Unvalidated,
    Capacity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    pub entries: Vec<ListingEntry>,
    pub holder: Option<NodeId>,
}

#[derive(Debug)]
pub struct Directory {
    epoch: u64,
    own: Peer,
    seat_count: usize,
    registration_limit: usize,
    registration_count: usize,
    deposit_budget: usize,
    used: usize,
    listings: BTreeMap<Shelf, BTreeSet<ListingEntry>>,
    mailbox: Arc<Mailbox>,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct Mailbox {
    deposits: BTreeMap<NodeId, VerifiedBox>,
    references: BTreeMap<Shelf, BTreeSet<NodeId>>,
}

pub fn nearer_classes(own: Peer, shelf: Shelf, book: &[Peer], seats: usize) -> Vec<NodeId> {
    let own_distance = xor_distance(&own.id, &shelf.key());
    seat_members(&shelf.key(), book, seats)
        .into_iter()
        .filter(|seat| xor_distance(&seat.members[0].id, &shelf.key()) < own_distance)
        .map(|seat| seat.members[0].id)
        .collect()
}

impl Mailbox {
    fn remove_reference(&mut self, shelf: Shelf, id: NodeId, body: [u8; 32]) -> Option<usize> {
        if self.deposits.get(&id)?.body_hash() != body
            || !self.references.get_mut(&shelf)?.remove(&id)
        {
            return None;
        }
        if self.references[&shelf].is_empty() {
            self.references.remove(&shelf);
        }
        let bytes = if self.references.values().any(|ids| ids.contains(&id)) {
            0
        } else {
            self.deposits
                .remove(&id)
                .expect("referenced deposit")
                .byte_len()
        };
        Some(bytes)
    }

    pub(crate) fn retire_reference(&mut self, shelf: Shelf, id: NodeId, body: [u8; 32]) -> bool {
        self.remove_reference(shelf, id, body).is_some()
    }

    pub(crate) fn holdings(&self) -> impl Iterator<Item = (Shelf, &VerifiedBox)> {
        self.references.iter().flat_map(move |(&shelf, ids)| {
            ids.iter()
                .filter_map(move |id| self.deposits.get(id).map(|boxed| (shelf, boxed)))
        })
    }

    pub(crate) fn deposited_members(&self, shelf: Shelf) -> impl Iterator<Item = &VerifiedBox> {
        self.references
            .get(&shelf)
            .into_iter()
            .flatten()
            .filter_map(|id| self.deposits.get(id))
    }
    pub(crate) fn deposited_member(&self, shelf: Shelf, id: &NodeId) -> Option<&VerifiedBox> {
        if !self.references.get(&shelf)?.contains(id) {
            return None;
        }
        self.deposits.get(id)
    }
}

impl Directory {
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn snapshot(&self) -> Value {
        self.snapshot_mode(true)
    }
    pub(crate) fn catalogless_snapshot(&self) -> Value {
        self.snapshot_mode(false)
    }
    fn snapshot_mode(&self, inline: bool) -> Value {
        Value::Array(vec![
            Value::Uint(self.epoch),
            b(&self.own.id),
            airgraph_wire::schema::pointer_value(self.own.pointer),
            Value::Array(
                self.listings
                    .iter()
                    .map(|(shelf, entries)| {
                        Value::Array(vec![
                            shelf.value(),
                            Value::Array(
                                entries
                                    .iter()
                                    .map(|entry| {
                                        Value::Array(vec![
                                            b(&entry.id),
                                            Value::Uint(u64::from(entry.write_depth)),
                                        ])
                                    })
                                    .collect(),
                            ),
                        ])
                    })
                    .collect(),
            ),
            Value::Array(
                self.mailbox
                    .deposits
                    .iter()
                    .filter(|_| inline)
                    .map(|(id, boxed)| {
                        if boxed.is_archived() {
                            Value::Array(vec![
                                b(id),
                                b(&boxed.body_hash()),
                                boxed.placement().value(),
                                Value::Uint(boxed.byte_len() as u64),
                            ])
                        } else {
                            Value::Array(vec![b(id), b(boxed.bytes())])
                        }
                    })
                    .collect(),
            ),
            Value::Array(
                self.mailbox
                    .references
                    .iter()
                    .filter(|_| inline)
                    .map(|(shelf, ids)| {
                        Value::Array(vec![
                            shelf.value(),
                            Value::Array(ids.iter().map(|id| b(id)).collect()),
                        ])
                    })
                    .collect(),
            ),
        ])
    }
    pub fn restore(
        value: &Value,
        seat_count: usize,
        registration_limit: usize,
        deposit_budget: usize,
    ) -> Result<Self, WireError> {
        let fields = tuple(value, 6)?;
        let own = Peer {
            id: fields[1].fixed()?,
            pointer: airgraph_wire::schema::parse_pointer(&fields[2])?,
        };
        let mut directory = Self::new(
            fields[0].uint()?,
            own,
            seat_count,
            registration_limit,
            deposit_budget,
        );
        for listing in fields[3].array()? {
            let pair = tuple(listing, 2)?;
            let shelf = Shelf::from_value(&pair[0])?;
            let mut entries = BTreeSet::new();
            for entry in pair[1].array()? {
                let entry = tuple(entry, 2)?;
                let write_depth = u16::try_from(entry[1].uint()?)
                    .map_err(|_| WireError::Schema("write depth"))?;
                if write_depth < shelf.depth() || write_depth > 256 {
                    return Err(WireError::Schema("write depth"));
                }
                entries.insert(ListingEntry {
                    id: entry[0].fixed()?,
                    write_depth,
                });
            }
            directory.listings.insert(shelf, entries);
        }
        // Count only the final sets: later rows for a shelf replace earlier sets.
        directory.registration_count = directory.count_registrations();
        for deposit in fields[4].array()? {
            let pair = deposit.array()?;
            if !matches!(pair.len(), 2 | 4) {
                return Err(WireError::Schema("deposit record"));
            }
            let id = pair[0].fixed()?;
            let boxed = if pair.len() == 4 {
                VerifiedBox::archive_reference(
                    id,
                    Shelf::from_value(&pair[2])?,
                    pair[1].fixed()?,
                    usize::try_from(pair[3].uint()?).map_err(|_| WireError::ResourceLimit)?,
                )
            } else {
                let bytes = pair[1].bytes()?.to_vec();
                let frame = airgraph_wire::schema::BoxFrame::decode(&bytes)?;
                VerifiedBox::verify(bytes, Shelf::from_placement(frame.placement))
                    .map_err(|_| WireError::Schema("deposit verification"))?
            };
            if boxed.id() != id || directory.mailbox.deposits.contains_key(&id) {
                return Err(WireError::Schema("deposit id"));
            }
            directory.used = directory
                .used
                .checked_add(boxed.byte_len())
                .ok_or(WireError::ResourceLimit)?;
            Arc::make_mut(&mut directory.mailbox)
                .deposits
                .insert(id, boxed);
        }
        for reference in fields[5].array()? {
            let pair = tuple(reference, 2)?;
            let shelf = Shelf::from_value(&pair[0])?;
            let mut ids = BTreeSet::new();
            for id in pair[1].array()? {
                let id = id.fixed()?;
                let boxed = directory
                    .mailbox
                    .deposits
                    .get(&id)
                    .ok_or(WireError::Schema("missing deposit"))?;
                if !shelf.covers(boxed.placement()) {
                    return Err(WireError::Schema("deposit prefix"));
                }
                ids.insert(id);
            }
            Arc::make_mut(&mut directory.mailbox)
                .references
                .insert(shelf, ids);
        }
        Ok(directory)
    }
    pub fn new(
        epoch: u64,
        own: Peer,
        seat_count: usize,
        registration_limit: usize,
        deposit_budget: usize,
    ) -> Self {
        Self {
            epoch,
            own,
            seat_count,
            registration_limit,
            registration_count: 0,
            deposit_budget,
            used: 0,
            listings: BTreeMap::new(),
            mailbox: Arc::default(),
        }
    }
    fn proximity(&self, shelf: Shelf, book: &[Peer]) -> Option<Admission> {
        let closer = nearer_classes(self.own, shelf, book, self.seat_count);
        (closer.len() >= self.seat_count).then_some(Admission::Refused(closer))
    }
    /// sender is the mover-bound ORIGINAL requester, never a REGISTER body id.
    pub fn register_validated_sender(
        &mut self,
        shelf: Shelf,
        epoch: u64,
        sender: Peer,
        validation: OriginValidation,
        write_depth: u16,
        book: &[Peer],
    ) -> Admission {
        if epoch != self.epoch {
            return Admission::WrongEdition;
        }
        if validation != OriginValidation::ReturnRoutable {
            return Admission::Unvalidated;
        }
        if write_depth < shelf.depth() || write_depth > 256 {
            return Admission::Unvalidated;
        }
        if let Some(refusal) = self.proximity(shelf, book) {
            return refusal;
        }
        let entry = ListingEntry {
            id: sender.id,
            write_depth,
        };
        if self
            .listings
            .get(&shelf)
            .is_some_and(|entries| entries.contains(&entry))
        {
            return Admission::Duplicate;
        }
        if self.registration_count >= self.registration_limit {
            return Admission::Capacity;
        }
        if self.listings.entry(shelf).or_default().insert(entry) {
            self.registration_count += 1;
        }
        Admission::Accepted
    }
    fn count_registrations(&self) -> usize {
        self.listings
            .values()
            .map(|entries| {
                #[cfg(test)]
                REGISTRATION_SHELF_VISITS.with(|visits| visits.set(visits.get() + 1));
                entries.len()
            })
            .sum()
    }
    pub fn admit_deposit(
        &mut self,
        shelf: Shelf,
        epoch: u64,
        box_bytes: VerifiedBox,
        book: &[Peer],
    ) -> Admission {
        if epoch != self.epoch {
            return Admission::WrongEdition;
        }
        if let Some(refusal) = self.proximity(shelf, book) {
            return refusal;
        }
        if !shelf.covers(box_bytes.placement()) {
            return Admission::Unvalidated;
        }
        let id = box_bytes.id();
        let duplicate = self.mailbox.deposits.contains_key(&id);
        if !duplicate && box_bytes.byte_len() > self.deposit_budget.saturating_sub(self.used) {
            return Admission::Capacity;
        }
        let new_reference = Arc::make_mut(&mut self.mailbox)
            .references
            .entry(shelf)
            .or_default()
            .insert(id);
        // One paid blob may back several admitted prefixes. A new reference
        // still needs durable publication even when the bytes are already held.
        if duplicate {
            return if new_reference {
                Admission::Accepted
            } else {
                Admission::Duplicate
            };
        }
        self.used += box_bytes.byte_len();
        Arc::make_mut(&mut self.mailbox)
            .deposits
            .insert(id, box_bytes);
        Admission::Accepted
    }
    pub fn index(&self, shelf: Shelf, epoch: u64) -> Option<Listing> {
        if epoch != self.epoch {
            return None;
        }
        Some(Listing {
            entries: self
                .listings
                .get(&shelf)
                .map(|entries| entries.iter().copied().collect())
                .unwrap_or_default(),
            holder: self
                .mailbox
                .references
                .get(&shelf)
                .filter(|ids| !ids.is_empty())
                .map(|_| self.own.id),
        })
    }
    pub(crate) fn index_reply_bytes(&self, shelf: Shelf, epoch: u64) -> usize {
        let holder = self.epoch == epoch
            && self
                .mailbox
                .references
                .get(&shelf)
                .is_some_and(|ids| !ids.is_empty());
        let entries = self.listings.get(&shelf).filter(|_| self.epoch == epoch);
        match entries {
            Some(entries) => airgraph_wire::schema::Response::listing_bytes(
                entries.iter().map(|entry| entry.write_depth),
                holder,
            ),
            None => airgraph_wire::schema::Response::listing_bytes(std::iter::empty(), holder),
        }
    }
    pub(crate) fn retire_deposit(
        &mut self,
        shelf: Shelf,
        epoch: u64,
        id: NodeId,
        body: [u8; 32],
    ) -> bool {
        if self.epoch != epoch {
            return false;
        }
        let Some(released) = Arc::make_mut(&mut self.mailbox).remove_reference(shelf, id, body)
        else {
            return false;
        };
        self.used -= released;
        true
    }

    pub fn held_deposits(&self, shelf: Shelf) -> Vec<&VerifiedBox> {
        self.mailbox.deposited_members(shelf).collect()
    }
    pub(crate) fn mailbox(&self) -> &Arc<Mailbox> {
        &self.mailbox
    }
    pub fn used(&self) -> usize {
        self.used
    }
    pub fn turn(&mut self, epoch: u64) {
        self.turn_with_references(epoch, |_, _| {});
    }

    pub(crate) fn turn_with_references(
        &mut self,
        epoch: u64,
        mut removed: impl FnMut(Shelf, NodeId),
    ) {
        if epoch != self.epoch {
            self.epoch = epoch;
            self.listings.clear();
            self.registration_count = 0;
            for (&shelf, ids) in &self.mailbox.references {
                for &id in ids {
                    removed(shelf, id);
                }
            }
            self.mailbox = Arc::default();
            self.used = 0;
        }
    }
    pub fn replace_identity(&mut self, own: Peer) {
        self.own = own;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyCheck {
    pub shelf: Shelf,
    pub member: Peer,
    pub blob_id: NodeId,
}

/// Plan a single GET/digest check per selected member. Only an actual admission
/// starts this pass; duplicate receipt does not restart it. Caller deposits the
/// SAME paid bytes only after `finish_copy_check` says absent.
pub fn plan_ancestor_copies(
    original_depositor: NodeId,
    placement: Shelf,
    minimum: u16,
    blob_id: NodeId,
    discover: impl Fn(Shelf) -> Vec<Seat>,
) -> Vec<CopyCheck> {
    placement
        .ancestors(minimum)
        .into_iter()
        .skip(1)
        .flat_map(|shelf| {
            discover(shelf).into_iter().filter_map(move |seat| {
                stripe_member(&seat, &original_depositor).map(|member| CopyCheck {
                    shelf,
                    member,
                    blob_id,
                })
            })
        })
        .collect()
}

pub fn finish_copy_check(check: &CopyCheck, held_ids: &[NodeId]) -> bool {
    !held_ids.contains(&check.blob_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn peer() -> Peer {
        Peer {
            id: [8; 32],
            pointer: "192.0.2.1:1700".parse().unwrap(),
        }
    }

    fn shelf(number: u16) -> Shelf {
        let mut key = [0; 32];
        key[..2].copy_from_slice(&number.to_be_bytes());
        Shelf::new(16, key).unwrap()
    }

    fn register(directory: &mut Directory, shelf: Shelf, depth: u16) -> Admission {
        directory.register_validated_sender(
            shelf,
            directory.epoch(),
            peer(),
            OriginValidation::ReturnRoutable,
            depth,
            &[],
        )
    }

    #[test]
    fn p3_directory_count_register_visits_no_other_shelves_for_quota() {
        let visits = [0_u16, 1, 32, 256].map(|existing| {
            let mut directory = Directory::new(1, peer(), 16, 257, 0);
            for number in 0..existing {
                assert_eq!(
                    register(&mut directory, shelf(number), 16),
                    Admission::Accepted
                );
            }
            REGISTRATION_SHELF_VISITS.set(0);
            let target = shelf(existing);
            assert_eq!(register(&mut directory, target, 16), Admission::Accepted);
            assert_eq!(
                directory.index(target, 1).unwrap().entries,
                [ListingEntry {
                    id: peer().id,
                    write_depth: 16
                }]
            );
            REGISTRATION_SHELF_VISITS.get()
        });
        println!("quota shelf visits with 0/1/32/256 existing shelves: {visits:?}");
        assert_eq!(visits, [0, 0, 0, 0]);
    }

    #[test]
    fn p3_directory_count_quota_and_deposits_survive_reopen_until_epoch_turn() {
        let first = shelf(0);
        let second = shelf(1);
        let other = shelf(2);
        let mut directory = Directory::new(1, peer(), 16, 3, 1);
        assert_eq!(register(&mut directory, first, 16), Admission::Accepted);
        assert_eq!(register(&mut directory, first, 17), Admission::Accepted);
        assert_eq!(register(&mut directory, second, 16), Admission::Accepted);
        assert_eq!(register(&mut directory, first, 16), Admission::Duplicate);
        assert_eq!(register(&mut directory, other, 16), Admission::Capacity);
        assert!(directory.index(other, 1).unwrap().entries.is_empty());

        let boxed = VerifiedBox::archive_reference([1; 32], first, [2; 32], 1);
        assert_eq!(
            directory.admit_deposit(first, 1, boxed.clone(), &[]),
            Admission::Accepted
        );
        let snapshot = directory.snapshot();
        let mut directory = Directory::restore(&snapshot, 16, 3, 1).unwrap();
        assert_eq!(directory.snapshot(), snapshot);
        let replacement = Peer {
            id: [9; 32],
            ..peer()
        };
        directory.replace_identity(replacement);
        directory.turn(1);
        assert_eq!(register(&mut directory, first, 16), Admission::Duplicate);
        assert_eq!(register(&mut directory, second, 17), Admission::Capacity);
        assert_eq!(
            directory.index(first, 1).unwrap(),
            Listing {
                entries: [16, 17]
                    .map(|write_depth| ListingEntry {
                        id: peer().id,
                        write_depth
                    })
                    .to_vec(),
                holder: Some(replacement.id),
            }
        );
        assert_eq!(directory.used(), 1);
        assert_eq!(directory.held_deposits(first), [&boxed]);
        assert_eq!(
            directory.admit_deposit(first, 1, boxed, &[]),
            Admission::Duplicate
        );
        assert_eq!(
            directory.admit_deposit(first, 1, VerifiedBox::inline([3; 32], first, vec![7]), &[]),
            Admission::Capacity
        );

        directory.turn(2);
        assert_eq!(directory.used(), 0);
        assert!(directory.index(first, 1).is_none());
        assert_eq!(
            directory.index(first, 2).unwrap(),
            Listing {
                entries: vec![],
                holder: None
            }
        );
        assert_eq!(register(&mut directory, first, 16), Admission::Accepted);
        assert_eq!(register(&mut directory, second, 16), Admission::Accepted);
        assert_eq!(register(&mut directory, other, 16), Admission::Accepted);
        assert_eq!(register(&mut directory, other, 17), Admission::Capacity);
    }

    #[test]
    fn p3_directory_count_restore_uses_final_sets_even_above_the_limit() {
        let first = shelf(0);
        let second = shelf(1);
        let other = shelf(2);
        let row = |shelf: Shelf, depths: &[u16]| {
            Value::Array(vec![
                shelf.value(),
                Value::Array(
                    depths
                        .iter()
                        .map(|&depth| {
                            Value::Array(vec![b(&peer().id), Value::Uint(u64::from(depth))])
                        })
                        .collect(),
                ),
            ])
        };
        let Value::Array(mut fields) = Directory::new(1, peer(), 16, 4, 0).snapshot() else {
            unreachable!("directory snapshot is an array");
        };
        fields[3] = Value::Array(vec![
            row(first, &[16, 17, 20]),
            row(second, &[16]),
            row(first, &[17, 17, 18]),
        ]);
        let snapshot = Value::Array(fields);
        let mut directory = Directory::restore(&snapshot, 16, 4, 0).unwrap();
        assert_eq!(
            directory.index(first, 1).unwrap().entries,
            [17, 18].map(|write_depth| ListingEntry {
                id: peer().id,
                write_depth
            })
        );
        assert_eq!(register(&mut directory, other, 16), Admission::Accepted);
        assert_eq!(register(&mut directory, other, 17), Admission::Capacity);

        let mut over_limit = Directory::restore(&snapshot, 16, 2, 0).unwrap();
        assert_eq!(register(&mut over_limit, first, 17), Admission::Duplicate);
        assert_eq!(register(&mut over_limit, first, 16), Admission::Capacity);
        assert_eq!(register(&mut over_limit, other, 16), Admission::Capacity);
        over_limit.turn(2);
        assert_eq!(register(&mut over_limit, first, 16), Admission::Accepted);
    }

    #[test]
    fn tenant_blind_capacity_is_door_only_and_editions_are_current_only() {
        let shelf = Shelf::new(4, [0; 32]).unwrap();
        let mut directory = Directory::new(1, peer(), 16, 32, 1);
        let boxed = VerifiedBox::inline([1; 32], shelf, vec![7]);
        assert_eq!(
            directory.admit_deposit(shelf, 0, boxed.clone(), &[]),
            Admission::WrongEdition
        );
        assert_eq!(
            directory.admit_deposit(shelf, 1, boxed.clone(), &[]),
            Admission::Accepted
        );
        assert_eq!(
            directory.register_validated_sender(
                shelf,
                1,
                peer(),
                OriginValidation::Unvalidated,
                5,
                &[]
            ),
            Admission::Unvalidated
        );
        assert_eq!(
            directory.register_validated_sender(
                shelf,
                1,
                peer(),
                OriginValidation::ReturnRoutable,
                5,
                &[]
            ),
            Admission::Accepted
        );
        assert_eq!(
            directory.admit_deposit(shelf, 1, VerifiedBox::inline([2; 32], shelf, vec![7]), &[]),
            Admission::Capacity
        );
        assert_eq!(
            directory.admit_deposit(shelf, 1, boxed, &[]),
            Admission::Duplicate
        );
        assert_eq!(directory.used(), 1);
        assert_eq!(directory.index(shelf, 1).unwrap().holder, Some(peer().id));
        let mut replacement = peer();
        replacement.id = [9; 32];
        directory.replace_identity(replacement);
        assert_eq!(
            directory.index(shelf, 1).unwrap().holder,
            Some(replacement.id)
        );
        directory.turn(2);
        assert_eq!(directory.used(), 0);
        assert!(directory.index(shelf, 1).is_none());
        assert!(directory.index(shelf, 2).unwrap().entries.is_empty());
    }
}
