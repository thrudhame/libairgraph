//! Continuous seating. Classes constrain seats, never routing-book admission.

use crate::contract::Peer;
use std::collections::BTreeMap;
use std::net::IpAddr;

pub type NodeId = [u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AddressClass {
    Ipv4([u8; 4]),
    Ipv6([u8; 6]),
}

pub fn xor_distance(left: &NodeId, right: &NodeId) -> NodeId {
    std::array::from_fn(|index| left[index] ^ right[index])
}

/// Exactly the SPEC exclusions; deployment-specific NAT64 is not excluded.
pub fn class_of(address: IpAddr) -> Option<AddressClass> {
    match address {
        IpAddr::V4(address) => {
            let mut bytes = address.octets();
            bytes[3] &= 0xc0;
            Some(AddressClass::Ipv4(bytes))
        }
        IpAddr::V6(address) => {
            let bytes = address.octets();
            if (bytes[..10] == [0; 10] && bytes[10..12] == [0xff, 0xff])
                || bytes[..2] == [0x20, 0x02]
                || bytes[..12] == [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0]
            {
                return None;
            }
            Some(AddressClass::Ipv6(
                bytes[..6].try_into().expect("six-byte prefix"),
            ))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seat {
    pub class: AddressClass,
    pub members: Vec<Peer>,
}

/// Explicit arithmetic count before C02; runtime callers use wire::v0.
/// No member cap, advertised floor, or cluster replication assumption.
pub fn seat_members(target: &NodeId, contacts: &[Peer], seat_count: usize) -> Vec<Seat> {
    let mut classes: BTreeMap<AddressClass, Vec<Peer>> = BTreeMap::new();
    for peer in contacts {
        if let Some(class) = class_of(peer.pointer.ip()) {
            let members = classes.entry(class).or_default();
            if !members.iter().any(|member| member.id == peer.id) {
                members.push(*peer);
            }
        }
    }
    let mut seats: Vec<_> = classes
        .into_iter()
        .map(|(class, mut members)| {
            members.sort_by_key(|peer| xor_distance(&peer.id, target));
            Seat { class, members }
        })
        .collect();
    seats.sort_by_key(|seat| xor_distance(&seat.members[0].id, target));
    seats.truncate(seat_count);
    seats
}

pub fn stripe_member(seat: &Seat, writer: &NodeId) -> Option<Peer> {
    seat.members
        .iter()
        .min_by_key(|peer| xor_distance(&peer.id, writer))
        .copied()
}

pub fn padded_prefix(key: &NodeId, depth: u16) -> Option<NodeId> {
    if depth > 256 {
        return None;
    }
    let mut result = *key;
    let whole = usize::from(depth / 8);
    let remainder = depth % 8;
    if remainder != 0 {
        result[whole] &= 0xff << (8 - remainder);
    }
    let start = whole + usize::from(remainder != 0);
    result[start..].fill(0);
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn masks_and_only_three_ipv6_exclusions() {
        assert_eq!(
            class_of("192.0.2.127".parse().unwrap()),
            Some(AddressClass::Ipv4([192, 0, 2, 64]))
        );
        for ip in ["::ffff:192.0.2.1", "2002:c000:201::", "64:ff9b::c000:201"] {
            assert_eq!(class_of(ip.parse().unwrap()), None);
        }
        assert!(class_of("64:ff9b:1::1".parse().unwrap()).is_some());
        assert_eq!(padded_prefix(&[255; 32], 9).unwrap()[..3], [255, 128, 0]);
        assert_eq!(xor_distance(&[1; 32], &[3; 32]), [2; 32]);
    }
}
