//! Sans-I/O policy owners. Only the shared contract is implemented in S0.

pub mod author;
pub mod book;
pub mod census;
pub mod clock;
mod compact;
pub mod contract;
pub mod dial;
pub mod directory;
mod emission;
pub mod events;
pub mod first_contact;
pub mod helper;
pub mod identity;
pub mod inventory_selection;
pub mod kcontrol;
pub mod opening;
pub mod piece_history;
pub mod pull;
mod reach;
mod receive_batch;
pub mod receiver;
pub mod recognition_history;
pub mod recovery;
pub mod registration;
pub mod ring;
pub mod seats;
pub mod stream;
mod stream_scan;
pub mod tenant;
pub mod wake;

#[cfg(test)]
mod receive_allocations;

#[cfg(test)]
mod expiry_work {
    use std::cell::Cell;

    #[derive(Debug, Default, PartialEq, Eq)]
    pub(crate) struct Visits {
        pub held: usize,
        pub outbox: usize,
        pub census: usize,
        pub processing: usize,
        pub receipt: usize,
        pub proof: usize,
        pub tenant: usize,
    }

    thread_local! { static VISITS: Cell<Visits> = Cell::new(Visits::default()); }

    pub(crate) fn visit(counter: impl FnOnce(&mut Visits) -> &mut usize) {
        VISITS.with(|cell| {
            let mut visits = cell.take();
            *counter(&mut visits) += 1;
            cell.set(visits);
        });
    }

    pub(crate) fn take() -> Visits {
        VISITS.with(Cell::take)
    }
}
