//! Explicit calendar arithmetic. No clock reads or elapsed-time persistence.
use crate::contract::WallTime;
use std::ops::RangeInclusive;
use std::time::Duration;

pub(crate) const TENANT_TTL: Duration =
    Duration::from_secs(2 * airgraph_wire::v0::NETWORK_EPOCH_HOURS * 3600);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FamilyClock {
    hours: u64,
}

impl FamilyClock {
    pub fn new(hours: u64, minimum: u64, maximum: u64) -> Option<Self> {
        (hours.is_power_of_two()
            && hours >= minimum
            && hours <= maximum
            && hours.checked_mul(3600).is_some())
        .then_some(Self { hours })
    }
    pub fn hours(self) -> u64 {
        self.hours
    }
    pub fn epoch(self, wall: WallTime) -> u64 {
        wall.0.as_secs() / (self.hours * 3600)
    }
    pub fn boundary(self, epoch: u64) -> Option<WallTime> {
        epoch
            .checked_mul(self.hours)?
            .checked_mul(3600)
            .map(|seconds| WallTime(Duration::from_secs(seconds)))
    }
    pub fn held_epochs(self, wall: WallTime) -> Vec<u64> {
        let current = self.epoch(wall);
        let mut epochs = vec![current];
        if let Some(previous) = current.checked_sub(1) {
            epochs.push(previous);
        }
        epochs
    }

    /// The M1 published channel can recover older family shelves whose last
    /// possible placement is still within the carriage window. The ordinary
    /// current/previous pair is always included, even for long families.
    pub(crate) fn recovery_epochs(self, wall: WallTime) -> RangeInclusive<u64> {
        let current = self.epoch(wall);
        let at_cutoff = self.epoch(WallTime(wall.0.saturating_sub(TENANT_TTL)));
        at_cutoff.min(current.saturating_sub(1))..=current
    }
}

pub fn receipt_expired(received: WallTime, ttl: Duration, now: WallTime) -> bool {
    now.0 >= received.0.saturating_add(ttl)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn family_ladder_and_receipt_deadline() {
        assert!(FamilyClock::new(3, 2, 8192).is_none());
        let clock = FamilyClock::new(2, 2, 8192).unwrap();
        assert_eq!(clock.epoch(WallTime(Duration::from_secs(7200))), 1);
        assert_eq!(clock.held_epochs(WallTime(Duration::ZERO)), vec![0]);
        assert_eq!(
            clock.boundary(2),
            Some(WallTime(Duration::from_secs(14400)))
        );
        assert!(receipt_expired(
            WallTime(Duration::ZERO),
            Duration::from_secs(5),
            WallTime(Duration::from_secs(5))
        ));
    }

    #[test]
    fn recovery_window_keeps_partial_epochs_and_the_live_pair() {
        let clock = FamilyClock::new(2, 2, 8192).unwrap();
        let at = |seconds| WallTime(Duration::from_secs(seconds));
        let turn = 65 * 7200;
        assert_eq!(clock.recovery_epochs(at(0)), 0..=0);
        assert_eq!(clock.recovery_epochs(at(turn - 1)), 0..=64);
        assert_eq!(clock.recovery_epochs(at(turn)), 1..=65);
        let long = FamilyClock::new(256, 2, 8192).unwrap();
        assert_eq!(long.recovery_epochs(at(2 * 256 * 3600 - 1)), 0..=1);
    }
}
