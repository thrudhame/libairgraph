//! Explicit calendar arithmetic. No clock reads or elapsed-time persistence.
use crate::contract::WallTime;
use std::time::Duration;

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
}
