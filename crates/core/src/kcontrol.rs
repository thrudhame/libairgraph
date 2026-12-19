//! Per-device conversation read depth (SPEC 2.5).

use crate::contract::WallTime;
use crate::tenant::Shelf;
use airgraph_wire::codec::{Value, WireError};
use airgraph_wire::schema::tuple;
use airgraph_wire::v0::DENSITY_TARGET;
use std::collections::BTreeMap;
use std::time::Duration;

// Placement keys are 256 bits; one bit is needed for the write rung.
pub(crate) const MAX_READ_DEPTH: u16 = 255;

/// Use floor(log2) of the exact census estimate (big-endian weighted sum /
/// distinct shelf count), bounded below by the configured floor.
pub fn census_cap_from_estimate(
    (weight, shelf_count): (&[u8], usize),
    minimum_depth: u16,
) -> usize {
    let minimum_depth = usize::from(minimum_depth);
    // A finalized census has a nonzero shelf count. Divide byte by byte so
    // only the divisor and one quotient digit's intermediate must fit.
    let divisor = shelf_count as u128;
    let mut remainder = 0;
    for (index, &byte) in weight.iter().enumerate() {
        let dividend = (remainder << 8) | u128::from(byte);
        let digit = (dividend / divisor) as u8;
        if digit != 0 {
            // The first nonzero quotient digit determines floor(log2);
            // the lower digits and any fractional part cannot change it.
            let lower_bits = (weight.len() - index - 1) * 8;
            return minimum_depth.max(lower_bits + digit.ilog2() as usize);
        }
        remainder = dividend;
    }
    minimum_depth
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Hold,
    MeasureParent,
    Rise(u16),
    Fall(u16),
    CensusFall { depth: u16, cap: usize },
}

fn census_fall(depth: u16, minimum_depth: u16, census_cap: Option<usize>) -> Option<Decision> {
    let cap = census_cap?;
    let effective = u16::try_from(cap.max(usize::from(minimum_depth))).ok()?;
    (depth > effective).then_some(Decision::CensusFall {
        depth: effective,
        cap,
    })
}

/// Clamp immediately to the census ceiling; otherwise use the latest two
/// counted rounds at the current depth to decide a one-rung density change.
pub fn decide(
    depth: u16,
    minimum_depth: u16,
    census_cap: Option<usize>,
    samples: [Option<usize>; 2],
    parent_sample: Option<usize>,
    target: usize,
) -> Decision {
    if let Some(fall) = census_fall(depth, minimum_depth, census_cap) {
        return fall;
    }
    let [Some(previous), Some(latest)] = samples else {
        return Decision::Hold;
    };
    if depth < MAX_READ_DEPTH
        && census_cap.is_none_or(|cap| usize::from(depth) < cap)
        && target
            .checked_mul(2)
            .is_some_and(|rise| previous.min(latest) >= rise)
    {
        return Decision::Rise(depth + 1);
    }
    if depth > minimum_depth && previous.max(latest) <= target / 2 {
        return match parent_sample {
            None => Decision::MeasureParent,
            Some(boxes) if boxes <= target => Decision::Fall(depth - 1),
            Some(_) => Decision::Hold,
        };
    }
    Decision::Hold
}

#[derive(Debug)]
pub struct KControl {
    depth: u16,
    minimum_depth: u16,
    samples: [Option<usize>; 2],
    sampled_through: Option<WallTime>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DepthCheckpoint {
    depth: u16,
    samples: [Option<usize>; 2],
    sampled_through: Option<WallTime>,
}

impl DepthCheckpoint {
    pub(crate) fn value(self) -> Value {
        let [older, latest] = self
            .samples
            .map(|count| count.map_or(Value::Null, |count| Value::Uint(count as u64)));
        // Family boundaries are on whole Unix seconds.
        let sampled_through = self
            .sampled_through
            .map_or(Value::Null, |wall| Value::Uint(wall.0.as_secs()));
        Value::Array(vec![
            Value::Uint(u64::from(self.depth)),
            older,
            latest,
            sampled_through,
        ])
    }

    pub(crate) fn restore(value: &Value) -> Result<Self, WireError> {
        let fields = tuple(value, 4)?;
        let depth = u16::try_from(fields[0].uint()?)
            .ok()
            .filter(|&depth| depth <= MAX_READ_DEPTH)
            .ok_or(WireError::Schema("read depth"))?;
        let count = |value: &Value| match value {
            Value::Null => Ok(None),
            value => usize::try_from(value.uint()?)
                .map(Some)
                .map_err(|_| WireError::Schema("shelf box count")),
        };
        let samples = [count(&fields[1])?, count(&fields[2])?];
        if samples[0].is_some() && samples[1].is_none() {
            return Err(WireError::Schema("depth sample order"));
        }
        let sampled_through = match &fields[3] {
            Value::Null => None,
            value => Some(WallTime(Duration::from_secs(value.uint()?))),
        };
        Ok(Self {
            depth,
            samples,
            sampled_through,
        })
    }
}

impl KControl {
    pub fn new(depth: u16, minimum_depth: u16) -> Self {
        Self {
            depth,
            minimum_depth,
            samples: [None; 2],
            sampled_through: None,
        }
    }

    pub fn read_depth(&self) -> u16 {
        self.depth
    }

    pub fn minimum_depth(&self) -> u16 {
        self.minimum_depth
    }

    pub(crate) fn has_sampled_boundary(&self, boundary: WallTime) -> bool {
        self.sampled_through.is_some_and(|seen| boundary <= seen)
    }

    pub(crate) fn finish_sampling(&mut self, boundary: WallTime) {
        self.sampled_through = Some(
            self.sampled_through
                .map_or(boundary, |seen| seen.max(boundary)),
        );
    }

    pub(crate) fn checkpoint(&self) -> DepthCheckpoint {
        DepthCheckpoint {
            depth: self.depth,
            samples: self.samples,
            sampled_through: self.sampled_through,
        }
    }

    pub(crate) fn restore_checkpoint(&mut self, saved: DepthCheckpoint) {
        self.depth = saved.depth.max(self.minimum_depth);
        self.sampled_through = saved.sampled_through;
        self.samples = if self.depth == saved.depth {
            saved.samples
        } else {
            [None; 2]
        };
    }

    /// Record a round only if a strict majority of current-depth shelves has
    /// a completed measurement. Return the representative shelf for a parent read.
    pub fn record_round(&mut self, shelves: &BTreeMap<Shelf, Option<usize>>) -> Option<Shelf> {
        let mut measured = Vec::new();
        let mut total = 0;
        for (&shelf, &count) in shelves {
            if shelf.depth() == self.depth {
                total += 1;
                if let Some(count) = count {
                    measured.push((count, shelf));
                }
            }
        }
        if measured.len() <= total / 2 {
            return None;
        }
        let middle = (measured.len() - 1) / 2;
        let (_, median, _) = measured.select_nth_unstable(middle);
        let (count, shelf) = *median;
        self.samples = [self.samples[1], Some(count)];
        Some(shelf)
    }

    pub fn evaluate(
        &mut self,
        census_cap: Option<usize>,
        parent_sample: Option<usize>,
    ) -> Decision {
        let decision = decide(
            self.depth,
            self.minimum_depth,
            census_cap,
            self.samples,
            parent_sample,
            DENSITY_TARGET,
        );
        self.apply_decision(decision);
        decision
    }

    pub(crate) fn clamp_to_census(&mut self, cap: Option<usize>) -> Option<Decision> {
        let decision = census_fall(self.depth, self.minimum_depth, cap)?;
        self.apply_decision(decision);
        Some(decision)
    }

    fn apply_decision(&mut self, decision: Decision) {
        match decision {
            Decision::Rise(depth) | Decision::Fall(depth) | Decision::CensusFall { depth, .. } => {
                self.depth = depth;
                self.samples = [None; 2];
            }
            Decision::Hold | Decision::MeasureParent => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: usize = 64;

    fn pair(a: usize, b: usize) -> [Option<usize>; 2] {
        [Some(a), Some(b)]
    }

    fn shelves(depth: u16, counts: &[Option<usize>]) -> BTreeMap<Shelf, Option<usize>> {
        counts
            .iter()
            .enumerate()
            .map(|(index, &count)| {
                let mut key = [0; 32];
                key[0] = (index as u8) << (8 - depth);
                (Shelf::new(depth, key).unwrap(), count)
            })
            .collect()
    }

    fn round(control: &mut KControl, counts: &[Option<usize>]) -> Option<Shelf> {
        control.record_round(&shelves(control.read_depth(), counts))
    }

    fn sample(control: &mut KControl, boxes: usize) {
        round(control, &[Some(boxes)]);
    }

    #[test]
    fn rise_needs_two_samples_at_or_above_twice_target() {
        assert_eq!(DENSITY_TARGET, D);
        assert_eq!(
            decide(4, 0, None, [None, Some(2 * D)], None, D),
            Decision::Hold
        );
        assert_eq!(
            decide(4, 0, None, pair(2 * D - 1, 3 * D), None, D),
            Decision::Hold
        );
        assert_eq!(
            decide(4, 0, None, pair(2 * D, 2 * D), None, D),
            Decision::Rise(5)
        );
    }

    #[test]
    fn density_fall_needs_two_low_samples_and_direct_parent_measurement() {
        assert_eq!(
            decide(4, 0, None, pair(D / 2 + 1, 0), Some(D), D),
            Decision::Hold
        );
        let low = pair(D / 2, D / 2);
        assert_eq!(decide(4, 0, None, low, None, D), Decision::MeasureParent);
        assert_eq!(decide(4, 0, None, low, Some(D + 1), D), Decision::Hold);
        assert_eq!(decide(4, 0, None, low, Some(D), D), Decision::Fall(3));
    }

    #[test]
    fn floor_wins_over_both_density_and_census() {
        assert_eq!(decide(2, 2, None, pair(0, 0), Some(0), D), Decision::Hold);
        assert_eq!(
            decide(2, 2, Some(0), pair(2 * D, 2 * D), None, D),
            Decision::Hold
        );
        assert_eq!(
            decide(3, 2, Some(0), pair(2 * D, 2 * D), None, D),
            Decision::CensusFall { depth: 2, cap: 0 }
        );
    }

    #[test]
    fn depth_respects_existing_write_rung_width() {
        assert_eq!(
            decide(254, 0, None, pair(2 * D, 2 * D), None, D),
            Decision::Rise(255)
        );
        assert_eq!(
            decide(255, 0, None, pair(2 * D, 2 * D), None, D),
            Decision::Hold
        );
    }

    #[test]
    fn census_can_block_rise_but_cannot_cause_it() {
        assert_eq!(
            decide(4, 0, Some(4), pair(2 * D, 2 * D), None, D),
            Decision::Hold
        );
        assert_eq!(
            decide(4, 0, Some(5), pair(2 * D, 2 * D), None, D),
            Decision::Rise(5)
        );
        assert_eq!(decide(4, 0, Some(9), pair(D, D), None, D), Decision::Hold);
    }

    #[test]
    fn census_cap_uses_exact_estimate_and_respects_floor() {
        assert_eq!(census_cap_from_estimate((&[0], 1), 0), 0);
        assert_eq!(census_cap_from_estimate((&[0], 1), 3), 3);
        assert_eq!(census_cap_from_estimate((&[2], 3), 3), 3);
        assert_eq!(census_cap_from_estimate((&[15], 1), 4), 4);
        assert_eq!(census_cap_from_estimate((&[100], 1), 0), 6);
        assert_eq!(census_cap_from_estimate((&[127], 2), 0), 5);
        assert_eq!(census_cap_from_estimate((&[128], 2), 0), 6);
    }

    #[test]
    fn census_cap_handles_weights_at_full_protocol_depth() {
        let mut weight = [0; 33];
        weight[0] = 1; // 2^256
        assert_eq!(census_cap_from_estimate((&weight, 1), 0), 256);
        assert_eq!(census_cap_from_estimate((&weight, 3), 0), 254);
        assert_eq!(
            census_cap_from_estimate((&weight, usize::MAX), 0),
            256 - usize::BITS as usize
        );
    }

    #[test]
    fn census_clamp_applies_at_once_across_rungs_without_samples() {
        let mut control = KControl::new(6, 0);
        assert_eq!(
            control.evaluate(Some(3), None),
            Decision::CensusFall { depth: 3, cap: 3 }
        );
        assert_eq!(control.read_depth(), 3);
        assert_eq!(control.samples, [None; 2]);

        sample(&mut control, 2 * D);
        sample(&mut control, 2 * D);
        assert_eq!(control.evaluate(Some(3), None), Decision::Hold);
        assert_eq!(
            control.evaluate(Some(1), None),
            Decision::CensusFall { depth: 1, cap: 1 }
        );
        assert_eq!(control.samples, [None; 2]);
    }

    #[test]
    fn density_changes_wait_for_fresh_samples_at_the_new_depth() {
        let mut control = KControl::new(4, 1);
        assert_eq!(control.minimum_depth(), 1);
        sample(&mut control, 2 * D);
        sample(&mut control, 2 * D);
        assert_eq!(control.evaluate(None, None), Decision::Rise(5));
        assert_eq!(control.read_depth(), 5);
        assert!(control.record_round(&shelves(4, &[Some(0)])).is_none());
        sample(&mut control, 0);
        assert_eq!(control.evaluate(None, Some(0)), Decision::Hold);
        sample(&mut control, 0);
        assert_eq!(control.evaluate(None, Some(0)), Decision::Fall(4));
        assert_eq!(control.read_depth(), 4);
        sample(&mut control, 0);
        assert_eq!(control.evaluate(None, Some(0)), Decision::Hold);
    }

    #[test]
    fn one_dense_shelf_does_not_raise_the_round_median() {
        let mut control = KControl::new(4, 4);
        for _ in 0..2 {
            round(&mut control, &[Some(0), Some(0), Some(10 * D)]);
            assert_eq!(control.evaluate(None, None), Decision::Hold);
        }
        assert_eq!(control.samples, pair(0, 0));
    }

    #[test]
    fn three_dense_shelves_count_as_one_sample_per_round() {
        let mut control = KControl::new(4, 4);
        round(&mut control, &[Some(2 * D), Some(2 * D), Some(2 * D)]);
        assert_eq!(control.evaluate(None, None), Decision::Hold);
        round(&mut control, &[Some(2 * D), Some(2 * D), Some(2 * D)]);
        assert_eq!(control.evaluate(None, None), Decision::Rise(5));
    }

    #[test]
    fn round_needs_strict_majority_and_uses_lower_median() {
        for (counts, expected) in [
            (&[Some(100), Some(4), None][..], Some(4)),
            (&[None, None, Some(4)][..], None),
            (&[Some(4)][..], Some(4)),
            (&[None][..], None),
            (&[Some(4), None][..], None),
            (&[][..], None),
            (&[Some(0), Some(100)][..], Some(0)),
        ] {
            let mut control = KControl::new(4, 0);
            assert_eq!(round(&mut control, counts).is_some(), expected.is_some());
            assert_eq!(control.samples, [None, expected]);
        }
    }

    #[test]
    fn representative_breaks_a_median_tie_by_shelf_key() {
        let mut control = KControl::new(3, 0);
        let shelves = shelves(3, &[Some(8), Some(8), Some(8)]);
        let middle = *shelves.keys().nth(1).unwrap();
        assert_eq!(control.record_round(&shelves), Some(middle));
    }

    #[test]
    fn checkpoint_rejects_invalid_depth_and_sample_order() {
        for fields in [
            [Value::Uint(256), Value::Null, Value::Null, Value::Null],
            [Value::Uint(4), Value::Uint(8), Value::Null, Value::Null],
            [Value::Uint(4), Value::Null, Value::Null, Value::Bool(false)],
        ] {
            assert!(DepthCheckpoint::restore(&Value::Array(fields.to_vec())).is_err());
        }
    }

    #[test]
    fn a_higher_configured_floor_drops_samples_from_the_old_depth() {
        let mut previous = KControl::new(3, 0);
        sample(&mut previous, 40);
        sample(&mut previous, 40);
        let boundary = WallTime(Duration::from_secs(7200));
        previous.finish_sampling(boundary);
        previous.finish_sampling(WallTime(Duration::from_secs(3600)));
        let saved = previous.checkpoint();
        assert_eq!(DepthCheckpoint::restore(&saved.value()).unwrap(), saved);
        let mut restored = KControl::new(4, 4);
        restored.restore_checkpoint(saved);
        assert_eq!(restored.read_depth(), 4);
        assert!(restored.has_sampled_boundary(boundary));
        assert_eq!(restored.evaluate(None, None), Decision::Hold);
    }
}
