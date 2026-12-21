use crate::stream::Position;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct StreamKey {
    pub(crate) conversation: [u8; 32],
    pub(crate) stream: [u8; 16],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct OpenKey {
    pub(crate) blob: [u8; 32],
    pub(crate) conversation: [u8; 32],
}

pub(crate) type TrialCursors = BTreeSet<(Position, OpenKey, usize)>;
pub(crate) type ReceiptRetryCandidate = ([u8; 32], Option<(StreamKey, Position)>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ScanContinuation {
    pub(crate) scan: bool,
    pub(crate) retry: bool,
}

pub(crate) fn after_scan_turn(
    remaining_work: bool,
    excluded_for_reoffer: bool,
    had_eligible_stream: bool,
    retry_armed: bool,
) -> ScanContinuation {
    ScanContinuation {
        scan: remaining_work && (!excluded_for_reoffer || had_eligible_stream),
        retry: remaining_work && excluded_for_reoffer && !retry_armed,
    }
}

pub(crate) fn next_stream(
    mut streams: impl ExactSizeIterator<Item = StreamKey>,
    turn: usize,
) -> StreamKey {
    streams
        .nth(turn % streams.len())
        .expect("rotation has streams")
}

pub(crate) fn next_trial(cursors: &TrialCursors) -> Option<(OpenKey, usize)> {
    cursors.first().map(|&(_, key, slot)| (key, slot))
}

pub(crate) fn next_receipt_retry(
    candidates: impl Iterator<Item = ReceiptRetryCandidate>,
) -> Option<[u8; 32]> {
    candidates
        .min_by_key(|&(hash, position)| (position.is_none(), position, hash))
        .map(|(hash, _)| hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn after_scan_turn_covers_every_work_and_deadline_combination() {
        for remaining in [false, true] {
            for excluded in [false, true] {
                for runnable in [false, true] {
                    for armed in [false, true] {
                        let actual = after_scan_turn(remaining, excluded, runnable, armed);
                        let expected = match (remaining, excluded, runnable, armed) {
                            (false, _, _, _) => ScanContinuation {
                                scan: false,
                                retry: false,
                            },
                            (true, false, _, _) => ScanContinuation {
                                scan: true,
                                retry: false,
                            },
                            (true, true, false, false) => ScanContinuation {
                                scan: false,
                                retry: true,
                            },
                            (true, true, false, true) => ScanContinuation {
                                scan: false,
                                retry: false,
                            },
                            (true, true, true, false) => ScanContinuation {
                                scan: true,
                                retry: true,
                            },
                            (true, true, true, true) => ScanContinuation {
                                scan: true,
                                retry: false,
                            },
                        };
                        assert_eq!(
                            actual, expected,
                            "{remaining} {excluded} {runnable} {armed}"
                        );
                        assert!(!remaining || actual.scan || actual.retry || armed);
                    }
                }
            }
        }
    }

    fn stream(index: u8) -> StreamKey {
        StreamKey {
            conversation: [1; 32],
            stream: [index; 16],
        }
    }

    fn open_key(index: u8) -> OpenKey {
        OpenKey {
            blob: [index; 32],
            conversation: [1; 32],
        }
    }

    #[test]
    fn next_stream_rotates_through_the_sorted_streams() {
        let streams = [stream(3), stream(5), stream(8)];
        let selected: Vec<_> = (0..5)
            .map(|turn| next_stream(streams.into_iter(), turn))
            .collect();
        assert_eq!(
            selected,
            [stream(3), stream(5), stream(8), stream(3), stream(5)]
        );
    }

    #[test]
    fn next_trial_orders_by_epoch_counter_key_and_slot() {
        let at = |epoch, counter| Position { epoch, counter };
        let mut cursors = TrialCursors::from([
            (at(3, 0), open_key(4), 0),
            (at(2, 7), open_key(3), 0),
            (at(2, 6), open_key(2), 0),
            (at(2, 6), open_key(1), 1),
            (at(2, 6), open_key(1), 0),
        ]);
        for selected in [
            (open_key(1), 0),
            (open_key(1), 1),
            (open_key(2), 0),
            (open_key(3), 0),
            (open_key(4), 0),
        ] {
            assert_eq!(next_trial(&cursors), Some(selected));
            cursors.pop_first();
        }
        assert_eq!(next_trial(&cursors), None);
    }

    #[test]
    fn next_receipt_retry_uses_chain_order_then_hash_and_drops_missing_proofs_last() {
        let first = |stream, epoch, counter| Some((stream, Position { epoch, counter }));
        let other_conversation = StreamKey {
            conversation: [2; 32],
            ..stream(0)
        };
        let mut candidates = vec![
            ([1; 32], None),
            ([2; 32], first(other_conversation, 0, 0)),
            ([3; 32], first(stream(3), 0, 0)),
            ([4; 32], first(stream(1), 3, 0)),
            ([5; 32], first(stream(1), 2, 7)),
            ([7; 32], first(stream(1), 2, 6)),
            ([6; 32], first(stream(1), 2, 6)),
        ];
        for hash in [6, 7, 5, 4, 3, 2, 1].map(|byte| [byte; 32]) {
            assert_eq!(next_receipt_retry(candidates.iter().copied()), Some(hash));
            candidates.retain(|(candidate, _)| *candidate != hash);
        }
        assert_eq!(next_receipt_retry(candidates.into_iter()), None);
    }
}
