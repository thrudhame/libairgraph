use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const DEFAULT_COUNT: u32 = 10;
const TIMEOUT: Duration = Duration::from_secs(10 * 60);

pub fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("wall clock precedes Unix epoch")
        .as_millis() as u64
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Probe {
    pub seq: u32,
    pub sent_ms: u64,
}

impl Probe {
    pub fn text(self) -> String {
        format!("probe {} {}", self.seq, self.sent_ms)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Reply {
    probe: Probe,
    received_ms: u64,
    replied_ms: u64,
}

pub fn parse_reply(payload: &[u8]) -> Option<Reply> {
    let mut parts = std::str::from_utf8(payload).ok()?.split_ascii_whitespace();
    if parts.next()? != "probe-reply" {
        return None;
    }
    let reply = Reply {
        probe: Probe {
            seq: parts.next()?.parse().ok()?,
            sent_ms: parts.next()?.parse().ok()?,
        },
        received_ms: parts.next()?.parse().ok()?,
        replied_ms: parts.next()?.parse().ok()?,
    };
    (parts.next().is_none()).then_some(reply)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Sample {
    pub probe: Probe,
    pub bot_recv_ms: u64,
    pub bot_send_ms: u64,
    pub recv_ms: u64,
    pub there_ms: i128,
    pub back_ms: i128,
    pub rtt_ms: i128,
}

#[derive(Debug, PartialEq)]
pub struct Stats {
    pub min: i128,
    pub median: f64,
    pub p90: i128,
    pub max: i128,
}

pub fn stats(values: impl Iterator<Item = i128>) -> Option<Stats> {
    let mut values: Vec<_> = values.collect();
    values.sort_unstable();
    let n = values.len();
    let min = *values.first()?;
    Some(Stats {
        min,
        median: (values[(n - 1) / 2] as f64 + values[n / 2] as f64) / 2.0,
        p90: values[n - n / 10 - 1], // nearest rank: ceil(0.9*n)
        max: values[n - 1],
    })
}

#[derive(Debug)]
pub struct Batch {
    count: u32,
    sent: u32,
    pending: Option<(Probe, Instant)>,
    samples: Vec<Sample>,
}

impl Batch {
    pub fn new(count: u32) -> Self {
        Self {
            count,
            sent: 0,
            pending: None,
            samples: Vec::new(),
        }
    }

    pub fn start_next(&mut self, now: Instant, sent_ms: u64) -> Option<Probe> {
        if self.pending.is_some() || self.sent == self.count {
            return None;
        }
        self.sent += 1;
        let probe = Probe {
            seq: self.sent,
            sent_ms,
        };
        self.pending = Some((probe, now));
        Some(probe)
    }

    pub fn timeout(&mut self, now: Instant) -> Option<Probe> {
        let (probe, start) = self.pending?;
        if now.duration_since(start) < TIMEOUT {
            return None;
        }
        self.pending = None;
        Some(probe)
    }

    pub fn accept(&mut self, reply: Reply, now: Instant, recv_ms: u64) -> Option<&Sample> {
        let (probe, start) = self.pending?;
        if reply.probe != probe || now.duration_since(start) >= TIMEOUT {
            return None;
        }
        self.pending = None;
        self.samples.push(Sample {
            probe,
            bot_recv_ms: reply.received_ms,
            bot_send_ms: reply.replied_ms,
            recv_ms,
            there_ms: i128::from(reply.received_ms) - i128::from(probe.sent_ms),
            back_ms: i128::from(recv_ms) - i128::from(reply.replied_ms),
            rtt_ms: now.duration_since(start).as_millis() as i128,
        });
        self.samples.last()
    }

    pub fn completed(&self) -> bool {
        self.sent == self.count && self.pending.is_none()
    }

    pub fn count(&self) -> u32 {
        self.count
    }

    pub fn samples(&self) -> &[Sample] {
        &self.samples
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_and_reply_parsing() {
        let probe = Probe {
            seq: 1,
            sent_ms: 123,
        };
        assert_eq!(probe.text(), "probe 1 123");
        assert_eq!(
            parse_reply(b"probe-reply 1 123 456 789"),
            Some(Reply {
                probe,
                received_ms: 456,
                replied_ms: 789,
            })
        );
        for bad in [
            b"probe 1 123 456 789".as_slice(),
            b"probe-reply 1 123 456 789 extra",
            b"probe-reply 1 123 -1 789",
            b"probe-reply 1 123 456",
            &[0xff],
        ] {
            assert_eq!(parse_reply(bad), None);
        }
    }

    #[test]
    fn stats_sort_signed_samples_and_use_nearest_rank() {
        assert_eq!(stats(std::iter::empty()), None);
        assert_eq!(
            stats([3, 5, 1, -6, 7, 2, 9, 4, 6, 10].into_iter()),
            Some(Stats {
                min: -6,
                median: 4.5,
                p90: 9,
                max: 10,
            })
        );
        assert_eq!(stats([7].into_iter()).unwrap().p90, 7);
    }

    #[test]
    fn batch_is_serial_and_rejects_late_or_mismatched_replies() {
        let mut batch = Batch::new(2);
        let now = Instant::now();
        let first = batch.start_next(now, 100).unwrap();
        assert!(batch.start_next(now, 101).is_none());
        let stale = || parse_reply(b"probe-reply 1 101 200 201").unwrap();
        assert!(batch.accept(stale(), now, 900).is_none());
        assert!(batch.timeout(now + Duration::from_secs(599)).is_none());
        assert_eq!(batch.timeout(now + TIMEOUT), Some(first));
        let next = now + TIMEOUT;
        assert_eq!(batch.start_next(next, 700).unwrap().seq, 2);
        assert!(batch.accept(stale(), next, 900).is_none());
        let reply = parse_reply(b"probe-reply 2 700 699 706").unwrap();
        let sample = batch
            .accept(reply, next + Duration::from_millis(20), 720)
            .unwrap();
        assert_eq!(
            (sample.there_ms, sample.back_ms, sample.rtt_ms),
            (-1, 14, 20)
        );
        assert!(batch.completed());
        assert_eq!((batch.count(), batch.samples().len()), (2, 1));
    }
}
