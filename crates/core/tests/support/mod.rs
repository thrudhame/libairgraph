#![allow(dead_code)]
use airgraph_core::contract::*;
use std::time::Duration;

pub struct FixedEntropy(pub u8);
impl Entropy for FixedEntropy {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), EntropyError> {
        destination.fill(self.0);
        self.0 = self.0.wrapping_add(1);
        Ok(())
    }
}
pub fn peer(id: u8) -> Peer {
    Peer {
        id: [id; 32],
        pointer: std::net::SocketAddr::from(([192, 0, 2, id], 1700)),
    }
}
pub fn context() -> GenerationContext {
    GenerationContext {
        ring: RingKey {
            connection: ConnectionId(1),
            family: AddressFamily::Ipv4,
        },
        generation: Generation(1),
    }
}
pub fn token(id: u8) -> RequestToken {
    RequestToken {
        context: context(),
        id: RequestId([id; 32]),
    }
}
pub fn wall(seconds: u64) -> WallTime {
    WallTime(Duration::from_secs(seconds))
}

/// Delivery, refusal, loss, restart and independent clock movement are injected
/// values. No sockets, real clocks, sleep or timing ceilings in the harness.
pub struct Queue<T> {
    events: std::collections::VecDeque<T>,
    pub clock: ClockSample,
}
impl<T> Queue<T> {
    pub fn new() -> Self {
        Self {
            events: std::collections::VecDeque::new(),
            clock: ClockSample {
                wall: wall(0),
                monotonic: MonotonicTime(Duration::ZERO),
            },
        }
    }
    pub fn offer(&mut self, event: T) {
        self.events.push_back(event);
    }
    pub fn advance(&mut self, wall: WallTime, monotonic: MonotonicTime) -> Option<T> {
        self.clock = ClockSample { wall, monotonic };
        self.events.pop_front()
    }
    pub fn lose_next(&mut self) {
        self.events.pop_front();
    }
}
