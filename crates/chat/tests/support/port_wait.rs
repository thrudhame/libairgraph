use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

pub(super) fn wait_for_event<T>(
    wait: Duration,
    description: impl std::fmt::Display,
    mut observe: impl FnMut() -> Option<T>,
) -> T {
    let deadline = Instant::now() + wait;
    loop {
        if let Some(event) = observe() {
            return event;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "timed out waiting for {description}");
        std::thread::sleep(remaining.min(Duration::from_millis(20)));
    }
}

pub(super) fn wait_for_udp_port(address: SocketAddr, wait: Duration) -> UdpSocket {
    wait_for_event(
        wait,
        format_args!("UDP port {address} to be released"),
        || match UdpSocket::bind(address) {
            Ok(socket) => Some(socket),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => None,
            Err(error) => panic!("cannot bind UDP port {address}: {error}"),
        },
    )
}
