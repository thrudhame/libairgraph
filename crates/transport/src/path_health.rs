//! Local connection/family health, independent of any one remote peer.
use std::{io, time::Duration};

pub(crate) const REOPEN_MIN_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultClass {
    PathUnavailable,
    PeerAdvisory,
    Fatal,
}

#[derive(Debug)]
struct Unavailable {
    kind: io::ErrorKind,
    raw_code: Option<i32>,
    reopen_pending: bool,
    reopened_at: Option<Duration>,
    socket_closed: bool,
}

#[derive(Debug, Default)]
pub(crate) struct PathHealth {
    unavailable: Option<Unavailable>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PathAction {
    pub emit_warning: bool,
    pub reopen_socket: bool,
}

fn reopen_allowed(now: Duration, previous: Option<Duration>) -> bool {
    previous.is_none_or(|previous| now.saturating_sub(previous) >= REOPEN_MIN_INTERVAL)
}

pub(crate) fn socket_requires_reopen(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::AddrNotAvailable | io::ErrorKind::NetworkDown
    ) || matches!(error.raw_os_error(), Some(10049 | 10050 | 10052))
}

pub(crate) fn path_unavailable(error: &io::Error) -> bool {
    use io::ErrorKind::*;
    if matches!(
        error.kind(),
        NetworkUnreachable | NetworkDown | HostUnreachable | AddrNotAvailable
    ) {
        return true;
    }
    // EHOSTDOWN has no portable ErrorKind; Winsock network reset can also be
    // uncategorized. Other path codes map to the portable kinds above.
    let raw = error.raw_os_error();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if raw == Some(112) {
        return true;
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    if raw == Some(64) {
        return true;
    }
    matches!(raw, Some(10049 | 10050 | 10051 | 10052 | 10064 | 10065))
}

impl PathHealth {
    pub(crate) fn on_path_fault(&mut self, now: Duration, error: &io::Error) -> PathAction {
        let emit_warning = self.unavailable.as_ref().is_none_or(|previous| {
            previous.kind != error.kind() || previous.raw_code != error.raw_os_error()
        });
        let state = self.unavailable.get_or_insert(Unavailable {
            kind: error.kind(),
            raw_code: error.raw_os_error(),
            reopen_pending: false,
            reopened_at: None,
            socket_closed: false,
        });
        state.kind = error.kind();
        state.raw_code = error.raw_os_error();
        let reopen_socket = socket_requires_reopen(error) && reopen_allowed(now, state.reopened_at);
        if reopen_socket {
            state.reopen_pending = true;
            state.reopened_at = Some(now);
        }
        PathAction {
            emit_warning,
            reopen_socket,
        }
    }

    pub(crate) fn on_request_failed_while_unavailable(&mut self, now: Duration) -> bool {
        let Some(state) = &mut self.unavailable else {
            return false;
        };
        if !reopen_allowed(now, state.reopened_at) {
            return false;
        }
        state.reopen_pending = true;
        state.reopened_at = Some(now);
        true
    }

    pub(crate) fn on_io_success(&mut self) -> bool {
        // Finish an already-required socket replacement before declaring it
        // usable. A later packet on the replacement establishes recovery.
        if self
            .unavailable
            .as_ref()
            .is_some_and(|state| state.reopen_pending || state.socket_closed)
        {
            return false;
        }
        self.unavailable.take().is_some()
    }

    pub(crate) fn on_network_suspended(&mut self) {
        self.unavailable = None;
    }

    pub(crate) fn take_reopen_request(&mut self) -> bool {
        self.unavailable
            .as_mut()
            .is_some_and(|state| std::mem::take(&mut state.reopen_pending))
    }

    pub(crate) fn retry_closed_socket(&mut self, now: Duration) -> bool {
        let Some(state) = &mut self.unavailable else {
            return false;
        };
        if !state.socket_closed || !reopen_allowed(now, state.reopened_at) {
            return false;
        }
        state.reopened_at = Some(now);
        true
    }

    pub(crate) fn socket_closed(&self) -> bool {
        self.unavailable
            .as_ref()
            .is_some_and(|state| state.socket_closed)
    }

    pub(crate) fn on_reopen_result(&mut self, open: bool) {
        if let Some(state) = &mut self.unavailable {
            state.socket_closed = !open;
        }
    }

    pub(crate) fn on_bind_failed(&mut self, now: Duration, error: &io::Error) -> bool {
        let emit_warning = self.on_path_fault(now, error).emit_warning;
        let state = self
            .unavailable
            .as_mut()
            .expect("bind failure marks the path");
        state.socket_closed = true;
        state.reopened_at = Some(now);
        state.reopen_pending = false;
        emit_warning
    }

    pub(crate) fn next_deadline(&self, now: Duration) -> Option<Duration> {
        let state = self.unavailable.as_ref()?;
        if state.reopen_pending {
            return Some(now);
        }
        state.socket_closed.then(|| {
            state
                .reopened_at
                .unwrap_or(now)
                .saturating_add(REOPEN_MIN_INTERVAL)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warning_transitions_recover_and_suspend_without_flooding() {
        let mut health = PathHealth::default();
        let unreachable = io::Error::from(io::ErrorKind::NetworkUnreachable);
        let warnings = (0..50)
            .filter(|_| {
                health
                    .on_path_fault(Duration::ZERO, &unreachable)
                    .emit_warning
            })
            .count();
        assert_eq!(warnings, 1);
        assert!(
            health
                .on_path_fault(Duration::ZERO, &io::ErrorKind::HostUnreachable.into())
                .emit_warning
        );
        assert!(health.on_io_success());
        assert!(!health.on_io_success());
        assert!(
            health
                .on_path_fault(Duration::ZERO, &unreachable)
                .emit_warning
        );
        health.on_network_suspended();
        assert!(!health.on_io_success());
    }

    #[test]
    fn reopen_is_paced_and_closed_sockets_wait_for_a_real_packet() {
        let mut health = PathHealth::default();
        let missing = io::Error::from(io::ErrorKind::AddrNotAvailable);
        assert!(health.on_path_fault(Duration::ZERO, &missing).reopen_socket);
        assert!(!health.on_io_success());
        assert!(health.take_reopen_request());
        health.on_reopen_result(false);
        assert!(health.socket_closed());
        assert_eq!(
            health.next_deadline(Duration::ZERO),
            Some(REOPEN_MIN_INTERVAL)
        );
        assert!(!health.retry_closed_socket(Duration::from_secs(4)));
        assert!(health.retry_closed_socket(Duration::from_secs(5)));
        health.on_reopen_result(true);
        assert!(!health.socket_closed());
        assert!(health.on_io_success());
        assert!(!health.on_request_failed_while_unavailable(Duration::from_secs(10)));
    }

    #[test]
    fn failed_bind_records_one_paced_retry_after_resume() {
        let mut health = PathHealth::default();
        let missing = io::Error::from(io::ErrorKind::AddrNotAvailable);
        assert!(health.on_bind_failed(Duration::ZERO, &missing));
        assert!(health.socket_closed());
        assert!(
            !health.take_reopen_request(),
            "the failed bind already used this turn's attempt"
        );
        assert!(!health.retry_closed_socket(Duration::from_secs(4)));
        assert!(health.retry_closed_socket(Duration::from_secs(5)));
        assert!(!health.on_bind_failed(Duration::from_secs(5), &missing));
        assert_eq!(
            health.next_deadline(Duration::from_secs(5)),
            Some(Duration::from_secs(10))
        );
        health.on_network_suspended();
        assert!(
            !health.socket_closed(),
            "explicit suspension is not an outage"
        );
        assert!(health.on_bind_failed(Duration::from_secs(20), &missing));
        assert!(!health.retry_closed_socket(Duration::from_secs(24)));
        assert!(health.retry_closed_socket(Duration::from_secs(25)));
    }

    #[test]
    fn sustained_unreachable_requests_reopen_without_thrashing() {
        let mut health = PathHealth::default();
        assert!(
            !health
                .on_path_fault(Duration::ZERO, &io::ErrorKind::NetworkUnreachable.into())
                .reopen_socket
        );
        assert!(health.on_request_failed_while_unavailable(Duration::ZERO));
        assert!(health.take_reopen_request());
        assert!(!health.on_request_failed_while_unavailable(Duration::from_secs(4)));
        assert!(health.on_request_failed_while_unavailable(Duration::from_secs(5)));
    }
}
