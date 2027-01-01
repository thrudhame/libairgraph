use crate::dial::{Candidate, DialItem, DialScan};
use crate::dns::Resolver;
use crate::{Mode, render};
use airgraph_core::dial::{dial_period, in_previous_period_grace};
use airgraph_transport::NodeEvent;
use airgraph_transport::blocking::BlockingNode;
use airgraph_transport::driver::SystemClock;
use std::collections::BTreeSet;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};

#[derive(Debug, Default, PartialEq, Eq)]
enum Discovery {
    #[default]
    Idle,
    Trying,
    Scanning,
    Waiting,
    Connected,
}

#[derive(Debug, PartialEq, Eq)]
enum Input {
    Started { has_pointers: bool },
    Candidate,
    Exhausted,
    NoContact,
    RemoteJoined,
    Offline,
}

#[derive(Debug, PartialEq, Eq)]
enum Action {
    None,
    Scan { fresh: bool, announce: bool },
    TryCandidate,
    Wait,
    Connect,
    Stop,
}

impl Discovery {
    fn handle(&mut self, input: Input) -> Action {
        let (next, action) = match (&*self, input) {
            (_, Input::Offline) => (Self::Idle, Action::Stop),
            (Self::Idle, Input::Started { has_pointers: true }) => (Self::Trying, Action::None),
            (
                Self::Idle,
                Input::Started {
                    has_pointers: false,
                },
            ) => (
                Self::Scanning,
                Action::Scan {
                    fresh: true,
                    announce: false,
                },
            ),
            (Self::Trying | Self::Connected, Input::NoContact) => (
                Self::Scanning,
                Action::Scan {
                    fresh: false,
                    announce: true,
                },
            ),
            (Self::Scanning, Input::Candidate) => (Self::Trying, Action::TryCandidate),
            (Self::Scanning, Input::Exhausted) => (Self::Waiting, Action::Wait),
            (Self::Waiting, Input::NoContact) => (
                Self::Scanning,
                Action::Scan {
                    fresh: true,
                    announce: true,
                },
            ),
            (Self::Trying | Self::Scanning | Self::Waiting, Input::RemoteJoined) => {
                (Self::Connected, Action::Connect)
            }
            _ => return Action::None,
        };
        *self = next;
        action
    }
}

#[derive(Clone)]
struct ScanOptions {
    dns: Option<SocketAddr>,
    domains: Vec<String>,
    bind_ip: Option<IpAddr>,
}

impl ScanOptions {
    fn open(&self, now: u64, cancelled: Arc<AtomicBool>) -> io::Result<DialScan> {
        let resolver = Resolver::new(self.dns)?;
        DialScan::new(resolver, now, self.bind_ip, self.domains.clone(), cancelled)
    }
}

fn dial_time() -> io::Result<u64> {
    Ok(SystemClock::default()
        .sample()
        .map_err(io::Error::other)?
        .wall
        .0
        .as_secs())
}

fn scan_reusable(period: u64, grace: bool, now: u64) -> bool {
    period == dial_period(now) && grace == in_previous_period_grace(now)
}

pub(super) struct InitialScan {
    pub(super) candidate: Candidate,
    scan: DialScan,
}

impl InitialScan {
    pub(super) fn bind_to(&mut self, ip: IpAddr) {
        self.scan.bind_to(ip);
    }
}

pub(super) fn first_candidate(
    dns: Option<SocketAddr>,
    domains: Vec<String>,
) -> io::Result<Option<InitialScan>> {
    first_candidate_cancellable(dns, domains, Arc::new(AtomicBool::new(false)))
}

pub(super) fn first_candidate_cancellable(
    dns: Option<SocketAddr>,
    domains: Vec<String>,
    cancelled: Arc<AtomicBool>,
) -> io::Result<Option<InitialScan>> {
    let options = ScanOptions {
        dns,
        domains,
        bind_ip: None,
    };
    let mut scan = options.open(dial_time()?, cancelled)?;
    scan.watch_stop(&crate::STOP_REQUESTED);
    let Some(DialItem::Candidate(mut candidate)) = scan.next()? else {
        return Ok(None);
    };
    let ip = candidate.addresses[0].ip();
    candidate.select_family(ip);
    Ok(Some(InitialScan { candidate, scan }))
}

struct ScanWorker {
    cancelled: Arc<AtomicBool>,
    requests: Sender<()>,
    results: Receiver<io::Result<Option<DialItem>>>,
    pending: bool,
    started_at: u64,
}

impl ScanWorker {
    fn spawn(options: ScanOptions, initial: Option<DialScan>, now: u64) -> io::Result<Self> {
        let started_at = initial.as_ref().map_or(now, DialScan::started_at);
        let cancelled = initial
            .as_ref()
            .map_or_else(|| Arc::new(AtomicBool::new(false)), DialScan::cancellation);
        let scan_cancelled = cancelled.clone();
        let (requests, request) = mpsc::channel();
        let (result, results) = mpsc::channel();
        std::thread::Builder::new()
            .name("chat-dial".into())
            .spawn(move || {
                if request.recv().is_err() || scan_cancelled.load(Ordering::Relaxed) {
                    return;
                }
                let scan = initial.map_or_else(|| options.open(now, scan_cancelled.clone()), Ok);
                let mut scan = match scan {
                    Ok(scan) => scan,
                    Err(error) => {
                        let _ = result.send(Err(error));
                        return;
                    }
                };
                while !scan_cancelled.load(Ordering::Relaxed) {
                    if result.send(scan.next()).is_err() || request.recv().is_err() {
                        return;
                    }
                }
            })?;
        Ok(Self {
            cancelled,
            requests,
            results,
            pending: false,
            started_at,
        })
    }

    fn request_next(&mut self) -> io::Result<()> {
        self.requests.send(()).map_err(io::Error::other)?;
        self.pending = true;
        Ok(())
    }

    fn poll(&mut self) -> Option<io::Result<Option<DialItem>>> {
        if !self.pending {
            return None;
        }
        let result = match self.results.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return None,
            Err(TryRecvError::Disconnected) => Err(io::Error::other("DNS worker stopped")),
        };
        self.pending = false;
        Some(result)
    }
}

impl Drop for ScanWorker {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }
}

pub(super) struct StartupDiscovery {
    state: Discovery,
    options: ScanOptions,
    ipv4: bool,
    initial_scan: Option<DialScan>,
    worker: Option<ScanWorker>,
    unusable_names: BTreeSet<String>,
    displayed: Option<render::NetworkStatus>,
}

impl StartupDiscovery {
    pub(super) fn new(dns: Option<SocketAddr>, domains: Vec<String>, bind: IpAddr) -> Self {
        Self {
            state: Discovery::Idle,
            options: ScanOptions {
                dns,
                domains,
                bind_ip: Some(bind),
            },
            ipv4: bind.is_ipv4(),
            initial_scan: None,
            worker: None,
            unusable_names: BTreeSet::new(),
            displayed: None,
        }
    }

    pub(super) fn start(
        &mut self,
        has_pointers: bool,
        initial: Option<io::Result<Option<InitialScan>>>,
        mode: Mode,
        out: &mut impl Write,
    ) -> io::Result<()> {
        match initial {
            Some(Ok(Some(InitialScan { candidate, scan }))) => {
                debug_assert!(has_pointers && !candidate.addresses.is_empty());
                self.initial_scan = Some(scan);
                self.handle(Input::Started { has_pointers }, mode, out)?;
            }
            Some(result) => {
                // The provider already completed this initial scan.
                self.state.handle(Input::Started {
                    has_pointers: false,
                });
                match result {
                    Err(error) => self.report_scan_error(error, mode, out)?,
                    Ok(_) => {
                        self.handle(Input::Exhausted, mode, out)?;
                    }
                }
            }
            None => {
                self.handle(Input::Started { has_pointers }, mode, out)?;
            }
        }
        Ok(())
    }

    pub(super) fn node_event(
        &mut self,
        event: &NodeEvent,
        mode: Mode,
        out: &mut impl Write,
    ) -> io::Result<()> {
        if matches!(event, NodeEvent::NoContact) && self.state == Discovery::Connected {
            self.note_path_unavailable(mode, out)?;
        }
        let input = match event {
            NodeEvent::NoContact => Input::NoContact,
            NodeEvent::RemoteJoined { .. } => Input::RemoteJoined,
            NodeEvent::Offline { .. } => Input::Offline,
            _ => return Ok(()),
        };
        self.handle(input, mode, out)?;
        Ok(())
    }

    pub(super) fn note_path_unavailable(
        &mut self,
        mode: Mode,
        out: &mut impl Write,
    ) -> io::Result<()> {
        if self.state == Discovery::Idle
            || self.displayed == Some(render::NetworkStatus::Unreachable)
        {
            return Ok(());
        }
        // The cached resolver belongs to the old network. Its replacement
        // re-reads system DNS configuration through Resolver::new.
        self.worker = None;
        self.initial_scan = None;
        self.show(render::NetworkStatus::Unreachable, mode, out)?;
        if self.handle(Input::NoContact, mode, out)? == Action::None {
            // A scan was already in progress when its local path disappeared.
            self.request_scan(true, mode, out)?;
        }
        Ok(())
    }

    pub(super) fn poll(
        &mut self,
        node: &mut BlockingNode,
        mode: Mode,
        out: &mut impl Write,
    ) -> crate::Result<()> {
        let Some(result) = self.worker.as_mut().and_then(ScanWorker::poll) else {
            return Ok(());
        };
        match result {
            Ok(Some(DialItem::Candidate(candidate))) => {
                if self.handle(Input::Candidate, mode, out)? == Action::TryCandidate {
                    node.add_seeds(candidate.addresses)?;
                }
            }
            Ok(Some(DialItem::OtherFamily(name))) => {
                if self.unusable_names.insert(name.clone()) {
                    render::unusable_candidate(out, mode, &name, self.ipv4)?;
                }
                self.request_scan(false, mode, out)?;
            }
            Ok(None) => {
                self.handle(Input::Exhausted, mode, out)?;
            }
            Err(error) => self.report_scan_error(error, mode, out)?,
        }
        Ok(())
    }

    fn report_scan_error(
        &mut self,
        error: io::Error,
        mode: Mode,
        out: &mut impl Write,
    ) -> io::Result<()> {
        if self.state == Discovery::Scanning {
            eprintln!("airgraph-chat: DNS bootstrap: {error}");
            self.handle(Input::Exhausted, mode, out)?;
        }
        Ok(())
    }

    fn request_scan(&mut self, fresh: bool, mode: Mode, out: &mut impl Write) -> io::Result<()> {
        let request = (|| {
            let now = dial_time()?;
            let started_at = self
                .worker
                .as_ref()
                .map(|worker| worker.started_at)
                .or_else(|| self.initial_scan.as_ref().map(DialScan::started_at));
            if fresh
                || started_at.is_some_and(|start| {
                    !scan_reusable(dial_period(start), in_previous_period_grace(start), now)
                })
            {
                self.worker = None;
                self.initial_scan = None;
            }
            if self.worker.is_none() {
                self.worker = Some(ScanWorker::spawn(
                    self.options.clone(),
                    self.initial_scan.take(),
                    now,
                )?);
            }
            self.worker.as_mut().expect("scan worker").request_next()
        })();
        if let Err(error) = request {
            self.report_scan_error(error, mode, out)?;
        }
        Ok(())
    }

    fn handle(&mut self, input: Input, mode: Mode, out: &mut impl Write) -> io::Result<Action> {
        use render::NetworkStatus::{Connected, Offline, Searching, Unreachable};

        let action = self.state.handle(input);
        match action {
            Action::Scan { fresh, announce } => {
                if announce && self.displayed != Some(Unreachable) {
                    self.show(Searching, mode, out)?;
                }
                self.request_scan(fresh, mode, out)?;
            }
            Action::Wait if self.displayed != Some(Unreachable) => {
                self.show(Searching, mode, out)?
            }
            Action::Connect => {
                if self.worker.as_ref().is_some_and(|worker| worker.pending) {
                    self.worker = None;
                }
                self.show(Connected, mode, out)?;
            }
            Action::Stop => {
                self.worker = None;
                self.initial_scan = None;
                self.show(Offline, mode, out)?;
            }
            _ => {}
        }
        Ok(action)
    }

    fn show(
        &mut self,
        status: render::NetworkStatus,
        mode: Mode,
        out: &mut impl Write,
    ) -> io::Result<()> {
        if self.displayed != Some(status) {
            render::network_status(out, mode, status)?;
            self.displayed = Some(status);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Discovery::{Connected, Idle, Scanning, Trying, Waiting};
    use airgraph_transport::blocking::BlockingRing;
    use airgraph_transport::driver::Output;
    use airgraph_transport::trace::Trace;
    use airgraph_wire::v0::PULL_SECS;
    use std::net::UdpSocket;
    use std::sync::atomic::AtomicU64;
    use std::time::{Duration, Instant};

    #[test]
    fn no_contact_after_connection_discards_the_cached_resolver_worker() {
        let dns = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut discovery = StartupDiscovery::new(
            Some(dns.local_addr().unwrap()),
            vec!["example.org".into()],
            "127.0.0.1".parse().unwrap(),
        );
        let cancelled = Arc::new(AtomicBool::new(false));
        let (requests, _request) = mpsc::channel();
        let (_result, results) = mpsc::channel();
        discovery.worker = Some(ScanWorker {
            cancelled: cancelled.clone(),
            requests,
            results,
            pending: false,
            started_at: dial_time().unwrap(),
        });
        discovery.state = Connected;
        let mut output = Vec::new();
        discovery
            .node_event(&NodeEvent::NoContact, Mode::Plain, &mut output)
            .unwrap();
        assert!(
            cancelled.load(Ordering::Relaxed),
            "old resolver must not survive a network outage"
        );
    }

    #[test]
    fn warnings_on_every_turn_do_not_starve_ready_discovery_results() {
        use airgraph_transport::udp::{SocketError, SocketOperation};
        let root = tempfile::tempdir().unwrap();
        crate::ensure_state(root.path()).unwrap();
        let recipe = crate::profiles::load_recipe("relaxed").unwrap();
        let mut options = crate::chat_node_options(root.path(), &recipe);
        options.ring = Some(BlockingRing {
            bind: UdpSocket::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap(),
            seeds: Vec::new(),
        });
        let mut node = BlockingNode::open(options).unwrap();
        node.start().unwrap();
        let candidate = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut discovery = StartupDiscovery::new(
            Some(candidate.local_addr().unwrap()),
            vec!["example.org".into()],
            "127.0.0.1".parse().unwrap(),
        );
        let (requests, _request) = mpsc::channel();
        let (result, results) = mpsc::channel();
        result
            .send(Ok(Some(DialItem::Candidate(Candidate {
                name: "example.org".into(),
                addresses: vec![candidate.local_addr().unwrap()],
            }))))
            .unwrap();
        discovery.state = Scanning;
        discovery.worker = Some(ScanWorker {
            cancelled: Arc::new(AtomicBool::new(false)),
            requests,
            results,
            pending: true,
            started_at: dial_time().unwrap(),
        });
        let mut network = crate::SessionNetwork {
            discovery: Some(discovery),
            previous_warning: None,
            initial: None,
        };
        let mut chat = crate::Chat::new(vec![], root.path().join(crate::FILE_NAME)).unwrap();
        let mut lines = Vec::new();
        for _ in 0..50 {
            network
                .service_output(
                    Some(Output::PollWarning(SocketError {
                        operation: SocketOperation::Receive,
                        error: io::ErrorKind::ConnectionReset.into(),
                    })),
                    &mut chat,
                    &mut node,
                    Mode::Plain,
                    false,
                    &mut lines,
                )
                .unwrap();
            // Trace rows must not reset warning suppression.
            network
                .service_output(
                    Some(Output::Observation(Trace::State {
                        airplane: false,
                        conversation: None,
                        author: None,
                    })),
                    &mut chat,
                    &mut node,
                    Mode::Plain,
                    false,
                    &mut lines,
                )
                .unwrap();
        }
        assert_eq!(network.discovery.as_ref().unwrap().state, Trying);
        assert_eq!(
            String::from_utf8(lines)
                .unwrap()
                .lines()
                .filter(|line| line.starts_with("[warning]"))
                .count(),
            1
        );
        node.stop().unwrap();
    }

    #[test]
    fn path_outage_discards_old_worker_and_reports_each_transition_once() {
        use airgraph_core::contract::{AddressFamily, ConnectionId, Peer, RingKey};
        for mode in [Mode::Plain, Mode::Interactive] {
            let dns = UdpSocket::bind("127.0.0.1:0").unwrap();
            let mut discovery = StartupDiscovery::new(
                Some(dns.local_addr().unwrap()),
                vec!["example.org".into()],
                "127.0.0.1".parse().unwrap(),
            );
            let cancelled = Arc::new(AtomicBool::new(false));
            let (requests, _request) = mpsc::channel();
            let (_result, results) = mpsc::channel();
            discovery.worker = Some(ScanWorker {
                cancelled: cancelled.clone(),
                requests,
                results,
                pending: false,
                started_at: dial_time().unwrap(),
            });
            discovery.state = Connected;
            let mut output = Vec::new();
            discovery.note_path_unavailable(mode, &mut output).unwrap();
            assert!(cancelled.load(Ordering::Relaxed));
            let fresh = discovery.worker.as_ref().unwrap().cancelled.clone();
            assert!(!Arc::ptr_eq(&cancelled, &fresh));
            for _ in 0..50 {
                discovery.note_path_unavailable(mode, &mut output).unwrap();
            }
            assert!(Arc::ptr_eq(
                &fresh,
                &discovery.worker.as_ref().unwrap().cancelled
            ));
            let joined = NodeEvent::RemoteJoined {
                ring: RingKey {
                    connection: ConnectionId(1),
                    family: AddressFamily::Ipv4,
                },
                peer: Peer {
                    id: [8; 32],
                    pointer: dns.local_addr().unwrap(),
                },
            };
            discovery.node_event(&joined, mode, &mut output).unwrap();
            discovery.node_event(&joined, mode, &mut output).unwrap();
            let text = String::from_utf8(output).unwrap();
            assert_eq!(
                text,
                if mode == Mode::Plain {
                    "network\tunreachable\nnetwork\tconnected\n"
                } else {
                    "Network unreachable. Waiting to reconnect...\nConnected to the network.\n"
                }
            );
            discovery
                .node_event(
                    &NodeEvent::Offline { airplane: true },
                    mode,
                    &mut Vec::new(),
                )
                .unwrap();
            discovery
                .note_path_unavailable(mode, &mut Vec::new())
                .unwrap();
            assert!(discovery.worker.is_none());
            assert_eq!(discovery.state, Idle);
        }
    }

    #[test]
    fn a_scan_is_reused_only_in_its_original_period_and_grace_window() {
        use airgraph_core::dial::DIAL_PERIOD_HOURS;
        use airgraph_wire::v0::NETWORK_EPOCH_HOURS;

        let period = 2;
        let period_start = period * DIAL_PERIOD_HOURS * 3600;
        let grace_end = period_start + NETWORK_EPOCH_HOURS * 3600;
        let next_period = period_start + DIAL_PERIOD_HOURS * 3600;
        assert!(scan_reusable(period, true, grace_end - 1));
        assert!(!scan_reusable(period, true, grace_end));
        assert!(scan_reusable(period, false, grace_end));
        assert!(!scan_reusable(period, false, grace_end - 1));
        assert!(scan_reusable(period, false, next_period - 1));
        assert!(!scan_reusable(period, false, next_period));
        assert!(!scan_reusable(period, true, next_period));
    }

    #[test]
    fn startup_and_join_events_drive_discovery_transitions() {
        for (from, input, action, to) in [
            (
                Idle,
                Input::Started { has_pointers: true },
                Action::None,
                Trying,
            ),
            (
                Idle,
                Input::Started {
                    has_pointers: false,
                },
                Action::Scan {
                    fresh: true,
                    announce: false,
                },
                Scanning,
            ),
            (Trying, Input::RemoteJoined, Action::Connect, Connected),
            (
                Trying,
                Input::NoContact,
                Action::Scan {
                    fresh: false,
                    announce: true,
                },
                Scanning,
            ),
            (Scanning, Input::Candidate, Action::TryCandidate, Trying),
            (Scanning, Input::Exhausted, Action::Wait, Waiting),
            (
                Waiting,
                Input::NoContact,
                Action::Scan {
                    fresh: true,
                    announce: true,
                },
                Scanning,
            ),
            (
                Connected,
                Input::NoContact,
                Action::Scan {
                    fresh: false,
                    announce: true,
                },
                Scanning,
            ),
            (Waiting, Input::RemoteJoined, Action::Connect, Connected),
            (Scanning, Input::RemoteJoined, Action::Connect, Connected),
            (Connected, Input::RemoteJoined, Action::None, Connected),
            (Scanning, Input::NoContact, Action::None, Scanning),
        ] {
            let mut state = from;
            assert_eq!(state.handle(input), action);
            assert_eq!(state, to);
        }
        for mut state in [Idle, Trying, Scanning, Waiting, Connected] {
            assert_eq!(state.handle(Input::Offline), Action::Stop);
            assert_eq!(state, Idle);
        }
    }

    fn answer_apex_query(dns: &UdpSocket, dead: SocketAddr) -> bool {
        let mut query = [0; 512];
        let (length, from) = match dns.recv_from(&mut query) {
            Ok(request) => request,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return false,
            Err(error) => panic!("mock DNS receive failed: {error}"),
        };
        assert_eq!(&query[length - 4..length], &[0, 16, 0, 1]);
        let mut reply = query[..length].to_vec();
        reply[2..4].copy_from_slice(&[0x81, 0x80]);
        reply[6..8].copy_from_slice(&[0, 1]);
        let text = format!("airgraph1 {dead}");
        reply.extend_from_slice(&[
            0xc0,
            12,
            0,
            16,
            0,
            1,
            0,
            0,
            0,
            60,
            0,
            (text.len() + 1) as u8,
        ]);
        reply.push(text.len() as u8);
        reply.extend_from_slice(text.as_bytes());
        dns.send_to(&reply, from).unwrap();
        true
    }

    fn start_without_ip(data: &std::path::Path, dns: SocketAddr) -> BlockingNode {
        use clap::Parser;

        let args = crate::Args::parse_from([
            "airgraph-chat",
            "--dns",
            &dns.to_string(),
            "--domain",
            "example.org",
        ]);
        let recipe = crate::profiles::load_recipe("relaxed").unwrap();
        crate::start_chat_node(&args, data, &recipe).unwrap().0
    }

    #[test]
    fn public_dns_candidate_uses_a_wildcard_listener_and_concrete_pointer() {
        let root = tempfile::tempdir().unwrap();
        let dns = UdpSocket::bind("127.0.0.1:0").unwrap();
        dns.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let seed = "192.0.2.1:1702".parse().unwrap();
        let start = crate::StartPointers {
            file: root.path().join("seeds.txt"),
            explicit: Vec::new(),
            ip: None,
            dns: Some(dns.local_addr().unwrap()),
            domains: vec!["example.org".into()],
        };
        let (ring, network) = std::thread::scope(|scope| {
            let server = scope.spawn(|| assert!(answer_apex_query(&dns, seed)));
            let result = start
                .ring(
                    airgraph_transport::blocking::RecoveredNetwork {
                        airplane: false,
                        saved_ipv4_seeds: false,
                        saved_ipv6_seeds: false,
                    },
                    std::num::NonZeroU16::new(1702),
                )
                .unwrap();
            server.join().unwrap();
            result
        });
        // Configuration only: never transmit mover traffic to a public address.
        assert!(ring.bind.ip().is_unspecified());
        assert!(!network.pointer.ip().is_unspecified());
        assert_eq!(network.pointer.port(), ring.bind.port());
    }

    #[test]
    fn first_dial_candidate_gives_chat_a_concrete_own_pointer() {
        let root = tempfile::tempdir().unwrap();
        crate::ensure_state(root.path()).unwrap();
        let dns = UdpSocket::bind("127.0.0.1:0").unwrap();
        dns.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let seed = UdpSocket::bind("127.0.0.1:0").unwrap();
        let pointer = seed.local_addr().unwrap();
        let mut node = std::thread::scope(|scope| {
            let server = scope.spawn(|| assert!(answer_apex_query(&dns, pointer)));
            let node = start_without_ip(root.path(), dns.local_addr().unwrap());
            server.join().unwrap();
            node
        });
        let status = node.status().unwrap();
        assert_eq!(status.bound[0].1.ip(), pointer.ip());
        assert_eq!(status.peers[0].1.pointer, status.bound[0].1);
        node.stop().unwrap();
    }

    #[test]
    fn startup_without_a_hook_replaces_a_saved_wildcard_own_pointer() {
        let root = tempfile::tempdir().unwrap();
        crate::ensure_state(root.path()).unwrap();
        let recipe = crate::profiles::load_recipe("relaxed").unwrap();
        let mut options = crate::chat_node_options(root.path(), &recipe);
        let old_bind = UdpSocket::bind("0.0.0.0:0").unwrap();
        options.ring = Some(BlockingRing {
            bind: old_bind.local_addr().unwrap(),
            seeds: Vec::new(),
        });
        drop(old_bind);
        let mut old = BlockingNode::open(options).unwrap();
        old.start().unwrap();
        old.stop().unwrap();
        drop(old);
        // Construct the legacy on-disk state explicitly: ordinary BlockingNode
        // callers now normalize wildcard listeners before creating core state.
        {
            use airgraph_core::contract::{BoundedBytes, ByteLimit, SchemaVersion, VersionedBytes};
            use airgraph_core::recovery::Snapshot;
            use airgraph_store::{DurableBytes, FileStore, OpenMode};
            let mut store = FileStore::open(root.path().join("state"), OpenMode::Existing).unwrap();
            let recovered = store.recover_current().unwrap();
            let limit = ByteLimit(16 << 20);
            let mut state = Snapshot::decode_reference_state(
                VersionedBytes {
                    version: SchemaVersion(recovered.state.schema()),
                    bytes: BoundedBytes::new(recovered.state.as_slice().to_vec(), limit).unwrap(),
                },
                |_| None,
            )
            .unwrap();
            state.rings[0]
                .peer
                .pointer
                .set_ip(std::net::Ipv4Addr::UNSPECIFIED.into());
            assert!(state.rings[0].peer.pointer.ip().is_unspecified());
            state.transaction.0 += 1;
            let image = state.encode_reference_state(limit).unwrap();
            store
                .replace_durable(DurableBytes::new(image.version.0, image.bytes.into_vec()))
                .unwrap();
        }

        let dns = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dns_address = dns.local_addr().unwrap();
        drop(dns);
        let mut node = start_without_ip(root.path(), dns_address);
        let status = node.status().unwrap();
        let own = status.peers[0].1.pointer;
        assert!(!own.ip().is_unspecified(), "own pointer is {own}");
        assert_eq!(own.port(), status.bound[0].1.port());
        node.stop().unwrap();
    }

    fn service_discovery(
        node: &mut BlockingNode,
        discovery: &mut StartupDiscovery,
        output: &mut Vec<u8>,
    ) {
        match node.poll_output(Duration::from_millis(10)).unwrap() {
            Some(Output::Event(row)) => discovery
                .node_event(&row.event, Mode::Plain, output)
                .unwrap(),
            Some(_) => {}
            None => discovery.poll(node, Mode::Plain, output).unwrap(),
        }
    }

    #[test]
    fn all_candidates_dead_then_the_same_candidate_answers_on_a_later_scan() {
        let root = tempfile::tempdir().unwrap();
        crate::ensure_state(root.path()).unwrap();
        let port = || UdpSocket::bind("127.0.0.1:0").unwrap();
        let dns = port();
        dns.set_nonblocking(true).unwrap();
        let available_bind = port();
        let dead = port().local_addr().unwrap();
        let bind = available_bind.local_addr().unwrap();
        drop(available_bind);
        let recipe = crate::profiles::load_recipe("relaxed").unwrap();
        let mut options = crate::chat_node_options(root.path(), &recipe);
        options.ring = Some(BlockingRing {
            bind,
            seeds: Vec::new(),
        });
        let now = SystemClock::default().sample().unwrap().wall.0.as_secs();
        let wall = Arc::new(AtomicU64::new(now));
        let mut node =
            BlockingNode::open_with_wall_clock(options, 8 * 1024 * 1024, wall.clone()).unwrap();
        node.start().unwrap();
        let mut chat = crate::Chat::new(vec![], root.path().join(crate::FILE_NAME)).unwrap();
        let mut discovery = StartupDiscovery::new(
            Some(dns.local_addr().unwrap()),
            vec!["example.org".into()],
            bind.ip(),
        );
        let mut output = Vec::new();
        discovery
            .start(false, None, Mode::Plain, &mut output)
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(250);
        let mut queries = 0;
        while discovery.state != Waiting {
            queries += usize::from(answer_apex_query(&dns, dead));
            service_discovery(&mut node, &mut discovery, &mut output);
            assert!(
                Instant::now() < deadline,
                "the dead candidate never settled"
            );
        }
        assert_eq!(queries, 1);
        crate::run_command(
            crate::Input::Card,
            &mut chat,
            &mut node,
            Mode::Plain,
            &mut output,
        )
        .unwrap();
        service_discovery(&mut node, &mut discovery, &mut output);
        assert_eq!(discovery.state, Waiting);
        assert!(!answer_apex_query(&dns, dead));

        wall.fetch_add(PULL_SECS * 2, Ordering::Relaxed);
        while !answer_apex_query(&dns, dead) {
            service_discovery(&mut node, &mut discovery, &mut output);
            assert!(
                Instant::now() < deadline,
                "cadence did not cause a fresh scan"
            );
        }
        assert_eq!(discovery.state, Scanning);
        assert!(!String::from_utf8_lossy(&output).contains("network\tconnected"));

        // The cadence walk has already failed. Open a hub only after DNS
        // publishes that same saved pointer again, and hold the clock still
        // so no subsequent cadence walk can account for the connection.
        let hub_data = root.path().join("hub");
        std::fs::create_dir(&hub_data).unwrap();
        let mut hub_options = crate::chat_node_options(&hub_data, &recipe);
        hub_options.create = true;
        hub_options.ring = Some(BlockingRing {
            bind: dead,
            seeds: Vec::new(),
        });
        let mut hub =
            BlockingNode::open_with_wall_clock(hub_options, 8 * 1024 * 1024, wall).unwrap();
        hub.enable_observations().unwrap();
        hub.start().unwrap();
        let mut hub_answered = false;
        while discovery.state != Connected || !hub_answered {
            service_discovery(&mut node, &mut discovery, &mut output);
            if let Some(Output::Observation(Trace::UdpSent {
                reply: true, to, ..
            })) = hub.poll_output(Duration::from_millis(10)).unwrap()
                && to == bind
            {
                hub_answered = true;
            }
            assert!(
                Instant::now() < deadline,
                "the republished pointer did not answer"
            );
        }
        let text = String::from_utf8(output).unwrap();
        assert_eq!(
            text.lines()
                .filter(|line| *line == "network\tsearching")
                .count(),
            1
        );
        assert!(text.lines().any(|line| line.starts_with("airgraph1:")));
        assert_eq!(
            text.lines()
                .filter(|line| *line == "network\tconnected")
                .count(),
            1
        );
        node.stop().unwrap();
        hub.stop().unwrap();
    }
}
