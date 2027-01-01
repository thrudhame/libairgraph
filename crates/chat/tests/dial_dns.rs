use airgraph_core::dial::{
    DIAL_NAMESPACES, DIAL_PERIOD_HOURS, dial_menu_pairs, dial_period, dial_private_namespaces,
    dial_single_word_name, dial_subdomain, dial_target, dial_word, registrable_domain,
};
use airgraph_transport::blocking::{BlockingNode, BlockingOptions, BlockingRing, ReaderLevers};
use airgraph_transport::driver::{Output as NodeOutput, SystemClock};
use airgraph_transport::trace::Trace;
use airgraph_wire::v0::NETWORK_EPOCH_HOURS;
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// Exercise the real lookup with an injected wall sample at the period edge.
// The CLI cases below use the executable and the normal system clock.
#[path = "support/chat_command.rs"]
mod chat_command;
#[allow(dead_code)]
#[path = "../src/dial.rs"]
mod dial;
#[allow(dead_code)]
#[path = "../src/dns.rs"]
mod dns;
#[path = "support/port_wait.rs"]
mod port_wait;
use chat_command::chat_command;
use port_wait::wait_for_udp_port;

const A: u16 = 1;
const TXT: u16 = 16;
const AAAA: u16 = 28;
const DOMAIN: &str = "example.org";
const WAIT: Duration = Duration::from_secs(180);

#[derive(Debug, PartialEq, Eq, Clone)]
struct Query {
    name: String,
    kind: u16,
}

impl Query {
    fn new(name: &str, kind: u16) -> Self {
        Self {
            name: name.into(),
            kind,
        }
    }

    fn decode(packet: &[u8]) -> Self {
        assert_eq!(&packet[4..6], &[0, 1]);
        let mut cursor = 12;
        let mut labels = Vec::new();
        while packet[cursor] != 0 {
            let size = usize::from(packet[cursor]);
            cursor += 1;
            labels.push(std::str::from_utf8(&packet[cursor..cursor + size]).unwrap());
            cursor += size;
        }
        assert_eq!(&packet[cursor + 3..cursor + 5], &[0, 1]);
        let kind = u16::from_be_bytes(packet[cursor + 1..cursor + 3].try_into().unwrap());
        Self::new(&labels.join("."), kind)
    }
}

struct Record {
    owner: Vec<u8>,
    kind: u16,
    body: Vec<u8>,
}

impl Record {
    fn new(kind: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            owner: vec![0xc0, 12],
            kind,
            body: body.into(),
        }
    }

    fn txt(parts: &[&str]) -> Self {
        let mut data = Vec::new();
        for part in parts {
            data.push(part.len().try_into().unwrap());
            data.extend_from_slice(part.as_bytes());
        }
        Self::new(TXT, data)
    }
}

#[derive(Default)]
struct Reply {
    records: Vec<Record>,
    nxdomain: bool,
    servfail: bool,
    send_bad_packets_first: bool,
    discard: bool,
}

impl Reply {
    fn answer(records: Vec<Record>) -> Self {
        Self {
            records,
            ..Self::default()
        }
    }

    fn missing() -> Self {
        Self {
            nxdomain: true,
            ..Self::default()
        }
    }

    fn encode(&self, request: &[u8]) -> Vec<u8> {
        let mut packet = request.to_vec();
        let flags = if self.servfail {
            0x82
        } else if self.nxdomain {
            0x83
        } else {
            0x80
        };
        packet[2..4].copy_from_slice(&[0x81, flags]);
        packet[6..8].copy_from_slice(&(self.records.len() as u16).to_be_bytes());
        for record in &self.records {
            packet.extend_from_slice(&record.owner);
            packet.extend_from_slice(&record.kind.to_be_bytes());
            packet.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
            packet.extend_from_slice(&(record.body.len() as u16).to_be_bytes());
            packet.extend_from_slice(&record.body);
        }
        packet
    }
}

struct MockDns {
    addr: SocketAddr,
    queries: Arc<Mutex<Vec<Query>>>,
    worker: Option<JoinHandle<()>>,
}

impl MockDns {
    fn start(reply: impl Fn(&Query) -> Reply + Send + 'static) -> Self {
        let socket = loopback();
        let addr = socket.local_addr().unwrap();
        let queries = Arc::new(Mutex::new(Vec::new()));
        let received = Arc::clone(&queries);
        let worker = thread::spawn(move || {
            let mut buffer = [0; 512];
            loop {
                let (length, remote) = socket.recv_from(&mut buffer).unwrap();
                if length == 0 {
                    break;
                }
                let request = &buffer[..length];
                let query = Query::decode(request);
                let reply = reply(&query);
                received.lock().unwrap().push(query);
                if reply.discard {
                    continue;
                }
                let packet = reply.encode(request);
                if reply.send_bad_packets_first {
                    let mut wrong_id = packet.clone();
                    wrong_id[0] ^= 1;
                    let port = wrong_id.len() - 4;
                    wrong_id[port..].copy_from_slice(b"9999");
                    let mut truncated = packet.clone();
                    truncated[2] |= 0x02;
                    truncated[port..].copy_from_slice(b"9998");
                    let mut bad_pointer = packet.clone();
                    let pointer = 0xc000 | u16::try_from(length).unwrap();
                    bad_pointer[length..length + 2].copy_from_slice(&pointer.to_be_bytes());
                    for bad in [&wrong_id, &truncated, &bad_pointer] {
                        socket.send_to(bad, remote).unwrap();
                    }
                }
                socket.send_to(&packet, remote).unwrap();
            }
        });
        Self {
            addr,
            queries,
            worker: Some(worker),
        }
    }

    fn queries(&self) -> Vec<Query> {
        self.queries.lock().unwrap().clone()
    }
}

impl Drop for MockDns {
    fn drop(&mut self) {
        loopback().send_to(&[], self.addr).unwrap();
        self.worker.take().unwrap().join().unwrap();
    }
}

// Receive real resolver queries but hold their answers until the test releases
// them. The socket keeps servicing requests, so close is independent of DNS.
struct HeldDns {
    addr: SocketAddr,
    entered: Receiver<Query>,
    released: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl HeldDns {
    fn start(candidate: SocketAddr) -> Self {
        let socket = loopback();
        let addr = socket.local_addr().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(10)))
            .unwrap();
        let released = Arc::new(AtomicBool::new(false));
        let allow = released.clone();
        let (entered, queries) = mpsc::channel();
        let worker = thread::spawn(move || {
            let mut pending: Vec<(Vec<u8>, SocketAddr)> = Vec::new();
            let mut packet = [0; 512];
            loop {
                if allow.load(Ordering::Relaxed) {
                    for (request, remote) in pending.drain(..) {
                        let query = Query::decode(&request);
                        let reply = if query == Query::new(DOMAIN, TXT) {
                            Reply::answer(vec![Record::txt(&[&format!("airgraph1 {candidate}")])])
                        } else {
                            Reply::missing()
                        };
                        socket.send_to(&reply.encode(&request), remote).unwrap();
                    }
                }
                match socket.recv_from(&mut packet) {
                    Ok((0, _)) => break,
                    Ok((length, remote)) => {
                        let request = packet[..length].to_vec();
                        let _ = entered.send(Query::decode(&request));
                        pending.push((request, remote));
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) => {}
                    Err(error) => panic!("held DNS receive: {error}"),
                }
            }
        });
        Self {
            addr,
            entered: queries,
            released,
            worker: Some(worker),
        }
    }
}

impl Drop for HeldDns {
    fn drop(&mut self) {
        loopback().send_to(&[], self.addr).unwrap();
        self.worker.take().unwrap().join().unwrap();
    }
}

fn loopback() -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap()
}

fn chat(data: &Path, dns: Option<SocketAddr>) -> Command {
    let mut command = chat_command(dns);
    command.arg("--data").arg(data);
    command
}

fn session(data: &Path, nameserver: SocketAddr, extra: &[&str]) -> Output {
    let mut child = chat(data, Some(nameserver))
        .arg("--plain")
        .args(extra)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let write = child.stdin.take().unwrap().write_all(b"/card\n/quit\n");
    let output = child.wait_with_output().unwrap();
    if output.status.success() {
        write.unwrap();
    }
    output
}

fn success(output: Output) -> String {
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn assert_seed_override(data: &Path, output: Output, seeds: &str) {
    assert!(
        success(output)
            .lines()
            .any(|line| line.starts_with("airgraph1:"))
    );
    assert_eq!(fs::read_to_string(data.join("seeds.txt")).unwrap(), seeds);
    assert!(data.join("state/current.agstore").is_file());
}

fn open_test_node(path: &Path, addr: SocketAddr, create: bool) -> BlockingNode {
    BlockingNode::open(BlockingOptions {
        path: path.to_owned(),
        create,
        ring: Some(BlockingRing {
            bind: addr,
            seeds: Vec::new(),
        }),
        levers: ReaderLevers {
            ask_while_discovering: false,
            withhold: false,
        },
        read_depth: 4,
        minimum_depth: 4,
        prekey_policy: None,
    })
    .unwrap()
}

struct DialClient {
    child: Child,
    data: PathBuf,
    ip: IpAddr,
    output: Receiver<String>,
    seen: Vec<String>,
    hub_answered: bool,
}

impl DialClient {
    fn local_command(&mut self, command: &str) -> Vec<String> {
        writeln!(self.child.stdin.as_mut().unwrap(), "{command}\n/help").unwrap();
        let mut rows = Vec::new();
        loop {
            let line = self
                .output
                .recv_timeout(WAIT)
                .expect("local command response");
            let fence = line.starts_with("Startup options:");
            self.seen.push(line.clone());
            rows.push(line);
            if fence {
                return rows;
            }
        }
    }
    fn start(data: &Path, dns: SocketAddr, extra: &[&str]) -> Self {
        Self::start_at(data, dns, extra, Ipv4Addr::LOCALHOST.into())
    }

    fn start_at(data: &Path, dns: SocketAddr, extra: &[&str], ip: IpAddr) -> Self {
        let mut child = chat(data, Some(dns))
            .arg("--plain")
            .args(extra)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (send, output) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if send.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            data: data.to_owned(),
            ip,
            output,
            seen: Vec::new(),
            hub_answered: false,
        }
    }

    fn wait_for(&mut self, expected: &str, mut hub: Option<&mut BlockingNode>) {
        let deadline = Instant::now() + WAIT;
        if self.seen.is_empty() {
            // Ordinary startup saves the port before output; local-first can
            // announce the recovered kit before selecting any socket.
            let first = self
                .output
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("waiting for chat startup output");
            self.seen.push(first);
        }
        while !self.seen.iter().any(|line| line == expected)
            || (expected == "network\tconnected" && hub.is_some() && !self.hub_answered)
        {
            let pointer = hub.as_ref().and_then(|_| {
                fs::read_to_string(self.data.join("port.txt"))
                    .ok()
                    .map(|port| SocketAddr::new(self.ip, port.trim().parse().unwrap()))
            });
            if let Some(hub) = &mut hub
                && let Some(NodeOutput::Observation(Trace::UdpSent {
                    reply: true, to, ..
                })) = hub.poll_output(Duration::from_millis(10)).unwrap()
                && Some(to) == pointer
            {
                self.hub_answered = true;
            }
            match self.output.recv_timeout(Duration::from_millis(10)) {
                Ok(line) => self.seen.push(line),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(error) => panic!("expected {expected:?}: {error}; read {:?}", self.seen),
            }
            assert!(
                Instant::now() < deadline,
                "expected {expected:?}; read {:?}",
                self.seen
            );
        }
    }

    fn stop(&mut self) {
        writeln!(self.child.stdin.as_mut().unwrap(), "/quit").unwrap();
        assert!(self.child.wait().unwrap().success());
    }
}

impl Drop for DialClient {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn assert_join(client: &mut DialClient, hub: &mut BlockingNode) {
    client.wait_for("network\tconnected", Some(hub));
    assert!(
        client.hub_answered,
        "the live hub never replied to this client"
    );
    client.stop();
}

fn current_period() -> u64 {
    dial_period(current_seconds())
}

fn current_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn menu_names(period: u64, suffix: &str) -> impl Iterator<Item = String> {
    dial_menu_pairs(period, suffix).map(move |(first, second)| {
        format!(
            "{}-{}.{suffix}",
            dial_word(first).unwrap(),
            dial_word(second).unwrap()
        )
    })
}

fn is_sibling_canary(query: &Query, domain: &str) -> bool {
    query.name.split_once('.').is_some_and(|(label, suffix)| {
        suffix == domain
            && label.len() == 16
            && label
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    })
}

struct TestScan(dial::DialScan);

impl TestScan {
    fn next(&mut self) -> std::io::Result<Option<dial::Candidate>> {
        loop {
            match self.0.next()? {
                Some(dial::DialItem::Candidate(candidate)) => return Ok(Some(candidate)),
                Some(dial::DialItem::OtherFamily(_)) => {}
                None => return Ok(None),
            }
        }
    }
}

fn scan(dns: SocketAddr, now: u64, domains: &[&str], ip: Option<IpAddr>) -> TestScan {
    TestScan(
        dial::DialScan::new(
            dns::Resolver::new(Some(dns)).unwrap(),
            now,
            ip,
            domains.iter().map(|&domain| domain.to_owned()).collect(),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap(),
    )
}

#[test]
fn chat_launcher_defaults_to_a_local_empty_nameserver() {
    let command = chat_command(None);
    let mut args = command.get_args();
    assert_eq!(args.next().unwrap(), "--dns");
    let address: SocketAddr = args.next().unwrap().to_str().unwrap().parse().unwrap();
    assert!(address.ip().is_loopback());
    let resolver = dns::Resolver::new(Some(address)).unwrap();
    assert!(
        resolver
            .lookup(DOMAIN, dns::Kind::Txt)
            .unwrap()
            .name_missing
    );
}

#[test]
#[should_panic(expected = "chat tests must use a loopback DNS resolver")]
fn test_resolver_refuses_to_use_the_system_nameservers() {
    let _ = dns::Resolver::new(None);
}

fn domain_addresses(dns: SocketAddr, now: u64) -> Vec<SocketAddr> {
    scan(dns, now, &[DOMAIN], None)
        .next()
        .unwrap()
        .map_or_else(Vec::new, |candidate| candidate.addresses)
}

#[test]
fn scanner_resumes_the_same_rung_and_does_not_return_a_name_twice() {
    let now = 24 * DIAL_PERIOD_HOURS * 3600 + NETWORK_EPOCH_HOURS * 3600;
    let period = dial_period(now);
    let names = DIAL_NAMESPACES.map(|suffix| dial_single_word_name(period, suffix));
    let published = names.clone();
    let dns = MockDns::start(move |query| {
        if query.kind == TXT && published.contains(&query.name) {
            Reply::answer(vec![Record::txt(&["airgraph1 127.0.0.1:1702"])])
        } else {
            panic!("the scan left the current rung: {query:?}");
        }
    });
    let mut scan = scan(dns.addr, now, &[], None);
    let returned: BTreeSet<_> = (0..names.len())
        .map(|_| scan.next().unwrap().unwrap().name)
        .collect();
    assert_eq!(returned, BTreeSet::from(names));
}

#[test]
fn sticker_uses_apex_txt_and_concatenates_only_inside_one_record() {
    let mock = MockDns::start(|query| {
        if *query == Query::new("example.net", TXT) {
            return Reply::answer(vec![Record::txt(&["airgraph1 127.0.0.1:1720"])]);
        }
        if *query != Query::new(DOMAIN, TXT) {
            return Reply::default();
        }
        let mut unrelated = Record::txt(&["airgraph1 127.0.0.1:9999"]);
        unrelated.owner = vec![0];
        Reply {
            send_bad_packets_first: true,
            records: vec![
                unrelated,
                Record::new(TXT, [255, b'x']),
                Record::txt(&["airgraph1 "]),
                Record::txt(&["127.0.0.1:9998"]),
                Record::txt(&["airgraph1 127.", "0.0.1:1702"]),
            ],
            ..Reply::default()
        }
    });
    let now = current_seconds();
    let mut scan = scan(mock.addr, now, &["WWW.Example.ORG.", "example.net"], None);
    for (name, pointer) in [
        (DOMAIN, "127.0.0.1:1702"),
        ("example.net", "127.0.0.1:1720"),
    ] {
        let candidate = scan.next().unwrap().unwrap();
        assert_eq!(candidate.name, name);
        assert_eq!(
            candidate.addresses,
            [pointer.parse::<SocketAddr>().unwrap()]
        );
    }
    assert!(scan.next().unwrap().is_none());
    let queries = [Query::new(DOMAIN, TXT), Query::new("example.net", TXT)];
    assert_eq!(mock.queries(), queries);
    let temp = tempfile::tempdir().unwrap();
    let override_seed = loopback();
    let address = override_seed.local_addr().unwrap().to_string();
    let data = temp.path().join("override");
    let output = session(&data, mock.addr, &["--domain", DOMAIN, "--seed", &address]);
    assert_seed_override(&data, output, &format!("{address}\n"));
    assert_eq!(mock.queries(), queries);
}

#[test]
fn sticker_tries_derived_address_records_before_derived_txt() {
    let now = current_seconds();
    let subdomain = dial_subdomain(dial_period(now), DOMAIN).unwrap();
    let expected = subdomain.clone();
    let mock = MockDns::start(move |query| {
        if query.name != subdomain {
            return Reply::default();
        }
        Reply::answer(match query.kind {
            A => {
                let alias = b"\x04seed\x07example\x03org\x00";
                let mut address = Record::new(A, [127, 0, 0, 1]);
                address.owner = alias.to_vec();
                vec![Record::new(5, alias.to_vec()), address]
            }
            AAAA => vec![Record::new(AAAA, std::net::Ipv6Addr::LOCALHOST.octets())],
            TXT => vec![Record::txt(&["airgraph1 127.0.0.1:1702"])],
            _ => unreachable!(),
        })
    });
    assert_eq!(
        scan(
            mock.addr,
            now,
            &[DOMAIN],
            Some("127.0.0.1".parse().unwrap())
        )
        .next()
        .unwrap()
        .unwrap()
        .addresses,
        ["127.0.0.1:1700".parse::<SocketAddr>().unwrap()],
    );
    let slots = [
        Query::new(DOMAIN, TXT),
        Query::new(&expected, A),
        Query::new(&expected, AAAA),
    ];
    let queries = mock.queries();
    assert_eq!(queries[..3], slots);
    assert_eq!(queries.len(), 5);
    for (query, kind) in queries[3..].iter().zip([A, AAAA]) {
        assert!(is_sibling_canary(query, DOMAIN));
        assert_eq!(query.kind, kind);
    }
    assert_eq!(queries[3].name, queries[4].name);
    assert_eq!(
        scan(mock.addr, now, &[DOMAIN], Some("::1".parse().unwrap()))
            .next()
            .unwrap()
            .unwrap()
            .addresses,
        ["[::1]:1700".parse::<SocketAddr>().unwrap()],
    );
    let queries = mock.queries();
    assert_eq!(queries[5..8], slots);
    assert_eq!(queries.len(), 10);
    assert_eq!(queries[8].kind, A);
    assert_eq!(queries[9].kind, AAAA);
    assert_eq!(queries[8].name, queries[9].name);
    assert!(is_sibling_canary(&queries[8], DOMAIN));
}

#[test]
fn wildcard_address_pools_are_rejected_per_family() {
    const NOW: u64 = 24 * DIAL_PERIOD_HOURS * 3600 + NETWORK_EPOCH_HOURS * 3600;
    let derived = dial_subdomain(dial_period(NOW), DOMAIN).unwrap();
    for (wildcard_aaaa, failed_canary_a) in [(false, false), (true, false), (true, true)] {
        let derived = derived.clone();
        let mock = MockDns::start(move |query| {
            if query.name == derived {
                return Reply::answer(match query.kind {
                    A => vec![Record::new(A, [127, 0, 0, 1])],
                    AAAA => vec![Record::new(AAAA, std::net::Ipv6Addr::LOCALHOST.octets())],
                    TXT => vec![Record::txt(&["airgraph1 127.0.0.1:1702"])],
                    _ => unreachable!(),
                });
            }
            if is_sibling_canary(query, DOMAIN) {
                return match query.kind {
                    A if failed_canary_a => Reply {
                        servfail: true,
                        ..Reply::default()
                    },
                    A => Reply::answer(vec![Record::new(A, [127, 0, 0, 2])]),
                    AAAA if wildcard_aaaa => Reply::answer(vec![Record::new(
                        AAAA,
                        "2001:db8::2"
                            .parse::<std::net::Ipv6Addr>()
                            .unwrap()
                            .octets(),
                    )]),
                    _ => Reply::default(),
                };
            }
            Reply::default()
        });
        let expected = if wildcard_aaaa {
            "127.0.0.1:1702"
        } else {
            "[::1]:1700"
        };
        assert_eq!(
            domain_addresses(mock.addr, NOW),
            [expected.parse::<SocketAddr>().unwrap()]
        );
        let queries = mock.queries();
        assert_eq!(
            queries
                .iter()
                .filter(|q| is_sibling_canary(q, DOMAIN))
                .count(),
            2
        );
    }
}

#[test]
fn explicit_derived_a_is_kept_when_the_canary_returns_nxdomain() {
    const NOW: u64 = 24 * DIAL_PERIOD_HOURS * 3600 + NETWORK_EPOCH_HOURS * 3600;
    let derived = dial_subdomain(dial_period(NOW), DOMAIN).unwrap();
    let mock = MockDns::start(move |query| {
        if query.name == DOMAIN || (query.name == derived && query.kind == AAAA) {
            Reply::default()
        } else if query.name == derived && query.kind == A {
            Reply::answer(vec![Record::new(A, [127, 0, 0, 1])])
        } else {
            Reply::missing()
        }
    });
    assert_eq!(
        domain_addresses(mock.addr, NOW),
        ["127.0.0.1:1700".parse::<SocketAddr>().unwrap()]
    );
    let queries = mock.queries();
    assert_eq!(queries.len(), 4);
    assert_eq!(queries[3].kind, A);
    assert!(is_sibling_canary(&queries[3], DOMAIN));
}

#[test]
fn sticker_tries_derived_txt_when_addresses_are_unusable() {
    let now = current_seconds();
    let subdomain = dial_subdomain(dial_period(now), DOMAIN).unwrap();
    let expected = subdomain.clone();
    let mock = MockDns::start(move |query| {
        if query.name != subdomain {
            return Reply::default();
        }
        Reply::answer(match query.kind {
            A => vec![Record::new(A, [0; 4])],
            AAAA => vec![Record::new(AAAA, [0; 16])],
            TXT => vec![Record::txt(&["airgraph1 127.0.0.1:1702"])],
            _ => unreachable!(),
        })
    });
    assert_eq!(
        domain_addresses(mock.addr, now),
        ["127.0.0.1:1702".parse::<SocketAddr>().unwrap()],
    );
    let queries = mock.queries();
    assert_eq!(
        queries[..3],
        [
            Query::new(DOMAIN, TXT),
            Query::new(&expected, A),
            Query::new(&expected, AAAA),
        ]
    );
    assert_eq!(queries.len(), 6);
    assert!(is_sibling_canary(&queries[3], DOMAIN));
    assert_eq!(queries[3].kind, A);
    assert_eq!(queries[4], Query::new(&queries[3].name, AAAA));
    assert_eq!(queries[5], Query::new(&expected, TXT));
}

#[test]
fn grace_tries_previous_period_until_exact_end_of_one_network_epoch() {
    let period = 24;
    let turn = period * DIAL_PERIOD_HOURS * 3600;
    let grace = NETWORK_EPOCH_HOURS * 3600;
    let current = dial_subdomain(period, DOMAIN).unwrap();
    let previous = dial_subdomain(period - 1, DOMAIN).unwrap();
    let expected = previous.clone();
    let mock = MockDns::start(move |query| {
        if *query == Query::new(&previous, TXT) {
            Reply::answer(vec![Record::txt(&["airgraph1 127.0.0.1:1702"])])
        } else {
            Reply::default()
        }
    });
    assert_eq!(
        domain_addresses(mock.addr, turn + grace - 1),
        ["127.0.0.1:1702".parse::<SocketAddr>().unwrap()],
    );
    let current_slots = [
        Query::new(DOMAIN, TXT),
        Query::new(&current, A),
        Query::new(&current, AAAA),
        Query::new(&current, TXT),
    ];
    let previous_slots = [
        Query::new(&expected, A),
        Query::new(&expected, AAAA),
        Query::new(&expected, TXT),
    ];
    assert_eq!(
        mock.queries(),
        [&current_slots[..], &previous_slots[..]].concat()
    );
    assert!(domain_addresses(mock.addr, turn + grace).is_empty());
    assert_eq!(&mock.queries()[7..], &current_slots);
}

#[test]
fn automatic_scan_checks_single_words_before_the_public_menu_and_uses_private_names() {
    let now = current_seconds();
    let period = dial_period(now);
    let single: BTreeSet<_> = DIAL_NAMESPACES
        .into_iter()
        .chain(dial_private_namespaces().iter().map(String::as_str))
        .map(|suffix| dial_single_word_name(period, suffix))
        .collect();
    let menu: BTreeSet<_> = DIAL_NAMESPACES
        .into_iter()
        .flat_map(|suffix| menu_names(period, suffix))
        .collect();
    let expected = menu.clone();
    let silent_apex = dial_single_word_name(period, DIAL_NAMESPACES[0]);
    let mut silent_names = vec![
        silent_apex.clone(),
        dial_subdomain(period, &silent_apex).unwrap(),
    ];
    if let Some(previous) = period.checked_sub(1) {
        silent_names.push(dial_subdomain(previous, &silent_apex).unwrap());
    }
    let expected_silent = silent_names.clone();
    let parked_apex = dial_single_word_name(period, DIAL_NAMESPACES[1]);
    let parked_derived = dial_subdomain(period, &parked_apex).unwrap();
    let expected_parked = parked_apex.clone();
    let expected_parked_derived: BTreeSet<_> = std::iter::once(parked_derived.clone())
        .chain(
            period
                .checked_sub(1)
                .and_then(|previous| dial_subdomain(previous, &parked_apex)),
        )
        .collect();
    let mock = MockDns::start(move |query| {
        if silent_names.contains(&query.name) {
            Reply {
                discard: true,
                ..Reply::default()
            }
        } else if query.name == parked_derived && query.kind == A {
            Reply::answer(vec![Record::new(A, [127, 0, 0, 9])])
        } else if is_sibling_canary(query, &parked_apex) && query.kind == A {
            Reply::answer(vec![Record::new(A, [127, 0, 0, 8])])
        } else if query.name == parked_apex || query.name == parked_derived {
            Reply::default()
        } else if query.kind == TXT && menu.contains(&query.name) {
            Reply::answer(vec![Record::txt(&["airgraph1 127.0.0.1:1702"])])
        } else {
            Reply::missing()
        }
    });
    let candidate = scan(mock.addr, now, &[], None).next().unwrap().unwrap();
    assert!(expected.contains(&candidate.name));
    assert_eq!(
        candidate.addresses,
        ["127.0.0.1:1702".parse::<SocketAddr>().unwrap()]
    );
    let queries = mock.queries();
    let first_menu = queries
        .iter()
        .position(|query| expected.contains(&query.name))
        .unwrap();
    assert!(queries[..first_menu].iter().all(|query| {
        (query.kind == TXT && single.contains(&query.name))
            || expected_silent.contains(&query.name)
            || expected_parked_derived.contains(&query.name)
            || is_sibling_canary(query, &expected_parked)
    }));
    assert!(
        queries[..first_menu]
            .iter()
            .any(|query| { query.kind == A && is_sibling_canary(query, &expected_parked) })
    );
    for suffix in DIAL_NAMESPACES {
        assert!(
            queries[..first_menu]
                .contains(&Query::new(&dial_single_word_name(period, suffix), TXT))
        );
    }
    let private_names: BTreeSet<_> = dial_private_namespaces()
        .iter()
        .map(|suffix| dial_single_word_name(period, suffix))
        .filter(|name| registrable_domain(name).as_deref() == Some(name.as_str()))
        .collect();
    assert!(!private_names.is_empty());
    let expected = private_names.clone();
    let mock = MockDns::start(move |query| {
        if query.kind == TXT && private_names.contains(&query.name) {
            Reply::answer(vec![Record::txt(&["airgraph1 127.0.0.1:1720"])])
        } else {
            Reply::missing()
        }
    });
    let candidate = scan(mock.addr, now, &[], None).next().unwrap().unwrap();
    assert!(expected.contains(&candidate.name));
    assert_eq!(
        candidate.addresses,
        ["127.0.0.1:1720".parse::<SocketAddr>().unwrap()]
    );
    assert!(
        mock.queries()
            .iter()
            .any(|query| expected.contains(&query.name))
    );
}

#[test]
fn dead_dns_candidate_falls_through_to_a_live_hub_and_reopen_uses_saved_pointers() {
    let temp = tempfile::tempdir().unwrap();
    let live_port = loopback();
    let dead = loopback().local_addr().unwrap();
    let live = live_port.local_addr().unwrap();
    drop(live_port);
    let mut hub = open_test_node(&temp.path().join("hub"), live, true);
    hub.enable_observations().unwrap();
    hub.start().unwrap();
    let period = current_period();
    let dead_name = dial_single_word_name(period, DIAL_NAMESPACES[0]);
    let live_names: BTreeSet<_> = dial_private_namespaces()
        .iter()
        .map(|suffix| dial_single_word_name(period, suffix))
        .collect();
    let dns = MockDns::start(move |query| {
        if query.kind == TXT && query.name == dead_name {
            Reply::answer(vec![Record::txt(&[&format!("airgraph1 {dead}")])])
        } else if query.kind == TXT && live_names.contains(&query.name) {
            Reply::answer(vec![Record::txt(&[&format!("airgraph1 {live}")])])
        } else {
            Reply::missing()
        }
    });
    let data = temp.path().join("client");
    let mut first = DialClient::start(&data, dns.addr, &[]);
    first.wait_for("network\tsearching", Some(&mut hub));
    assert_join(&mut first, &mut hub);
    assert!(!data.join("seeds.txt").exists());

    let queries = dns.queries();
    assert!(!queries.is_empty());
    let mut reopened = DialClient::start(&data, dns.addr, &[]);
    assert_join(&mut reopened, &mut hub);
    assert_eq!(dns.queries(), queries);
    assert!(!data.join("seeds.txt").exists());
    hub.stop().unwrap();
}

#[test]
fn stale_seed_file_falls_through_to_dns_without_rewriting_the_file() {
    let temp = tempfile::tempdir().unwrap();
    let live_port = loopback();
    let dead = loopback().local_addr().unwrap();
    let live = live_port.local_addr().unwrap();
    drop(live_port);
    let mut hub = open_test_node(&temp.path().join("hub"), live, true);
    hub.enable_observations().unwrap();
    hub.start().unwrap();
    let name = dial_single_word_name(current_period(), DIAL_NAMESPACES[0]);
    let dns = MockDns::start(move |query| {
        if *query == Query::new(&name, TXT) {
            Reply::answer(vec![Record::txt(&[&format!("airgraph1 {live}")])])
        } else {
            Reply::missing()
        }
    });
    let data = temp.path().join("client");
    fs::create_dir(&data).unwrap();
    let text = format!("{dead}\n\n");
    fs::write(data.join("seeds.txt"), &text).unwrap();
    let mut client = DialClient::start(&data, dns.addr, &[]);
    client.wait_for("network\tsearching", Some(&mut hub));
    assert_join(&mut client, &mut hub);
    assert_eq!(fs::read_to_string(data.join("seeds.txt")).unwrap(), text);
    hub.stop().unwrap();
}

#[test]
fn opening_in_airplane_mode_never_queries_an_explicit_domain() {
    let temp = tempfile::tempdir().unwrap();
    let now = SystemClock::default().sample().unwrap().wall;
    airgraph_transport::provision::provision_fresh_kit(temp.path(), now).unwrap();
    let mut offline = open_test_node(
        &temp.path().join("state"),
        loopback().local_addr().unwrap(),
        false,
    );
    offline.set_airplane(true).unwrap();
    drop(offline);
    let dns = MockDns::start(|_| Reply::answer(vec![Record::txt(&["airgraph1 127.0.0.1:1702"])]));
    let mut client = DialClient::start(temp.path(), dns.addr, &["--domain", DOMAIN]);
    client.wait_for(
        "No established conversations. Use /card or /connect to start, /knocks and /accept to answer, or /help.",
        None,
    );
    assert!(
        dns.queries().is_empty(),
        "the resolver saw an airplane-mode query"
    );
    client.wait_for("network\toffline", None);
    client.stop();
    assert!(dns.queries().is_empty());
    assert!(!temp.path().join("seeds.txt").exists());
}

#[test]
fn failed_first_sticker_does_not_hide_a_later_answering_sticker() {
    let temp = tempfile::tempdir().unwrap();
    let live = loopback().local_addr().unwrap();
    let mut hub = open_test_node(&temp.path().join("hub"), live, true);
    hub.enable_observations().unwrap();
    hub.start().unwrap();
    let dns = MockDns::start(move |query| {
        if *query == Query::new("later.example", TXT) {
            Reply::answer(vec![Record::txt(&[&format!("airgraph1 {live}")])])
        } else {
            Reply {
                discard: true,
                ..Reply::default()
            }
        }
    });
    let mut client = DialClient::start(
        &temp.path().join("client"),
        dns.addr,
        &[
            "--ip",
            "127.0.0.1",
            "--domain",
            "failed.example",
            "--domain",
            "later.example",
        ],
    );
    assert_join(&mut client, &mut hub);
    let queries = dns.queries();
    assert_eq!(queries.first(), Some(&Query::new("failed.example", TXT)));
    assert_eq!(queries.last(), Some(&Query::new("later.example", TXT)));
    let mut scan = scan(
        dns.addr,
        current_seconds(),
        &["later.example", "invalid domain!"],
        None,
    );
    assert_eq!(scan.next().unwrap().unwrap().addresses, [live]);
    assert!(
        scan.next()
            .unwrap_err()
            .to_string()
            .contains("invalid domain!")
    );
    assert!(scan.next().unwrap().is_none());
    hub.stop().unwrap();
}

#[test]
fn wrong_family_apex_does_not_hide_the_same_names_derived_pointer() {
    let temp = tempfile::tempdir().unwrap();
    let live = loopback().local_addr().unwrap();
    let mut hub = open_test_node(&temp.path().join("hub"), live, true);
    hub.enable_observations().unwrap();
    hub.start().unwrap();
    let derived = dial_subdomain(current_period(), DOMAIN).unwrap();
    let expected = derived.clone();
    let dns = MockDns::start(move |query| {
        if *query == Query::new(DOMAIN, TXT) || *query == Query::new("wrong.example", TXT) {
            Reply::answer(vec![Record::txt(&["airgraph1 [::1]:1702"])])
        } else if *query == Query::new(&derived, TXT) {
            Reply::answer(vec![Record::txt(&[&format!("airgraph1 {live}")])])
        } else {
            Reply::default()
        }
    });
    let mut client = DialClient::start(
        &temp.path().join("client"),
        dns.addr,
        &[
            "--ip",
            "127.0.0.1",
            "--domain",
            "wrong.example",
            "--domain",
            DOMAIN,
        ],
    );
    assert_join(&mut client, &mut hub);
    let queries = dns.queries();
    let apex = queries
        .iter()
        .position(|query| *query == Query::new(DOMAIN, TXT));
    let derived = queries
        .iter()
        .position(|query| *query == Query::new(&expected, TXT));
    assert!(apex.unwrap() < derived.unwrap());
    let notices: Vec<_> = client
        .seen
        .iter()
        .map(String::as_str)
        .filter(|line| line.starts_with("network\tunusable\t"))
        .collect();
    assert_eq!(notices, ["network\tunusable\twrong.example\tIPv4"]);
    hub.stop().unwrap();
}

#[test]
fn loopback_scan_uses_the_derived_pointer_instead_of_an_off_host_apex() {
    let now = current_seconds();
    let derived = dial_subdomain(dial_period(now), DOMAIN).unwrap();
    let dns = MockDns::start(move |query| {
        if *query == Query::new(DOMAIN, TXT) {
            Reply::answer(vec![
                Record::txt(&["airgraph1 0.0.0.0:1702"]),
                Record::txt(&["airgraph1 192.0.2.1:1702"]),
            ])
        } else if *query == Query::new(&derived, TXT) {
            Reply::answer(vec![Record::txt(&["airgraph1 127.0.0.1:1702"])])
        } else {
            Reply::default()
        }
    });
    let candidate = scan(dns.addr, now, &[DOMAIN], Some(Ipv4Addr::LOCALHOST.into()))
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(
        candidate.addresses,
        ["127.0.0.1:1702".parse::<SocketAddr>().unwrap()]
    );
}

#[test]
fn fresh_sticker_without_ip_joins_an_ipv6_only_hook() {
    assert_ipv6_sticker_scan_continuation(false);
}

#[test]
fn local_first_ipv6_selection_continues_the_same_scan_to_a_live_hook() {
    assert_ipv6_sticker_scan_continuation(true);
}

fn assert_ipv6_sticker_scan_continuation(local_first: bool) {
    use std::io::ErrorKind;

    let probe = match UdpSocket::bind("[::1]:0") {
        Ok(socket) => socket,
        Err(error) if local_first => panic!("local-first VM gate requires IPv6 loopback: {error}"),
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::AddrNotAvailable | ErrorKind::Unsupported
            ) =>
        {
            eprintln!("skipping IPv6 sticker test: guest has no IPv6 loopback ({error})");
            return;
        }
        #[cfg(unix)]
        Err(error) if error.raw_os_error() == Some(libc::EAFNOSUPPORT) => {
            eprintln!("skipping IPv6 sticker test: guest has no IPv6 loopback ({error})");
            return;
        }
        Err(error) => panic!("could not prepare IPv6 loopback: {error}"),
    };
    let silent = UdpSocket::bind("[::1]:0").unwrap();
    let dead = silent.local_addr().unwrap();
    let wrong_family = loopback();
    let wrong = wrong_family.local_addr().unwrap();
    let live = probe.local_addr().unwrap();
    drop(probe);
    let temp = tempfile::tempdir().unwrap();
    let mut hub = open_test_node(&temp.path().join("hub6"), live, true);
    hub.enable_observations().unwrap();
    hub.start().unwrap();
    let dns = MockDns::start(move |query| {
        if *query == Query::new("dead.example", TXT) {
            Reply::answer(vec![Record::txt(&[&format!("airgraph1 {dead}")])])
        } else if *query == Query::new("wrong.example", TXT) {
            Reply::answer(vec![Record::txt(&[&format!("airgraph1 {wrong}")])])
        } else if *query == Query::new(DOMAIN, TXT) {
            Reply::answer(vec![Record::txt(&[&format!("airgraph1 {live}")])])
        } else {
            Reply::missing()
        }
    });
    let mut extra = vec![
        "--domain",
        "dead.example",
        "--domain",
        "wrong.example",
        "--domain",
        DOMAIN,
    ];
    if local_first {
        extra.push("--local-first");
    }
    let mut client = DialClient::start_at(&temp.path().join("client"), dns.addr, &extra, live.ip());
    client.wait_for("network\tsearching", Some(&mut hub));
    assert_join(&mut client, &mut hub);
    let queries = dns.queries();
    assert_eq!(queries.first(), Some(&Query::new("dead.example", TXT)));
    assert_eq!(queries.last(), Some(&Query::new(DOMAIN, TXT)));
    assert_eq!(
        queries
            .iter()
            .filter(|query| query.name == "dead.example")
            .count(),
        1
    );
    assert_eq!(
        client
            .seen
            .iter()
            .filter(|line| line.starts_with("network\tunusable\t"))
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["network\tunusable\twrong.example\tIPv6"],
    );
    hub.stop().unwrap();
}

#[test]
fn local_first_held_dns_allows_local_commands_close_reopen_and_late_ipv6_join() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("local");
    let socket = UdpSocket::bind("[::1]:0").expect("IPv6 loopback is required by this VM gate");
    let pointer = socket.local_addr().unwrap();
    drop(socket);
    let mut hub = open_test_node(&root.path().join("hub"), pointer, true);
    hub.enable_observations().unwrap();
    hub.start().unwrap();
    let dns = HeldDns::start(pointer);
    let extra = ["--local-first", "--activity", "--domain", DOMAIN];
    let mut first = DialClient::start_at(&data, dns.addr, &extra, pointer.ip());
    first.wait_for("kit-ready", None);
    dns.entered
        .recv_timeout(WAIT)
        .expect("real initial DNS query in flight");
    let card = first
        .local_command("/card")
        .into_iter()
        .find(|line| line.starts_with("airgraph1:"))
        .unwrap();
    assert!(
        first
            .local_command("/list")
            .iter()
            .any(|line| line == "conversations\t0")
    );
    assert!(
        first
            .local_command("/knocks")
            .iter()
            .any(|line| line == "knocks\t0")
    );
    assert!(
        first
            .local_command("/activity")
            .iter()
            .any(|line| line == "activity\t0")
    );
    for command in ["/probe", "/send a early text", "early active text"] {
        assert!(
            first
                .local_command(command)
                .iter()
                .any(|line| line.starts_with("error: network-starting"))
        );
    }
    assert!(
        !first
            .seen
            .iter()
            .any(|line| line == "ready" || line == "network\tconnected")
    );
    assert!(
        !data.join("port.txt").exists(),
        "selection has not configured a ring"
    );
    first.stop(); // DNS is still held; this must not wait for its result.
    while dns.entered.try_recv().is_ok() {}
    let mut reopened = DialClient::start_at(&data, dns.addr, &extra, pointer.ip());
    reopened.wait_for("kit-ready", None);
    let resumed_card = reopened
        .local_command("/card")
        .into_iter()
        .find(|line| line.starts_with("airgraph1:"))
        .unwrap();
    assert_eq!(resumed_card, card);
    dns.entered
        .recv_timeout(WAIT)
        .expect("reopened resolver query in flight");
    dns.released.store(true, Ordering::Relaxed);
    reopened.wait_for("ready", None);
    assert_join(&mut reopened, &mut hub);
    assert_eq!(
        reopened
            .seen
            .iter()
            .filter(|line| *line == "kit-ready")
            .count(),
        1
    );
    assert_eq!(
        reopened.seen.iter().filter(|line| *line == "ready").count(),
        1
    );
    hub.stop().unwrap();
}

#[test]
fn local_first_airplane_and_bad_network_configuration_stay_locally_usable() {
    let root = tempfile::tempdir().unwrap();
    let offline = root.path().join("offline");
    fs::create_dir(&offline).unwrap();
    airgraph_transport::provision::provision_fresh_kit(
        &offline,
        SystemClock::default().sample().unwrap().wall,
    )
    .unwrap();
    let mut node = open_test_node(
        &offline.join("state"),
        loopback().local_addr().unwrap(),
        false,
    );
    node.set_airplane(true).unwrap();
    drop(node);
    let dns = MockDns::start(|_| panic!("saved airplane must not query DNS"));
    let mut client = DialClient::start(
        &offline,
        dns.addr,
        &[
            "--local-first",
            "--seed",
            "invalid hostname",
            "--domain",
            DOMAIN,
        ],
    );
    client.wait_for("kit-ready", None);
    client.wait_for("network\toffline", None);
    assert!(
        client
            .local_command("/card")
            .iter()
            .any(|line| line.starts_with("airgraph1:"))
    );
    assert!(!client.seen.iter().any(|line| line == "ready"));
    assert!(!offline.join("port.txt").exists());
    client.stop();
    assert!(dns.queries().is_empty());

    let bad = root.path().join("bad-network");
    let mut client = DialClient::start(
        &bad,
        dns.addr,
        &["--local-first", "--seed", "invalid hostname"],
    );
    client.wait_for("kit-ready", None);
    client.wait_for("network\toffline", None);
    assert!(
        client
            .seen
            .iter()
            .any(|line| line.starts_with("diagnostic\tnetwork-configuration"))
    );
    assert!(
        client
            .local_command("/card")
            .iter()
            .any(|line| line.starts_with("airgraph1:"))
    );
    client.stop();
}

#[test]
fn local_first_lock_or_corrupt_pending_never_reports_local_success() {
    let root = tempfile::tempdir().unwrap();
    let dns = MockDns::start(|_| Reply::missing());
    success(session(
        root.path(),
        dns.addr,
        &["--local-first", "--ip", "127.0.0.1"],
    ));
    let locked = open_test_node(
        &root.path().join("state"),
        loopback().local_addr().unwrap(),
        false,
    );
    let refused = session(root.path(), dns.addr, &["--local-first"]);
    assert!(!refused.status.success());
    assert!(
        !String::from_utf8_lossy(&refused.stdout)
            .lines()
            .any(|line| line == "kit-ready")
    );
    drop(locked);
    let pending = root.path().join("history/pending.json");
    fs::write(&pending, b"not a pending file").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&pending, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let corrupt = session(root.path(), dns.addr, &["--local-first"]);
    assert!(!corrupt.status.success());
    assert!(
        !String::from_utf8_lossy(&corrupt.stdout)
            .lines()
            .any(|line| line == "kit-ready")
    );
}

#[test]
fn saved_pointer_precedes_sticker_until_the_saved_hub_stops_answering() {
    let temp = tempfile::tempdir().unwrap();
    let saved_port = loopback();
    let saved = saved_port.local_addr().unwrap();
    drop(saved_port);
    let mut saved_hub = open_test_node(&temp.path().join("saved-hub"), saved, true);
    saved_hub.enable_observations().unwrap();
    saved_hub.start().unwrap();

    let data = temp.path().join("client");
    let initial_dns =
        MockDns::start(move |_| Reply::answer(vec![Record::txt(&[&format!("airgraph1 {saved}")])]));
    let sticker = ["--ip", "127.0.0.1", "--domain", DOMAIN];
    let mut first = DialClient::start(&data, initial_dns.addr, &sticker);
    assert_join(&mut first, &mut saved_hub);
    assert!(!data.join("seeds.txt").exists());

    let replacement_port = loopback();
    let replacement = replacement_port.local_addr().unwrap();
    drop(replacement_port);
    let mut replacement_hub =
        open_test_node(&temp.path().join("replacement-hub"), replacement, true);
    replacement_hub.enable_observations().unwrap();
    replacement_hub.start().unwrap();
    let dns = MockDns::start(move |_| {
        Reply::answer(vec![Record::txt(&[&format!("airgraph1 {replacement}")])])
    });

    let mut reopened = DialClient::start(&data, dns.addr, &sticker);
    assert_join(&mut reopened, &mut saved_hub);
    assert!(
        dns.queries().is_empty(),
        "the sticker was queried while the saved pointer still answered"
    );

    saved_hub.stop().unwrap();
    drop(saved_hub);
    let _silent_saved = wait_for_udp_port(saved, WAIT);
    let mut reopened = DialClient::start(&data, dns.addr, &sticker);
    reopened.wait_for("network\tsearching", Some(&mut replacement_hub));
    assert_join(&mut reopened, &mut replacement_hub);
    assert_eq!(dns.queries(), [Query::new(DOMAIN, TXT)]);
    assert!(!data.join("seeds.txt").exists());
    replacement_hub.stop().unwrap();
}

#[test]
fn seed_file_precedes_sticker_without_refreshing_the_file() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("client");
    fs::create_dir(&data).unwrap();
    let live = loopback().local_addr().unwrap();
    let mut hub = open_test_node(&temp.path().join("file-hub"), live, true);
    hub.enable_observations().unwrap();
    hub.start().unwrap();
    let seeds = format!("{live}\n");
    fs::write(data.join("seeds.txt"), &seeds).unwrap();
    let dns = MockDns::start(|_| Reply::missing());
    let mut client = DialClient::start(&data, dns.addr, &["--ip", "127.0.0.1", "--domain", DOMAIN]);
    assert_join(&mut client, &mut hub);
    assert!(dns.queries().is_empty());
    assert_eq!(fs::read_to_string(data.join("seeds.txt")).unwrap(), seeds);
    hub.stop().unwrap();
}

#[test]
fn dial_info_prints_two_periods_and_optional_psl_namespace_without_creating_state() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("unopened");
    let period = current_period();
    let custom = &dial_private_namespaces()[0];
    let text = success(
        chat(&data, None)
            .args(["--dial-info", "WWW.Example.ORG."])
            .output()
            .unwrap(),
    );
    assert!(text.contains("airgraph1 <ip:port>"));
    assert!(text.contains("Registrable domain: example.org"));
    for period in [period, period + 1] {
        assert!(text.contains(&format!("Period {period}")));
        assert!(text.contains(&format!("target T = {}", dial_target(period))));
        assert!(text.contains(&dial_subdomain(period, DOMAIN).unwrap()));
        for suffix in DIAL_NAMESPACES {
            assert!(text.contains(&dial_single_word_name(period, suffix)));
            for name in menu_names(period, suffix).take(10) {
                assert!(text.contains(&name), "missing {name}");
            }
        }
    }
    let text = success(
        chat(&data, None)
            .args(["--dial-info", "--namespace", custom])
            .output()
            .unwrap(),
    );
    for period in [period, period + 1] {
        assert!(text.contains(&dial_single_word_name(period, custom)));
        assert!(
            menu_names(period, custom)
                .take(10)
                .all(|name| text.contains(&name))
        );
    }
    assert!(!data.exists());
}
