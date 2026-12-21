use airgraph_core::dial::{
    DIAL_NAMESPACES, DIAL_PERIOD_HOURS, dial_menu_pairs, dial_period, dial_private_namespaces,
    dial_single_word_name, dial_subdomain, dial_target, dial_word, registrable_domain,
};
use airgraph_wire::v0::NETWORK_EPOCH_HOURS;
use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

// Exercise the real lookup with an injected wall sample at the period edge.
// The CLI cases below use the executable and the normal system clock.
#[allow(dead_code)]
#[path = "../src/dial.rs"]
mod dial;
#[allow(dead_code)]
#[path = "../src/dns.rs"]
mod dns;

const A: u16 = 1;
const TXT: u16 = 16;
const AAAA: u16 = 28;
const DOMAIN: &str = "example.org";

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

fn loopback() -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap()
}

fn chat(data: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_airgraph-chat"));
    command.arg("--data").arg(data);
    command
}

fn session(data: &Path, nameserver: SocketAddr, extra: &[&str]) -> Output {
    let port = loopback().local_addr().unwrap().port();
    let mut child = chat(data)
        .args(["--plain", "--port", &port.to_string()])
        .args(["--dns", &nameserver.to_string()])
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

fn assert_join(data: &Path, output: Output, seeds: &str) {
    assert!(
        success(output)
            .lines()
            .any(|line| line.starts_with("airgraph1:"))
    );
    assert_eq!(fs::read_to_string(data.join("seeds.txt")).unwrap(), seeds);
    assert!(data.join("state/current.agstore").is_file());
}

fn current_period() -> u64 {
    dial_period(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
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

fn domain_addresses(dns: SocketAddr, now: u64) -> Vec<SocketAddr> {
    let resolver = dns::Resolver::new(Some(dns)).unwrap();
    let mut scan = dial::DialScan::new(
        resolver,
        now,
        None,
        vec![DOMAIN.into()],
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    scan.next()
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
    let mut scan = dial::DialScan::new(
        dns::Resolver::new(Some(dns.addr)).unwrap(),
        now,
        None,
        vec![],
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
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
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path();
    let output = session(
        data,
        mock.addr,
        &["--domain", "WWW.Example.ORG.", "--domain", "example.net"],
    );
    assert_join(data, output, "127.0.0.1:1702\n127.0.0.1:1720\n");
    let queries = [Query::new(DOMAIN, TXT), Query::new("example.net", TXT)];
    assert_eq!(mock.queries(), queries);
    let override_seed = loopback();
    let address = override_seed.local_addr().unwrap().to_string();
    let data = temp.path().join("override");
    let output = session(&data, mock.addr, &["--domain", DOMAIN, "--seed", &address]);
    assert_join(&data, output, &format!("{address}\n"));
    assert_eq!(mock.queries(), queries);
}

#[test]
fn sticker_tries_derived_address_records_before_derived_txt() {
    let subdomain = dial_subdomain(current_period(), DOMAIN).unwrap();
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
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path();
    assert_join(
        data,
        session(data, mock.addr, &["--domain", DOMAIN]),
        "127.0.0.1:1700\n",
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
    let data = temp.path().join("ipv6");
    assert_join(
        &data,
        session(&data, mock.addr, &["--domain", DOMAIN, "--ip", "::1"]),
        "[::1]:1700\n",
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
    let subdomain = dial_subdomain(current_period(), DOMAIN).unwrap();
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
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path();
    assert_join(
        data,
        session(data, mock.addr, &["--domain", DOMAIN]),
        "127.0.0.1:1702\n",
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
fn seedless_launch_scans_public_menu_and_psl_private_names_and_reuses_saved_seeds() {
    let period = current_period();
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
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("menu");
    assert_join(&data, session(&data, mock.addr, &[]), "127.0.0.1:1702\n");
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
    assert_join(&data, session(&data, mock.addr, &[]), "127.0.0.1:1702\n");
    assert_eq!(mock.queries(), queries);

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
    let data = temp.path().join("private");
    assert_join(&data, session(&data, mock.addr, &[]), "127.0.0.1:1720\n");
    assert!(
        mock.queries()
            .iter()
            .any(|query| expected.contains(&query.name))
    );
}

#[test]
fn dial_info_prints_two_periods_and_optional_psl_namespace_without_creating_state() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("unopened");
    let period = current_period();
    let custom = &dial_private_namespaces()[0];
    let text = success(
        chat(&data)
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
        chat(&data)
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
