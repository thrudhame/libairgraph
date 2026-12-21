//! UDP stub resolver for the bootstrap dial. Queries are fully qualified and
//! only answers to the exact connected-server transaction are considered.

use airgraph_core::contract::Entropy;
use airgraph_transport::driver::OsEntropy;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const HEADER_BYTES: usize = 12;
const CLASS_IN: u16 = 1;
const CNAME: u16 = 5;
const DNS_PORT: u16 = 53;
const UDP_PAYLOAD_BYTES: usize = 512;
const REPLY_WAIT: Duration = Duration::from_secs(1);
const QUERY_INTERVAL: Duration = Duration::from_millis(20);

#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(u16)]
pub(super) enum Kind {
    A = 1,
    Txt = 16,
    Aaaa = 28,
}

pub(super) enum Answer {
    Address(IpAddr),
    Text(Vec<u8>),
}

#[derive(Default)]
pub(super) struct Reply {
    /// Only a checked NOERROR or NXDOMAIN reply can prove name absence.
    pub(super) confirmed: bool,
    pub(super) name_missing: bool,
    pub(super) answers: Vec<Answer>,
}

pub(super) struct Resolver {
    servers: Vec<SocketAddr>,
    next_send: Mutex<Instant>,
}

impl Resolver {
    pub(super) fn new(override_server: Option<SocketAddr>) -> io::Result<Self> {
        #[cfg(test)]
        assert!(
            override_server.is_some_and(|server| server.ip().is_loopback() && server.port() != 0),
            "chat tests must use a loopback DNS resolver"
        );
        let mut servers = match override_server {
            Some(server) => vec![server],
            None => system_servers()?,
        };
        let mut seen = BTreeSet::new();
        servers.retain(|server| {
            server.port() != 0
                && !server.ip().to_canonical().is_unspecified()
                && seen.insert(*server)
        });
        if servers.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no usable DNS server; pass --dns IP:PORT",
            ));
        }
        Ok(Self {
            servers,
            next_send: Mutex::new(Instant::now()),
        })
    }

    pub(super) fn lookup(&self, name: &str, kind: Kind) -> io::Result<Reply> {
        let name = encode_name(name)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS query name"))?;
        let mut retryable_reply = false;
        let mut last_error = None;
        for &server in &self.servers {
            match self.exchange(server, &name, kind) {
                Ok(Some(reply)) => return Ok(reply),
                Ok(None) => retryable_reply = true,
                Err(error) => last_error = Some(error),
            }
        }
        if retryable_reply {
            return Ok(Reply::default());
        }
        Err(last_error.expect("resolver has at least one server"))
    }

    fn exchange(&self, server: SocketAddr, name: &[u8], kind: Kind) -> io::Result<Option<Reply>> {
        let bind = match server {
            SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
        };
        let socket = UdpSocket::bind(bind)?;
        socket.connect(server)?;
        socket.set_write_timeout(Some(REPLY_WAIT))?;
        let mut id = [0; 2];
        OsEntropy
            .fill(&mut id)
            .map_err(|_| io::Error::other("DNS transaction entropy unavailable"))?;
        let query = query_packet(id, name, kind);
        self.send(&socket, &query)?;

        let deadline = Instant::now() + REPLY_WAIT;
        let mut packet = [0; UDP_PAYLOAD_BYTES + 1];
        let mut truncated = false;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                if truncated {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "DNS reply timed out",
                ));
            }
            socket.set_read_timeout(Some(remaining))?;
            let size = match socket.recv(&mut packet) {
                Ok(size) => size,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    return if truncated {
                        Ok(None)
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "DNS reply timed out",
                        ))
                    };
                }
                Err(error) => return Err(error),
            };
            if size > UDP_PAYLOAD_BYTES {
                continue;
            }
            match parse_packet(&packet[..size], id, name, kind) {
                Some(Packet::Answer(reply)) => return Ok(Some(reply)),
                Some(Packet::Retry) => return Ok(None),
                Some(Packet::Truncated) => truncated = true,
                None => {}
            }
        }
    }

    fn send(&self, socket: &UdpSocket, query: &[u8]) -> io::Result<()> {
        let mut next = self.next_send.lock().expect("DNS send clock lock");
        let delay = next.saturating_duration_since(Instant::now());
        if !delay.is_zero() {
            std::thread::sleep(delay);
        }
        *next = Instant::now() + QUERY_INTERVAL;
        socket.send(query)?;
        Ok(())
    }
}

fn encode_name(name: &str) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return None;
        }
        data.push(label.len() as u8);
        data.extend(label.bytes().map(|byte| byte.to_ascii_lowercase()));
    }
    data.push(0);
    (data.len() <= 255).then_some(data)
}

fn query_packet(id: [u8; 2], name: &[u8], kind: Kind) -> Vec<u8> {
    let mut data = Vec::with_capacity(HEADER_BYTES + name.len() + 4);
    data.extend_from_slice(&id);
    data.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]); // RD, one question
    data.extend_from_slice(name);
    data.extend_from_slice(&(kind as u16).to_be_bytes());
    data.extend_from_slice(&CLASS_IN.to_be_bytes());
    data
}

enum Packet {
    Answer(Reply),
    Retry,
    Truncated,
}

fn parse_packet(packet: &[u8], id: [u8; 2], name: &[u8], kind: Kind) -> Option<Packet> {
    if packet.len() < HEADER_BYTES || packet[..2] != id {
        return None;
    }
    let flags = number_at(packet, 2)?;
    if flags & 0xf800 != 0x8000 || number_at(packet, 4)? != 1 {
        return None;
    }
    let mut cursor = HEADER_BYTES;
    if read_name(packet, &mut cursor)? != name
        || number_at(packet, cursor)? != kind as u16
        || number_at(packet, cursor + 2)? != CLASS_IN
    {
        return None;
    }
    cursor += 4;
    if flags & 0x0200 != 0 {
        return Some(Packet::Truncated);
    }
    let rcode = flags & 0x000f;
    if !matches!(rcode, 0 | 3) {
        return Some(Packet::Retry);
    }

    let mut records = Vec::new();
    let mut aliases = BTreeMap::new();
    for _ in 0..number_at(packet, 6)? {
        let record = read_record(packet, &mut cursor)?;
        if record.class != CLASS_IN {
            continue;
        }
        if record.kind == kind as u16 {
            if let Some(answer) = answer_data(kind, &packet[record.start..cursor]) {
                records.push((record.name, answer));
            }
        } else if record.kind == CNAME {
            let mut start = record.start;
            let target = read_name(packet, &mut start)?;
            if start != cursor || aliases.insert(record.name, target).is_some() {
                return None;
            }
        }
    }
    for _ in 0..usize::from(number_at(packet, 8)?) + usize::from(number_at(packet, 10)?) {
        read_record(packet, &mut cursor)?;
    }
    if cursor != packet.len() {
        return None;
    }
    if rcode == 3 {
        return Some(Packet::Answer(Reply {
            confirmed: true,
            name_missing: true,
            answers: Vec::new(),
        }));
    }
    let mut owner = name;
    let mut visited = BTreeSet::new();
    while let Some(target) = aliases.get(owner) {
        if !visited.insert(owner) {
            return None;
        }
        owner = target;
    }
    let answers = records
        .into_iter()
        .filter_map(|(name, data)| (name == owner).then_some(data))
        .collect();
    Some(Packet::Answer(Reply {
        confirmed: true,
        name_missing: false,
        answers,
    }))
}

fn number_at(packet: &[u8], start: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        packet.get(start..start + 2)?.try_into().ok()?,
    ))
}

// Return an uncompressed, lowercase wire name. A pointer may only refer to
// an earlier occurrence, which also bounds pointer chains through labels.
fn read_name(packet: &[u8], cursor: &mut usize) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    let mut position = *cursor;
    let mut limit = packet.len();
    let mut jumped = false;
    loop {
        let byte = *packet.get(..limit)?.get(position)?;
        if byte & 0xc0 == 0xc0 {
            let pointer = number_at(&packet[..limit], position)?;
            let target = usize::from(pointer & 0x3fff);
            if target < HEADER_BYTES || target >= position {
                return None;
            }
            if !jumped {
                *cursor = position + 2;
                jumped = true;
            }
            limit = position;
            position = target;
            continue;
        }
        let length = usize::from(byte);
        if length > 63 || data.len() + 1 + length > 255 {
            return None;
        }
        let start = position + 1;
        position = start + length;
        data.push(byte);
        data.extend(
            packet[..limit]
                .get(start..position)?
                .iter()
                .map(u8::to_ascii_lowercase),
        );
        if length == 0 {
            if !jumped {
                *cursor = position;
            }
            return Some(data);
        }
    }
}

struct Record {
    name: Vec<u8>,
    kind: u16,
    class: u16,
    start: usize,
}

fn read_record(packet: &[u8], cursor: &mut usize) -> Option<Record> {
    let name = read_name(packet, cursor)?;
    let kind = number_at(packet, *cursor)?;
    let class = number_at(packet, *cursor + 2)?;
    let length = usize::from(number_at(packet, *cursor + 8)?);
    let start = *cursor + 10;
    packet.get(start..start + length)?;
    *cursor = start + length;
    Some(Record {
        name,
        kind,
        class,
        start,
    })
}

fn answer_data(kind: Kind, mut data: &[u8]) -> Option<Answer> {
    match kind {
        Kind::A => Some(Answer::Address(
            Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?).into(),
        )),
        Kind::Aaaa => Some(Answer::Address(
            Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?).into(),
        )),
        Kind::Txt => {
            if data.is_empty() {
                return None;
            }
            let mut text = Vec::new();
            while let Some((&length, rest)) = data.split_first() {
                let (part, remaining) = rest.split_at_checked(usize::from(length))?;
                text.extend_from_slice(part);
                data = remaining;
            }
            Some(Answer::Text(text))
        }
    }
}

fn resolver_address(text: &str) -> Option<SocketAddr> {
    if let Some((ip, zone)) = text.split_once('%') {
        return Some(SocketAddrV6::new(ip.parse().ok()?, DNS_PORT, 0, zone.parse().ok()?).into());
    }
    Some(SocketAddr::new(text.parse().ok()?, DNS_PORT))
}

#[cfg(not(windows))]
fn system_servers() -> io::Result<Vec<SocketAddr>> {
    let config = std::fs::read_to_string("/etc/resolv.conf")?;
    Ok(config
        .lines()
        .filter_map(|line| {
            let mut words = line.split(['#', ';']).next()?.split_ascii_whitespace();
            (words.next()? == "nameserver").then_some(())?;
            resolver_address(words.next()?)
        })
        .collect())
}

#[cfg(windows)]
fn system_servers() -> io::Result<Vec<SocketAddr>> {
    use std::process::Command;

    let mut servers = Vec::new();
    if let Ok(output) = Command::new("ipconfig").arg("/all").output()
        && output.status.success()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        let mut in_servers = false;
        for line in text.lines().map(str::trim) {
            if let Some(value) = line
                .strip_prefix("DNS Servers")
                .and_then(|line| line.split_once(':').map(|(_, value)| value))
            {
                in_servers = true;
                servers.extend(resolver_address(value.trim()));
            } else if in_servers {
                let address = resolver_address(line);
                in_servers = address.is_some();
                servers.extend(address);
            }
        }
    }
    if servers.is_empty() {
        // The ipconfig field label is localized. This cmdlet emits address
        // values directly, without relying on any localized field labels.
        let output = Command::new("powershell.exe")
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-DnsClientServerAddress).ServerAddresses",
            ])
            .output()?;
        if output.status.success() {
            servers.extend(
                String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .filter_map(|line| resolver_address(line.trim())),
            );
        }
    }
    Ok(servers)
}
