//! Bootstrap seed selection and the volunteer record helper.

use crate::dns::{Answer, Kind, Reply, Resolver};
use airgraph_core::contract::Entropy;
use airgraph_core::dial::{
    DEFAULT_DIAL_PORT, DIAL_NAMESPACES, DIAL_PERIOD_HOURS, dial_menu_pairs, dial_period,
    dial_private_namespaces, dial_single_word_name, dial_subdomain, dial_target, dial_word,
    in_previous_period_grace, normalize_dial_namespace, parse_dial_txt_record, registrable_domain,
};
use airgraph_transport::driver::OsEntropy;
use airgraph_transport::udp::destination_in_bind_scope;
use std::collections::{BTreeSet, VecDeque};
use std::fmt::Write;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

const SCAN_WORKERS: usize = 16;

fn probe_domain(
    resolver: &Resolver,
    domain: &str,
    unix_seconds: u64,
    bind_ip: Option<IpAddr>,
    skip_missing_apex: bool,
    cancelled: impl Fn() -> bool,
    mut probe: Probe,
) -> io::Result<Probe> {
    // A resumed probe already received a well-formed reply we cannot use.
    let mut observed_reply = probe.next_slot != ProbeSlot::Apex;
    let mut last_error = None;
    let mut lookup = |name: &str, kind| {
        if !cancelled() {
            match resolver.lookup(name, kind) {
                Ok(reply) => {
                    observed_reply = true;
                    return reply;
                }
                Err(error) => last_error = Some(error),
            }
        }
        Reply::default()
    };
    let current = dial_period(unix_seconds);
    let previous = in_previous_period_grace(unix_seconds).then(|| current - 1);
    while probe.next_slot != ProbeSlot::Done {
        match probe.next_slot {
            ProbeSlot::Apex => {
                let apex = lookup(domain, Kind::Txt);
                if skip_missing_apex && apex.name_missing {
                    break;
                }
                probe.next_slot = ProbeSlot::Addresses(current);
                if probe.select(apex.answers, bind_ip) {
                    break;
                }
            }
            ProbeSlot::Addresses(period) => {
                let Some(derived) = dial_subdomain(period, domain) else {
                    probe.next_slot = next_period_slot(period, previous);
                    continue;
                };
                let a = lookup(&derived, Kind::A);
                if skip_missing_apex && a.name_missing {
                    probe.next_slot = next_period_slot(period, previous);
                    continue;
                }
                let mut addresses = [(Kind::A, a), (Kind::Aaaa, lookup(&derived, Kind::Aaaa))];
                discard_wildcard_addresses(domain, &mut addresses, &mut lookup)?;
                probe.next_slot = ProbeSlot::Txt(period);
                if probe.select(
                    addresses.into_iter().flat_map(|(_, reply)| reply.answers),
                    bind_ip,
                ) {
                    break;
                }
            }
            ProbeSlot::Txt(period) => {
                let derived =
                    dial_subdomain(period, domain).expect("derived address slot was queried");
                probe.next_slot = next_period_slot(period, previous);
                if probe.select(lookup(&derived, Kind::Txt).answers, bind_ip) {
                    break;
                }
            }
            ProbeSlot::Done => break,
        }
    }
    if !observed_reply && let Some(error) = last_error {
        return Err(error);
    }
    Ok(probe)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProbeSlot {
    Apex,
    Addresses(u64),
    Txt(u64),
    Done,
}

fn next_period_slot(period: u64, previous: Option<u64>) -> ProbeSlot {
    match previous {
        Some(previous) if previous < period => ProbeSlot::Addresses(previous),
        _ => ProbeSlot::Done,
    }
}

fn discard_wildcard_addresses(
    domain: &str,
    candidates: &mut [(Kind, Reply)],
    mut lookup: impl FnMut(&str, Kind) -> Reply,
) -> io::Result<()> {
    if !candidates.iter().any(|(_, reply)| has_addresses(reply)) {
        return Ok(());
    }
    let mut entropy = [0; 8];
    OsEntropy
        .fill(&mut entropy)
        .map_err(|_| io::Error::other("dial canary entropy unavailable"))?;
    let sibling = format!("{:016x}.{domain}", u64::from_be_bytes(entropy));
    for (kind, reply) in candidates {
        if has_addresses(reply) {
            let canary = lookup(&sibling, *kind);
            // Wildcards may rotate addresses. Only a confirmed empty answer
            // for this family distinguishes the derived name from the canary.
            if !canary.confirmed || has_addresses(&canary) {
                reply.answers.clear();
            }
        }
    }
    Ok(())
}

fn has_addresses(reply: &Reply) -> bool {
    reply
        .answers
        .iter()
        .any(|answer| matches!(answer, Answer::Address(_)))
}

fn usable_seeds(
    answers: impl IntoIterator<Item = Answer>,
    bind_ip: Option<IpAddr>,
    other_family: &mut bool,
) -> Vec<SocketAddr> {
    let mut seeds = BTreeSet::new();
    for answer in answers {
        match answer {
            Answer::Address(address) => {
                seeds.insert(SocketAddr::new(address.to_canonical(), DEFAULT_DIAL_PORT));
            }
            Answer::Text(text) => {
                seeds.extend(
                    parse_dial_txt_record(&text)
                        .into_iter()
                        .flatten()
                        .map(|address| {
                            SocketAddr::new(address.ip().to_canonical(), address.port())
                        }),
                );
            }
        }
    }
    seeds
        .into_iter()
        .filter(|&seed| address_fits_bind(seed, bind_ip, other_family))
        .collect()
}

fn address_fits_bind(seed: SocketAddr, bind_ip: Option<IpAddr>, other_family: &mut bool) -> bool {
    if !destination_in_bind_scope(None, seed) {
        return false;
    }
    let same_family = family_matches(seed, bind_ip);
    *other_family |= !same_family;
    same_family && destination_in_bind_scope(bind_ip, seed)
}

fn family_matches(seed: SocketAddr, bind_ip: Option<IpAddr>) -> bool {
    bind_ip.is_none_or(|ip| ip.is_ipv4() == seed.is_ipv4())
}

struct Probe {
    addresses: Vec<SocketAddr>,
    other_family: bool,
    next_slot: ProbeSlot,
}

impl Probe {
    fn start() -> Self {
        Self {
            addresses: Vec::new(),
            other_family: false,
            next_slot: ProbeSlot::Apex,
        }
    }

    fn select(
        &mut self,
        answers: impl IntoIterator<Item = Answer>,
        bind_ip: Option<IpAddr>,
    ) -> bool {
        self.addresses = usable_seeds(answers, bind_ip, &mut self.other_family);
        !self.addresses.is_empty()
    }

    fn into_item(self, name: String) -> Option<DialItem> {
        if !self.addresses.is_empty() {
            Some(DialItem::Candidate(Candidate {
                name,
                addresses: self.addresses,
            }))
        } else {
            self.other_family.then_some(DialItem::OtherFamily(name))
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Candidate {
    pub(super) name: String,
    pub(super) addresses: Vec<SocketAddr>,
}

impl Candidate {
    pub(super) fn select_family(&mut self, ip: IpAddr) {
        self.addresses
            .retain(|address| family_matches(*address, Some(ip)));
    }
}

#[derive(Debug)]
pub(super) enum DialItem {
    Candidate(Candidate),
    OtherFamily(String),
}

pub(super) struct DialScan {
    resolver: Resolver,
    unix_seconds: u64,
    bind_ip: Option<IpAddr>,
    cancelled: Arc<AtomicBool>,
    stop: Option<&'static AtomicBool>,
    tried: BTreeSet<String>,
    domain_errors: Vec<String>,
    source: Names,
}

enum Names {
    Explicit(std::vec::IntoIter<String>),
    Automatic(Menu),
}

impl DialScan {
    pub(super) fn new(
        resolver: Resolver,
        unix_seconds: u64,
        bind_ip: Option<IpAddr>,
        domains: Vec<String>,
        cancelled: Arc<AtomicBool>,
    ) -> io::Result<Self> {
        let source = if domains.is_empty() {
            Names::Automatic(Menu::new(unix_seconds)?)
        } else {
            Names::Explicit(domains.into_iter())
        };
        Ok(Self {
            resolver,
            unix_seconds,
            bind_ip,
            cancelled,
            stop: None,
            tried: BTreeSet::new(),
            domain_errors: Vec::new(),
            source,
        })
    }

    pub(super) fn bind_to(&mut self, ip: IpAddr) {
        self.bind_ip = Some(ip);
    }

    pub(super) fn watch_stop(&mut self, stop: &'static AtomicBool) {
        self.stop = Some(stop);
    }

    pub(super) fn cancellation(&self) -> Arc<AtomicBool> {
        self.cancelled.clone()
    }

    pub(super) fn started_at(&self) -> u64 {
        self.unix_seconds
    }

    pub(super) fn next(&mut self) -> io::Result<Option<DialItem>> {
        let cancelled = || {
            self.cancelled.load(Ordering::Relaxed)
                || self.stop.is_some_and(|stop| stop.load(Ordering::Relaxed))
        };
        while !cancelled() {
            let found = match &mut self.source {
                Names::Explicit(domains) => {
                    let Some(domain) = domains.next() else {
                        let errors = std::mem::take(&mut self.domain_errors);
                        return if errors.is_empty() {
                            Ok(None)
                        } else {
                            Err(io::Error::other(errors.join("; ")))
                        };
                    };
                    let Some(name) = registrable_domain(&domain) else {
                        self.domain_errors
                            .push(format!("invalid registrable domain {domain:?}"));
                        continue;
                    };
                    if self.tried.contains(&name) {
                        continue;
                    }
                    match probe_domain(
                        &self.resolver,
                        &name,
                        self.unix_seconds,
                        self.bind_ip,
                        false,
                        cancelled,
                        Probe::start(),
                    ) {
                        Ok(probe) => match probe.into_item(name) {
                            Some(item) => Some(item),
                            None => continue,
                        },
                        Err(error) => {
                            self.domain_errors.push(format!("{name}: {error}"));
                            continue;
                        }
                    }
                }
                Names::Automatic(menu) => {
                    menu.next(&self.resolver, self.unix_seconds, self.bind_ip, cancelled)?
                }
            };
            let Some(found) = found else {
                return Ok(None);
            };
            if cancelled() {
                break;
            }
            match found {
                DialItem::Candidate(candidate) => {
                    if let Some(candidate) = next_candidate(candidate, &mut self.tried) {
                        return Ok(Some(DialItem::Candidate(candidate)));
                    }
                }
                DialItem::OtherFamily(name) => {
                    if self.tried.insert(name.clone()) {
                        return Ok(Some(DialItem::OtherFamily(name)));
                    }
                }
            }
        }
        Ok(None)
    }
}

fn next_candidate(found: Candidate, tried: &mut BTreeSet<String>) -> Option<Candidate> {
    (!found.addresses.is_empty() && tried.insert(found.name.clone())).then_some(found)
}

struct Menu {
    period: u64,
    public: Vec<&'static str>,
    private: Vec<&'static str>,
    pair_order: Vec<usize>,
    rung: usize,
    scan: RungScan,
}

impl Menu {
    fn new(unix_seconds: u64) -> io::Result<Self> {
        let mut public = DIAL_NAMESPACES.to_vec();
        let mut private: Vec<_> = dial_private_namespaces()
            .iter()
            .map(String::as_str)
            .collect();
        shuffle(&mut public)?;
        shuffle(&mut private)?;
        Ok(Self {
            period: dial_period(unix_seconds),
            public,
            private,
            pair_order: Vec::new(),
            rung: 0,
            scan: RungScan::default(),
        })
    }

    fn next(
        &mut self,
        resolver: &Resolver,
        unix_seconds: u64,
        bind_ip: Option<IpAddr>,
        cancelled: impl Fn() -> bool + Copy + Sync,
    ) -> io::Result<Option<DialItem>> {
        while self.rung < 4 && !cancelled() {
            let band = if self.rung.is_multiple_of(2) {
                &self.public
            } else {
                &self.private
            };
            let singles = self.rung < 2;
            if !singles && self.pair_order.is_empty() {
                self.pair_order =
                    (0..dial_menu_pairs(self.period, DIAL_NAMESPACES[0]).len()).collect();
                shuffle(&mut self.pair_order)?;
            }
            let count = if singles {
                band.len()
            } else {
                band.len() * self.pair_order.len()
            };
            let found =
                self.scan
                    .next(resolver, unix_seconds, bind_ip, cancelled, count, |index| {
                        if singles {
                            dial_single_word_name(self.period, band[index])
                        } else {
                            let namespace = band[index % band.len()];
                            let left = self.pair_order[index / band.len()];
                            let pair = dial_menu_pairs(self.period, namespace)
                                .nth(left)
                                .expect("menu index in range");
                            menu_name(namespace, pair)
                        }
                    })?;
            if found.is_some() {
                return Ok(found);
            }
            self.rung += 1;
            self.scan = RungScan::default();
        }
        Ok(None)
    }
}

#[derive(Default)]
struct RungScan {
    next: usize,
    found: VecDeque<(String, Probe)>,
    saw_reply: bool,
}

impl RungScan {
    fn next(
        &mut self,
        resolver: &Resolver,
        unix_seconds: u64,
        bind_ip: Option<IpAddr>,
        cancelled: impl Fn() -> bool + Copy + Sync,
        count: usize,
        name_at: impl Fn(usize) -> String + Sync,
    ) -> io::Result<Option<DialItem>> {
        while let Some((name, mut probe)) = self.found.pop_front() {
            let had_addresses = !probe.addresses.is_empty();
            probe
                .addresses
                .retain(|&address| address_fits_bind(address, bind_ip, &mut probe.other_family));
            if had_addresses && probe.addresses.is_empty() {
                // This result was queued before the ring chose its family.
                // Resume after the slot that yielded it, without querying it again.
                probe = probe_domain(
                    resolver,
                    &name,
                    unix_seconds,
                    bind_ip,
                    true,
                    cancelled,
                    probe,
                )?;
            }
            if let Some(item) = probe.into_item(name) {
                return Ok(Some(item));
            }
        }
        let next = AtomicUsize::new(self.next);
        let found = Mutex::new(VecDeque::new());
        let pause = AtomicBool::new(false);
        let saw_reply = AtomicBool::new(self.saw_reply);
        let first_error = OnceLock::new();
        std::thread::scope(|scope| {
            for _ in 0..(count - self.next).min(SCAN_WORKERS) {
                scope.spawn(|| {
                    while !cancelled() && !pause.load(Ordering::Relaxed) {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        if index >= count {
                            break;
                        }
                        let name = name_at(index);
                        if registrable_domain(&name).as_deref() != Some(name.as_str()) {
                            continue;
                        }
                        match probe_domain(
                            resolver,
                            &name,
                            unix_seconds,
                            bind_ip,
                            true,
                            cancelled,
                            Probe::start(),
                        ) {
                            Ok(probe) => {
                                saw_reply.store(true, Ordering::Relaxed);
                                if !probe.addresses.is_empty() || probe.other_family {
                                    found.lock().unwrap().push_back((name, probe));
                                    pause.store(true, Ordering::Relaxed);
                                }
                            }
                            Err(error) => {
                                let _ = first_error.set(error);
                            }
                        }
                    }
                });
            }
        });
        self.next = next.into_inner().min(count);
        self.saw_reply = saw_reply.into_inner();
        self.found = found.into_inner().unwrap();
        if !self.saw_reply
            && let Some(error) = first_error.into_inner()
        {
            return Err(error);
        }
        Ok(self
            .found
            .pop_front()
            .and_then(|(name, probe)| probe.into_item(name)))
    }
}

fn shuffle<T>(values: &mut [T]) -> io::Result<()> {
    for upper in (1..values.len()).rev() {
        let mut entropy = [0; 8];
        OsEntropy
            .fill(&mut entropy)
            .map_err(|_| io::Error::other("dial scan entropy unavailable"))?;
        let selected = (u64::from_be_bytes(entropy) % (upper as u64 + 1)) as usize;
        values.swap(upper, selected);
    }
    Ok(())
}

fn menu_name(namespace: &str, (first, second): (u16, u16)) -> String {
    let first = dial_word(first).expect("first 11-bit menu index");
    let second = dial_word(second).expect("second 11-bit menu index");
    format!("{first}-{second}.{namespace}")
}

fn invalid_input(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

pub(super) fn format_dial_info(
    unix_seconds: u64,
    domain: Option<&str>,
    namespace: Option<&str>,
) -> io::Result<String> {
    let domain = domain
        .map(|name| {
            registrable_domain(name)
                .ok_or_else(|| invalid_input(format!("invalid registrable domain {name:?}")))
        })
        .transpose()?;
    let namespace = namespace
        .map(|suffix| {
            normalize_dial_namespace(suffix)
                .ok_or_else(|| invalid_input(format!("invalid DNS suffix {suffix:?}")))
        })
        .transpose()?;
    let suffixes = DIAL_NAMESPACES.into_iter().chain(
        namespace
            .as_deref()
            .filter(|suffix| !DIAL_NAMESPACES.contains(suffix)),
    );
    let current = dial_period(unix_seconds);
    let mut text = format!("Bootstrap dial periods ({DIAL_PERIOD_HOURS} hours each)\n");
    if let Some(domain) = &domain {
        writeln!(text, "Registrable domain: {domain}").unwrap();
    }
    writeln!(text, "Example TXT: airgraph1 <ip:port>").unwrap();
    for period in [current, current + 1] {
        writeln!(
            text,
            "\nPeriod {period} ({}), target T = {}",
            if period == current { "current" } else { "next" },
            dial_target(period),
        )
        .unwrap();
        if let Some(domain) = &domain {
            let derived = dial_subdomain(period, domain).ok_or_else(|| {
                invalid_input(format!(
                    "derived DNS name would exceed the DNS length limit for {domain:?}"
                ))
            })?;
            writeln!(text, "  Derived subdomain: {derived}").unwrap();
        }
        for suffix in suffixes.clone() {
            writeln!(
                text,
                "  {suffix} single word: {}",
                dial_single_word_name(period, suffix)
            )
            .unwrap();
            for pair in dial_menu_pairs(period, suffix).take(10) {
                writeln!(text, "    {}", menu_name(suffix, pair)).unwrap();
            }
        }
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_name_counts_as_tried_only_after_a_usable_answer_is_yielded() {
        let mut tried = BTreeSet::new();
        let name = "example.org".to_string();
        assert!(
            next_candidate(
                Candidate {
                    name: name.clone(),
                    addresses: vec![]
                },
                &mut tried
            )
            .is_none()
        );
        let candidate = || Candidate {
            name: name.clone(),
            addresses: vec!["127.0.0.1:1700".parse().unwrap()],
        };
        assert_eq!(next_candidate(candidate(), &mut tried), Some(candidate()));
        assert!(next_candidate(candidate(), &mut tried).is_none());
    }
}
