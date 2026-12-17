//! Bootstrap seed selection and the volunteer record helper.

use crate::dns::{Answer, Kind, Reply, Resolver};
use airgraph_core::contract::Entropy;
use airgraph_core::dial::{
    DEFAULT_DIAL_PORT, DIAL_NAMESPACES, DIAL_PERIOD_HOURS, dial_menu_pairs, dial_period,
    dial_private_namespaces, dial_single_word_name, dial_subdomain, dial_target, dial_word,
    in_previous_period_grace, normalize_dial_namespace, parse_dial_txt_record, registrable_domain,
};
use airgraph_transport::driver::OsEntropy;
use std::collections::BTreeSet;
use std::fmt::Write;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const SCAN_WORKERS: usize = 16;

pub(super) fn resolve_domain_seeds(
    resolver: &Resolver,
    domain: &str,
    unix_seconds: u64,
    bind_ip: Option<IpAddr>,
) -> io::Result<Vec<SocketAddr>> {
    let domain = registrable_domain(domain)
        .ok_or_else(|| invalid_input(format!("invalid registrable domain {domain:?}")))?;
    probe_domain(resolver, &domain, unix_seconds, bind_ip, false, || false)
}

fn probe_domain(
    resolver: &Resolver,
    domain: &str,
    unix_seconds: u64,
    bind_ip: Option<IpAddr>,
    skip_missing_apex: bool,
    cancelled: impl Fn() -> bool,
) -> io::Result<Vec<SocketAddr>> {
    let mut observed_reply = false;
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
    let apex = lookup(domain, Kind::Txt);
    let missing = apex.name_missing;
    let found = usable_seeds(apex.answers, bind_ip);
    if !found.is_empty() || (skip_missing_apex && missing) {
        return Ok(found);
    }

    let current = dial_period(unix_seconds);
    let previous = in_previous_period_grace(unix_seconds).then(|| current - 1);
    for period in std::iter::once(current).chain(previous) {
        let Some(derived) = dial_subdomain(period, domain) else {
            continue;
        };
        let a = lookup(&derived, Kind::A);
        if skip_missing_apex && a.name_missing {
            continue;
        }
        let mut addresses = [(Kind::A, a), (Kind::Aaaa, lookup(&derived, Kind::Aaaa))];
        discard_wildcard_addresses(domain, &mut addresses, &mut lookup)?;
        let found = usable_seeds(
            addresses.into_iter().flat_map(|(_, reply)| reply.answers),
            bind_ip,
        );
        if !found.is_empty() {
            return Ok(found);
        }
        let found = usable_seeds(lookup(&derived, Kind::Txt).answers, bind_ip);
        if !found.is_empty() {
            return Ok(found);
        }
    }
    if !observed_reply && let Some(error) = last_error {
        return Err(error);
    }
    Ok(Vec::new())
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
        .filter(|seed| {
            !seed.ip().is_unspecified() && bind_ip.is_none_or(|ip| ip.is_ipv4() == seed.is_ipv4())
        })
        .collect()
}

pub(super) fn scan_dial_seeds(
    resolver: &Resolver,
    unix_seconds: u64,
    bind_ip: Option<IpAddr>,
) -> io::Result<Vec<SocketAddr>> {
    let period = dial_period(unix_seconds);
    let mut public = DIAL_NAMESPACES.to_vec();
    let mut private: Vec<_> = dial_private_namespaces()
        .iter()
        .map(String::as_str)
        .collect();
    shuffle(&mut public)?;
    shuffle(&mut private)?;
    let bands = [&public[..], &private[..]];
    for band in bands {
        let found = scan_rung(resolver, unix_seconds, bind_ip, band.len(), |index| {
            dial_single_word_name(period, band[index])
        })?;
        if !found.is_empty() {
            return Ok(found);
        }
    }

    let mut pair_order: Vec<_> = (0..dial_menu_pairs(period, DIAL_NAMESPACES[0]).len()).collect();
    shuffle(&mut pair_order)?;
    for band in bands {
        let found = scan_rung(
            resolver,
            unix_seconds,
            bind_ip,
            band.len() * pair_order.len(),
            |index| {
                let namespace = band[index % band.len()];
                let left = pair_order[index / band.len()];
                let pair = dial_menu_pairs(period, namespace)
                    .nth(left)
                    .expect("menu index in range");
                menu_name(namespace, pair)
            },
        )?;
        if !found.is_empty() {
            return Ok(found);
        }
    }
    Ok(Vec::new())
}

fn scan_rung(
    resolver: &Resolver,
    unix_seconds: u64,
    bind_ip: Option<IpAddr>,
    count: usize,
    name_at: impl Fn(usize) -> String + Sync,
) -> io::Result<Vec<SocketAddr>> {
    let next = AtomicUsize::new(0);
    let result = OnceLock::new();
    let saw_reply = AtomicBool::new(false);
    let first_error = OnceLock::new();
    std::thread::scope(|scope| {
        for _ in 0..count.min(SCAN_WORKERS) {
            scope.spawn(|| {
                let cancelled = || result.get().is_some();
                while !cancelled() {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    if index >= count {
                        break;
                    }
                    let name = name_at(index);
                    if registrable_domain(&name).as_deref() != Some(name.as_str()) {
                        continue;
                    }
                    match probe_domain(resolver, &name, unix_seconds, bind_ip, true, cancelled) {
                        Ok(seeds) => {
                            saw_reply.store(true, Ordering::Relaxed);
                            if !seeds.is_empty() {
                                let _ = result.set(seeds);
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
    if !saw_reply.into_inner()
        && let Some(error) = first_error.into_inner()
    {
        return Err(error);
    }
    Ok(result.into_inner().unwrap_or_default())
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
