//! Sans-I/O bootstrap dial derivations and record grammar (SPEC 2.1).

use airgraph_crypto::digest::hash_canonical;
use airgraph_wire::codec::Value;
use airgraph_wire::v0::{MAX_EPOCH_HOURS, NETWORK_EPOCH_HOURS};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::LazyLock;

pub const DIAL_PERIOD_HOURS: u64 = MAX_EPOCH_HOURS;
pub const DIAL_NAMESPACES: [&str; 3] = ["com", "net", "org"];
pub const DEFAULT_DIAL_PORT: u16 = 1700;
const PERIOD_SECONDS: u64 = DIAL_PERIOD_HOURS * 3600;
const WORDLIST: &str = include_str!("dial/bip39_en.txt");
const PUBLIC_SUFFIX_LIST: &str = include_str!("dial/public_suffix_list.dat");
const WORD_COUNT: u16 = 2048;
static WORDS: LazyLock<Vec<&'static str>> = LazyLock::new(|| WORDLIST.lines().collect());
static SUFFIXES: LazyLock<PublicSuffixes> = LazyLock::new(parse_public_suffixes);

#[derive(Default)]
struct PublicSuffixes {
    exact: BTreeSet<String>,
    wildcard: BTreeSet<String>,
    exception: BTreeSet<String>,
    private: Vec<String>,
}

/// Dial period at the given Unix timestamp in seconds.
pub fn dial_period(unix_seconds: u64) -> u64 {
    unix_seconds / PERIOD_SECONDS
}

pub fn in_previous_period_grace(unix_seconds: u64) -> bool {
    dial_period(unix_seconds) != 0 && unix_seconds % PERIOD_SECONDS < NETWORK_EPOCH_HOURS * 3600
}

/// M1 accepts ASCII DNS labels, including previously encoded A-labels.
pub fn normalize_dial_domain(domain: &str) -> Option<String> {
    let name = normalize_dial_namespace(domain)?;
    name.contains('.').then_some(name)
}

/// A DNS suffix can also be a single label. Unicode input must already be
/// supplied as A-labels until the shared UTS-46 processing is pinned.
pub fn normalize_dial_namespace(namespace: &str) -> Option<String> {
    let name = namespace.strip_suffix('.').unwrap_or(namespace);
    (name.len() <= 253 && name.split('.').all(valid_domain_label))
        .then(|| name.to_ascii_lowercase())
}

/// One label above the longest matching public suffix. An exception wins
/// over other rules and drops its leftmost label from the suffix.
pub fn registrable_domain(domain: &str) -> Option<String> {
    let domain = normalize_dial_domain(domain)?;
    let mut starts = domain
        .match_indices('.')
        .map(|(index, _)| index + 1)
        .rev()
        .chain(std::iter::once(0))
        .peekable();
    let mut shorter_suffix = "";
    let mut registrable_start = None;
    while let Some(start) = starts.next() {
        let suffix = &domain[start..];
        if SUFFIXES.exception.contains(suffix) {
            return Some(suffix.to_owned());
        }
        if shorter_suffix.is_empty() // PSL's implicit * rule
            || SUFFIXES.exact.contains(suffix)
            || SUFFIXES.wildcard.contains(shorter_suffix)
        {
            registrable_start = starts.peek().copied();
        }
        shorter_suffix = suffix;
    }
    registrable_start.map(|start| domain[start..].to_owned())
}

/// Exact PRIVATE-section suffixes in the pinned PSL, normalized to DNS ASCII.
pub fn dial_private_namespaces() -> &'static [String] {
    &SUFFIXES.private
}

fn parse_public_suffixes() -> PublicSuffixes {
    let mut rules = PublicSuffixes::default();
    let mut private_section = false;
    for line in PUBLIC_SUFFIX_LIST.lines() {
        let line = line.trim();
        match line {
            "// ===BEGIN PRIVATE DOMAINS===" => private_section = true,
            "// ===END PRIVATE DOMAINS===" => private_section = false,
            _ if line.is_empty() || line.starts_with("//") => {}
            _ => {
                if let Some(suffix) = line.strip_prefix("*.") {
                    rules.wildcard.insert(ascii_psl_rule(suffix));
                } else if let Some(suffix) = line.strip_prefix('!') {
                    rules.exception.insert(ascii_psl_rule(suffix));
                } else {
                    let suffix = ascii_psl_rule(line);
                    if private_section {
                        rules.private.push(suffix.clone());
                    }
                    rules.exact.insert(suffix);
                }
            }
        }
    }
    rules.private.sort_unstable();
    rules.private.dedup();
    rules
}

fn ascii_psl_rule(rule: &str) -> String {
    if rule.is_ascii() {
        return rule.to_ascii_lowercase();
    }
    rule.split('.')
        .map(|label| {
            if label.is_ascii() {
                label.to_ascii_lowercase()
            } else {
                punycode_psl_label(label)
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

// RFC 3492 Bootstring parameters for the already-normalized U-labels in
// the pinned PSL. No user-supplied Unicode enters this encoder.
fn punycode_psl_label(label: &str) -> String {
    const BASE: u64 = 36;
    const DIGITS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let points: Vec<_> = label.chars().map(|ch| u64::from(u32::from(ch))).collect();
    let mut encoded = String::from("xn--");
    encoded.extend(
        label
            .chars()
            .filter(char::is_ascii)
            .map(|ch| ch.to_ascii_lowercase()),
    );
    let basic = encoded.len() - "xn--".len();
    if basic != 0 {
        encoded.push('-');
    }
    let mut handled = basic;
    let (mut next, mut delta, mut bias) = (128, 0, 72);
    while handled < points.len() {
        let point = points
            .iter()
            .copied()
            .filter(|&point| point >= next)
            .min()
            .expect("an unencoded code point remains");
        delta += (point - next) * (handled as u64 + 1);
        next = point;
        for &point in &points {
            if point < next {
                delta += 1;
            } else if point == next {
                let mut remainder = delta;
                for k in (BASE..).step_by(BASE as usize) {
                    let threshold = k.saturating_sub(bias).clamp(1, 26);
                    if remainder < threshold {
                        break;
                    }
                    let digit = threshold + (remainder - threshold) % (BASE - threshold);
                    encoded.push(char::from(DIGITS[digit as usize]));
                    remainder = (remainder - threshold) / (BASE - threshold);
                }
                encoded.push(char::from(DIGITS[remainder as usize]));
                handled += 1;
                bias = adapt_punycode_bias(delta, handled as u64, handled == basic + 1);
                delta = 0;
            }
        }
        delta += 1;
        next += 1;
    }
    encoded
}

fn adapt_punycode_bias(delta: u64, points: u64, first: bool) -> u64 {
    let mut delta = delta / if first { 700 } else { 2 };
    delta += delta / points;
    let mut k = 0;
    while delta > 455 {
        delta /= 35;
        k += 36;
    }
    k + (36 * delta) / (delta + 38)
}

fn valid_domain_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn top11(hash: [u8; 32]) -> u16 {
    (u16::from(hash[0]) << 3) | (u16::from(hash[1]) >> 5)
}

fn hash_index<const N: usize>(fields: [Value; N]) -> u16 {
    top11(hash_canonical(&Value::Array(fields.into())).expect("explicit canonical array"))
}

pub fn dial_target(period: u64) -> u16 {
    hash_index([
        Value::Text("airgraph:dial-period:v0".into()),
        Value::Uint(period),
    ])
}

pub fn dial_namespace_index(namespace: &str) -> u16 {
    hash_index([
        Value::Text("airgraph:dial-ns:v0".into()),
        Value::Text(namespace.into()),
    ])
}

fn label_indices(period: u64, normalized: &str) -> [u16; 3] {
    [1, 2, 3].map(|index| {
        hash_index([
            Value::Text("airgraph:dial-label:v0".into()),
            Value::Uint(period),
            Value::Text(normalized.into()),
            Value::Uint(index),
        ])
    })
}

pub fn dial_labels(period: u64, domain: &str) -> Option<[u16; 3]> {
    Some(label_indices(period, &registrable_domain(domain)?))
}

pub fn dial_subdomain(period: u64, domain: &str) -> Option<String> {
    let domain = registrable_domain(domain)?;
    let [first, second, third] = label_indices(period, &domain).map(word_at);
    let name = format!("{first}-{second}-{third}.{domain}");
    (name.len() <= 253).then_some(name)
}

pub fn dial_word(index: u16) -> Option<&'static str> {
    WORDS.get(usize::from(index)).copied()
}

fn word_at(index: u16) -> &'static str {
    dial_word(index).expect("11-bit index in the canonical BIP-39 wordlist")
}

pub fn dial_single_word_name(period: u64, namespace: &str) -> String {
    format!("{}.{namespace}", word_at(dial_target(period)))
}

/// The unique second index for each first index, in ascending first-index order.
pub fn dial_menu_pairs(period: u64, namespace: &str) -> impl ExactSizeIterator<Item = (u16, u16)> {
    let residue = i32::from(dial_target(period)) - i32::from(dial_namespace_index(namespace));
    (0..WORD_COUNT).map(move |first| {
        let second = (residue - i32::from(first)).rem_euclid(i32::from(WORD_COUNT));
        (first, second as u16)
    })
}

/// Parse one TXT RR after its character strings were joined by the DNS caller.
/// An invalid token invalidates the entire record.
pub fn parse_dial_txt_record(record: &[u8]) -> Option<Vec<SocketAddr>> {
    let addresses = std::str::from_utf8(record)
        .ok()?
        .strip_prefix("airgraph1 ")?;
    addresses.split(' ').map(parse_dial_address).collect()
}

fn parse_dial_address(token: &str) -> Option<SocketAddr> {
    let (ip, port) = if let Some(bracketed) = token.strip_prefix('[') {
        let (text, suffix) = bracketed.split_once(']')?;
        let ip = text.parse::<Ipv6Addr>().ok()?;
        if ip.to_string() != text {
            return None;
        }
        let port = if suffix.is_empty() {
            None
        } else {
            Some(suffix.strip_prefix(':')?)
        };
        (IpAddr::V6(ip), port)
    } else {
        let (text, port) = token
            .split_once(':')
            .map_or((token, None), |(ip, port)| (ip, Some(port)));
        (IpAddr::V4(text.parse::<Ipv4Addr>().ok()?), port)
    };
    let port = match port {
        Some(port) if port.bytes().all(|byte| byte.is_ascii_digit()) => port.parse::<u16>().ok()?,
        Some(_) => return None,
        None => DEFAULT_DIAL_PORT,
    };
    (port != 0 && !ip.to_canonical().is_unspecified()).then_some(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::process::Command;

    #[test]
    fn canonical_bip39_words() {
        assert_eq!(WORDLIST.lines().count(), usize::from(WORD_COUNT));
        verify_snapshot(
            "bip39_en.txt",
            WORDLIST,
            "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda",
        );
        assert_eq!(dial_word(0), Some("abandon"));
        assert_eq!(dial_word(2047), Some("zoo"));
        assert_eq!(dial_word(2048), None);
    }

    fn verify_snapshot(filename: &str, contents: &str, expected: &str) {
        // Use the platform SHA-256 utility to keep even the test dependency
        // graph unchanged. Check both the source bytes and the embedded bytes.
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src/dial")
            .join(filename);
        assert_eq!(std::fs::read(&path).unwrap(), contents.as_bytes());
        let options = if cfg!(windows) {
            &["certutil", "-hashfile"][..]
        } else if cfg!(target_os = "macos") {
            &["shasum", "-a", "256"][..]
        } else {
            &["sha256sum"][..]
        };
        let mut command = Command::new(options[0]);
        command.args(&options[1..]).arg(path);
        if cfg!(windows) {
            command.arg("SHA256");
        }
        let output = command.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let output = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.lines().any(|line| {
                line.split_ascii_whitespace()
                    .next()
                    .is_some_and(|hex| hex.eq_ignore_ascii_case(expected))
                    || line
                        .split_ascii_whitespace()
                        .collect::<String>()
                        .eq_ignore_ascii_case(expected)
            }),
            "{output}"
        );
    }

    #[test]
    fn pinned_public_suffix_list_supplies_all_exact_private_namespaces() {
        verify_snapshot(
            "public_suffix_list.dat",
            PUBLIC_SUFFIX_LIST,
            "24b79d731bb0d296171c513aed2e89c3163cb74a177b14d2b27f006e8ce00936",
        );
        let suffixes = dial_private_namespaces();
        assert_eq!(suffixes.len(), 3032);
        let unique: BTreeSet<_> = suffixes.iter().collect();
        assert_eq!(suffixes.len(), unique.len());
        assert!(suffixes.iter().all(|suffix| {
            suffix.split('.').all(valid_domain_label) && suffix == &suffix.to_ascii_lowercase()
        }));
        assert!(suffixes.iter().any(|suffix| suffix.starts_with("xn--")));
        let private = suffixes
            .iter()
            .find(|suffix| !suffix.starts_with("xn--"))
            .unwrap();
        assert_eq!(registrable_domain(private), None);
        let site = format!("sample.{private}");
        assert_eq!(
            registrable_domain(&format!("www.{site}")).as_deref(),
            Some(site.as_str())
        );
    }

    #[test]
    fn registrable_domain_applies_exact_wildcard_exception_and_default_rules() {
        for (input, expected) in [
            ("WWW.Example.CO.UK.", Some("example.co.uk")),
            ("co.uk", None),
            ("a.b.ck", Some("a.b.ck")),
            ("b.ck", None),
            ("shop.www.ck", Some("www.ck")),
            ("a.b.unlisted", Some("b.unlisted")),
            (
                "www.xn--85x722f.xn--55qx5d.cn",
                Some("xn--85x722f.xn--55qx5d.cn"),
            ),
            ("xn--55qx5d.cn", None),
            ("bad..org", None),
        ] {
            assert_eq!(registrable_domain(input).as_deref(), expected, "{input}");
        }
    }

    #[test]
    fn extracts_exactly_the_high_eleven_bits_in_network_order() {
        let mut hash = [0xff; 32];
        assert_eq!(top11(hash), 2047);
        hash[0] = 0x81;
        hash[1] = 0x5f;
        assert_eq!(top11(hash), 0x40a);
        hash[1] = 0x40;
        assert_eq!(top11(hash), 0x40a);
        assert_eq!(top11([0; 32]), 0);
    }

    #[test]
    fn period_and_grace_are_half_open() {
        let turn = 8192 * 3600;
        let grace = 64 * 3600;
        assert_eq!(dial_period(0), 0);
        assert_eq!(dial_period(turn - 1), 0);
        assert_eq!(dial_period(turn), 1);
        assert_eq!(dial_period(2 * turn), 2);
        assert!(!in_previous_period_grace(0));
        assert!(!in_previous_period_grace(turn - 1));
        assert!(in_previous_period_grace(turn));
        assert!(in_previous_period_grace(turn + grace - 1));
        assert!(!in_previous_period_grace(turn + grace));
        assert!(in_previous_period_grace(2 * turn));
    }

    #[test]
    fn normalizes_only_ascii_dns_names() {
        assert_eq!(
            normalize_dial_domain("EXample.ORG.").as_deref(),
            Some("example.org")
        );
        assert_eq!(
            normalize_dial_domain("XN--BCHER-KVA.ORG").as_deref(),
            Some("xn--bcher-kva.org")
        );
        for invalid in [
            "",
            ".",
            "example",
            " example.org",
            "example.org..",
            "a..org",
            "-a.org",
            "a-.org",
            "a_b.org",
            "bücher.org",
        ] {
            assert_eq!(normalize_dial_domain(invalid), None, "{invalid}");
        }
        assert_eq!(
            normalize_dial_domain(&format!("{}.org", "a".repeat(64))),
            None
        );
        let name = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        assert_eq!(
            normalize_dial_domain(&format!("{name}.")).as_deref(),
            Some(name.as_str())
        );
        assert_eq!(normalize_dial_domain(&format!("{name}d")), None);
    }

    #[test]
    fn dial_hashes_match_independent_cbor_and_blake2b_vectors() {
        // Independent canonical CBOR and Python hashlib.blake2b(digest_size=32).
        assert_eq!(dial_target(0), 1230);
        assert_eq!(dial_target(1), 497);
        assert_eq!(dial_target(24), 269);
        for (namespace, expected) in DIAL_NAMESPACES.into_iter().zip([954, 1200, 1408]) {
            assert_eq!(dial_namespace_index(namespace), expected);
        }
        assert_eq!(dial_labels(0, "example.org"), Some([483, 1804, 1631]));
        assert_eq!(dial_labels(1, "EXample.ORG."), Some([1051, 1724, 1379]));
        assert_eq!(dial_labels(24, "example.org"), Some([421, 1316, 1102]));
        assert_eq!(dial_labels(0, "example..org"), None);
        assert_eq!(
            dial_subdomain(1, "WWW.EXample.ORG.").as_deref(),
            Some("lock-stuff-property.example.org")
        );
        assert_eq!(dial_subdomain(1, "bad..org"), None);
        assert_eq!(dial_single_word_name(24, "com"), "canvas.com");
    }

    #[test]
    fn menu_contains_all_ordered_pairs_for_exact_euclidean_residue() {
        for period in [0, 1, 24] {
            for namespace in DIAL_NAMESPACES {
                let pairs: Vec<_> = dial_menu_pairs(period, namespace).collect();
                assert_eq!(pairs.len(), 2048);
                let mut right = BTreeSet::new();
                for (index, (first, second)) in pairs.into_iter().enumerate() {
                    assert_eq!(usize::from(first), index);
                    assert!(second < WORD_COUNT && right.insert(second));
                    assert_eq!(
                        (first + second + dial_namespace_index(namespace)) % WORD_COUNT,
                        dial_target(period)
                    );
                }
            }
        }
        assert_eq!(dial_menu_pairs(24, "org").next(), Some((0, 909)));
    }

    #[test]
    fn txt_record_accepts_canonical_addresses_and_both_port_forms() {
        let parsed = parse_dial_txt_record(
            b"airgraph1 192.0.2.1 198.51.100.2:1 [2001:db8::1] [2001:db8::2]:65535 [::ffff:192.0.2.1]",
        ).unwrap();
        let expected = [
            "192.0.2.1:1700",
            "198.51.100.2:1",
            "[2001:db8::1]:1700",
            "[2001:db8::2]:65535",
            "[::ffff:192.0.2.1]:1700",
        ];
        assert_eq!(
            parsed,
            expected.map(|text| text.parse::<SocketAddr>().unwrap())
        );
    }

    #[test]
    fn rejects_entire_txt_record_for_bad_grammar_or_address() {
        for invalid in [
            "",
            "airgraph1",
            "airgraph1 ",
            "AIRGRAPH1 192.0.2.1",
            "airgraph1  192.0.2.1",
            " airgraph1 192.0.2.1",
            "airgraph1 192.0.2.1 ",
            "airgraph1\t192.0.2.1",
            "airgraph1 192.0.2.1\n198.51.100.1",
            "airgraph1 192.0.2.1 bad",
            "airgraph1 192.000.2.1",
            "airgraph1 192.0.2",
            "airgraph1 192.0.2.256",
            "airgraph1 0.0.0.0",
            "airgraph1 192.0.2.1:0",
            "airgraph1 192.0.2.1:65536",
            "airgraph1 192.0.2.1:+1",
            "airgraph1 192.0.2.1:",
            "airgraph1 2001:db8::1",
            "airgraph1 [::]",
            "airgraph1 [::ffff:0.0.0.0]",
            "airgraph1 [2001:DB8::1]",
            "airgraph1 [2001:0db8::1]",
            "airgraph1 [2001:db8:0:0:0:0:0:1]",
            "airgraph1 [fe80::1%eth0]",
            "airgraph1 [2001:db8::1]1700",
            "airgraph1 [2001:db8::1]:0",
            "airgraph1 [2001:db8::1]:",
        ] {
            assert_eq!(
                parse_dial_txt_record(invalid.as_bytes()),
                None,
                "{invalid:?}"
            );
        }
        assert_eq!(parse_dial_txt_record(b"airgraph1 192.0.2.1 \xff"), None);
    }
}
