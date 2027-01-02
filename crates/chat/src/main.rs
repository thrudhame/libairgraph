use airgraph_chat_contacts::{Contacts, FILE_NAME, Id, hex};
use airgraph_core::contract::{CommandId, CommandRejection};
use airgraph_core::identity::{author_fingerprint, decode_contact_card};
use airgraph_core::opening::PrekeyPolicy;
use airgraph_transport::blocking::{
    BlockingError, BlockingNode, BlockingOptions, BlockingRing, ReaderLevers, RecoveredNetwork,
    ShelfLimit,
};
use airgraph_transport::driver::{DriverError, Output, OwnedEvent, SystemClock};
use airgraph_transport::provision::provision_fresh_kit;
use airgraph_transport::udp::{SocketError, SocketOperation, destination_in_bind_scope};
#[cfg(test)]
use airgraph_transport::{ContactOriginInfo, KnockInfo};
use airgraph_transport::{
    ContactRole, ConversationCapability, ConversationState, KnockTerms, Knocks, MoverError,
    NodeEvent,
};
use clap::Parser;
use history::{Append, Direction, Log, PendingSends, Record};
use mode::Mode;
#[cfg(test)]
use prompt::Key;
use prompt::{EditAction, InputEvent, PromptEditor};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

mod desktop;
mod dial;
mod discovery;
mod dns;
#[cfg(test)]
mod first_contact_tests;
mod history;
mod local_time;
mod mode;
mod probe;
#[path = "../../cli/src/profiles.rs"]
mod profiles;
mod prompt;
mod render;
mod startup;

const POLL: Duration = Duration::from_millis(25);
const DEFAULT_HISTORY_COUNT: usize = 20;
const HELP: &str = "/list | /card | /connect <airgraph1:...> [intro...] | /knocks | /cancel <request ID or unique hex prefix> | /accept <knock ID or unique hex prefix> | /open <target> | /send <target> <text> | /history [n] | /name <conversation ID or unique hex prefix> <nickname> | /probe [n] | /activity | /help | /quit";
const HUB_HELP: &str = "Startup options: --distribution-centre (tenant every floor shelf) | --shelf-limit <BYTES|disk> | --no-input (plain output until interrupted) | --activity (local box activity)";
const CONTACT_WINDOW_HOURS: u64 = airgraph_wire::v0::NETWORK_EPOCH_HOURS;
static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Parser)]
#[command(version, about = "Run an Airgraph chat participant")]
struct Args {
    /// Data directory to open or initialize (default: beside the binary).
    #[arg(long)]
    data: Option<PathBuf>,
    /// Seed address or hostname and UDP port; repeat as needed. Overrides sticker domains.
    #[arg(long, value_name = "ADDR:PORT")]
    seed: Vec<String>,
    /// Discover seeds from a sticker domain; repeat as needed.
    #[arg(long, value_name = "DOMAIN")]
    domain: Vec<String>,
    /// Query this DNS server instead of the system nameservers.
    #[arg(long, value_name = "IP:PORT")]
    dns: Option<SocketAddr>,
    /// Print volunteer DNS names and records for the current and next period.
    #[arg(long, value_name = "DOMAIN", num_args = 0..=1)]
    dial_info: Option<Option<String>>,
    /// Include an additional DNS suffix in --dial-info.
    #[arg(long, value_name = "SUFFIX", requires = "dial_info")]
    namespace: Option<String>,
    /// Override the local address selected from the route to a seed or the default bind.
    #[arg(long)]
    ip: Option<IpAddr>,
    /// Local UDP port. Otherwise reuse port.txt, or let the OS pick a free port and save it there.
    /// If the saved port is taken, pick and save a new one. Pass --port for hubs and bootstrap dial publication.
    #[arg(long)]
    port: Option<NonZeroU16>,
    /// Reader profile; established conversations use their authenticated clocks.
    #[arg(long, default_value = "relaxed", value_parser = profiles::PROFILE_NAMES)]
    profile: String,
    /// Emit timestamped diagnostic observations to stderr (no message text).
    #[arg(long)]
    trace: bool,
    /// Collect local box activity for /activity in plain mode.
    #[arg(long)]
    activity: bool,
    /// Use line-oriented input and output, even on a terminal.
    #[arg(long, conflicts_with = "interactive")]
    plain: bool,
    /// Open recovered local state before selecting a network (desktop protocol).
    #[arg(long, requires = "plain", conflicts_with = "no_input")]
    local_first: bool,
    /// Show the terminal prompt, even when input or output is redirected.
    #[arg(long)]
    interactive: bool,
    /// Maximum shelf size in bytes, or disk to use available filesystem space.
    #[arg(long, value_name = "BYTES|disk", value_parser = parse_shelf_limit)]
    shelf_limit: Option<ShelfLimit>,
    /// Pull, hold and serve every shelf at the configured floor.
    #[arg(long)]
    distribution_centre: bool,
    /// Serve without reading standard input; interrupt to stop.
    #[arg(long, conflicts_with = "interactive")]
    no_input: bool,
}

fn parse_shelf_limit(value: &str) -> std::result::Result<ShelfLimit, &'static str> {
    if value == "disk" {
        return Ok(ShelfLimit::Disk);
    }
    value
        .parse::<std::num::NonZeroU64>()
        .map(|bytes| ShelfLimit::Fixed(bytes.get()))
        .map_err(|_| "expected a positive byte count or disk")
}

#[derive(PartialEq, Debug)]
enum Input<'a> {
    Activity,
    List,
    Card,
    Connect(&'a str, Option<&'a str>),
    Knocks,
    Cancel(&'a str),
    Accept(&'a str),
    Open(&'a str),
    Send(Cow<'a, str>, &'a str),
    History(usize),
    Name(&'a str, &'a str),
    Probe(u32),
    Help,
    Quit,
    Ignore,
    Publish(&'a str),
}

fn input(line: &str) -> std::result::Result<Input<'_>, &'static str> {
    let command = line.trim();
    let (word, args) = command
        .split_once(char::is_whitespace)
        .unwrap_or((command, ""));
    let args = args.trim_start();
    match (word, args) {
        ("", _) => Ok(Input::Ignore),
        ("/list", "") => Ok(Input::List),
        ("/card", "") => Ok(Input::Card),
        ("/knocks", "") => Ok(Input::Knocks),
        ("/activity", "") => Ok(Input::Activity),
        ("/cancel", selector) if is_hex_prefix(selector) => Ok(Input::Cancel(selector)),
        ("/cancel", _) => Err("Usage: /cancel <request ID or unique hex prefix>"),
        ("/accept", selector) if is_hex_prefix(selector) => Ok(Input::Accept(selector)),
        ("/accept", _) => Err("Usage: /accept <knock ID or unique hex prefix>"),
        ("/connect", "") => Err("Usage: /connect <airgraph1:...> [intro...]"),
        ("/connect", args) => {
            let (card, intro) = args.split_once(char::is_whitespace).unwrap_or((args, ""));
            let intro = intro.trim_start();
            Ok(Input::Connect(card, (!intro.is_empty()).then_some(intro)))
        }
        ("/help", "") => Ok(Input::Help),
        ("/quit", "") => Ok(Input::Quit),
        ("/open", "") => Err("Usage: /open <nickname or ID prefix>"),
        ("/open", args) => Ok(Input::Open(args)),
        ("/send", args) => send_input(args),
        ("/history", "") => Ok(Input::History(DEFAULT_HISTORY_COUNT)),
        ("/history", args) => args
            .parse()
            .map(Input::History)
            .map_err(|_| "Usage: /history [nonnegative count]"),
        ("/name", args) => match args.split_once(char::is_whitespace) {
            Some((id, name)) if !name.trim_start().is_empty() => {
                Ok(Input::Name(id, name.trim_start()))
            }
            _ => Err("Usage: /name <conversation ID or unique hex prefix> <nickname>"),
        },
        ("/probe", "") => Ok(Input::Probe(probe::DEFAULT_COUNT)),
        ("/probe", args) => args
            .parse::<std::num::NonZeroU32>()
            .map(|count| Input::Probe(count.get()))
            .map_err(|_| "Usage: /probe [positive count]"),
        (word, _) if word.starts_with('/') => Err("Unknown command or arguments; use /help."),
        _ => Ok(Input::Publish(line)),
    }
}

fn is_hex_prefix(value: &str) -> bool {
    (1..=64).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn unique_prefix<'a>(id: &'a str, others: impl Iterator<Item = &'a str>) -> &'a str {
    let width = others
        .filter(|other| *other != id)
        .map(|other| {
            id.bytes()
                .zip(other.bytes())
                .take_while(|(a, b)| a == b)
                .count()
                + 1
        })
        .fold(8, usize::max);
    &id[..width]
}

fn send_input(args: &str) -> std::result::Result<Input<'_>, &'static str> {
    let usage = r#"Usage: /send <nickname or ID prefix> <text> (quote names like "Friend A")"#;
    let (target, rest) = render::parse_target_token(args).ok_or(usage)?;
    let text = rest.trim_start_matches(|ch: char| ch.is_ascii_whitespace());
    if target.is_empty() || text.is_empty() || text.len() == rest.len() {
        return Err(usage);
    }
    Ok(Input::Send(target, text))
}

fn resolve_seed(seed: &str) -> Result<Vec<SocketAddr>> {
    if seed.contains(char::is_whitespace) {
        return Err(format!("invalid seed {seed:?}: whitespace in address").into());
    }
    let addresses: Vec<_> = seed
        .to_socket_addrs()
        .map_err(|error| format!("invalid seed {seed:?}: {error}"))?
        .filter(|addr| addr.port() != 0 && !addr.ip().to_canonical().is_unspecified())
        .collect();
    if addresses.is_empty() {
        return Err(format!(
            "invalid seed {seed:?}: need a specified address and nonzero UDP port"
        )
        .into());
    }
    Ok(addresses)
}

fn seed_addrs<'a>(
    seeds: impl IntoIterator<Item = &'a str>,
    bind_ip: Option<IpAddr>,
) -> Result<Vec<SocketAddr>> {
    seed_addrs_cancellable(seeds, bind_ip, None)
}

fn seed_addrs_cancellable<'a>(
    seeds: impl IntoIterator<Item = &'a str>,
    bind_ip: Option<IpAddr>,
    cancelled: Option<&AtomicBool>,
) -> Result<Vec<SocketAddr>> {
    seed_addrs_with_resolver(seeds, bind_ip, cancelled, resolve_seed)
}

fn initial_selection_cancelled(cancelled: Option<&AtomicBool>) -> bool {
    cancelled
        .is_some_and(|flag| flag.load(Ordering::Relaxed) || STOP_REQUESTED.load(Ordering::Relaxed))
}

fn seed_addrs_with_resolver<'a>(
    seeds: impl IntoIterator<Item = &'a str>,
    bind_ip: Option<IpAddr>,
    cancelled: Option<&AtomicBool>,
    mut resolve: impl FnMut(&str) -> Result<Vec<SocketAddr>>,
) -> Result<Vec<SocketAddr>> {
    let resolved = seeds
        .into_iter()
        .map(|seed| {
            if initial_selection_cancelled(cancelled) {
                return Err(io::Error::from(io::ErrorKind::Interrupted).into());
            }
            resolve(seed)
        })
        .collect::<Result<Vec<_>>>()?;
    let first = resolved
        .first()
        .ok_or("seeds.txt must name at least one seed address and UDP port")?;
    // Chat owns one ring. A dual-stack name can participate in either family,
    // but each supplied seed must have an address on the selected ring.
    let ipv4 = first
        .iter()
        .map(SocketAddr::is_ipv4)
        .find(|&ipv4| {
            bind_ip.is_none_or(|ip| ip.is_ipv4() == ipv4)
                && resolved
                    .iter()
                    .all(|addresses| addresses.iter().any(|address| address.is_ipv4() == ipv4))
        })
        .ok_or("seed addresses and --ip must share an IP address family")?;
    let mut seen = BTreeSet::new();
    Ok(resolved
        .into_iter()
        .flatten()
        .filter(|addr| addr.is_ipv4() == ipv4 && seen.insert(*addr))
        .collect())
}

fn save_supplied_seeds(data: &Path, supplied: &[String]) -> io::Result<()> {
    let path = data.join("seeds.txt");
    if supplied.is_empty() || path.try_exists()? {
        return Ok(());
    }
    let mut file = tempfile::NamedTempFile::new_in(data)?;
    for seed in supplied {
        writeln!(file, "{seed}")?;
    }
    file.as_file().sync_all()?;
    match file.persist_noclobber(path) {
        Ok(_) => {
            #[cfg(unix)]
            fs::File::open(data)?.sync_all()?;
            Ok(())
        }
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error.error),
    }
}

fn load_remembered_port(data: &Path) -> Result<Option<NonZeroU16>> {
    let path = data.join("port.txt");
    match fs::read_to_string(&path) {
        Ok(text) => text
            .trim()
            .parse::<NonZeroU16>()
            .map(Some)
            .map_err(|error| format!("{}: invalid UDP port: {error}", path.display()).into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{}: {error}", path.display()).into()),
    }
}

fn save_port(data: &Path, port: u16) -> io::Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(data)?;
    writeln!(file, "{port}")?;
    file.as_file().sync_all()?;
    file.persist(data.join("port.txt"))?;
    #[cfg(unix)]
    fs::File::open(data)?.sync_all()?;
    Ok(())
}

fn ensure_state(data: &Path) -> Result<bool> {
    match fs::symlink_metadata(data.join("state")) {
        Ok(_) => return Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(data)?;
    provision_fresh_kit(data, SystemClock::default().sample()?.wall)?;
    Ok(true)
}

fn node_ip(ip: Option<IpAddr>, seeds: &[SocketAddr]) -> io::Result<IpAddr> {
    match (ip, seeds.first()) {
        (Some(ip), _) => Ok(ip),
        (None, None) => Ok(Ipv4Addr::UNSPECIFIED.into()),
        (None, Some(seed)) => {
            // UDP connect selects the route without transmitting a packet.
            let socket = UdpSocket::bind(if seed.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            })?;
            socket.connect(seed)?;
            Ok(socket.local_addr()?.ip())
        }
    }
}

fn node_address(ip: IpAddr, port: Option<NonZeroU16>) -> io::Result<SocketAddr> {
    match port {
        Some(port) => Ok(SocketAddr::new(ip, port.get())),
        None => UdpSocket::bind(SocketAddr::new(ip, 0))?.local_addr(),
    }
}

fn automatic_bind_ip(explicit_ip: Option<IpAddr>, seeds: &[SocketAddr], ipv6: bool) -> IpAddr {
    if let Some(ip) = explicit_ip {
        return ip;
    }
    let local_only = !seeds.is_empty()
        && seeds
            .iter()
            .all(|seed| seed.ip().to_canonical().is_loopback());
    match (ipv6, local_only) {
        (true, true) => Ipv6Addr::LOCALHOST.into(),
        (true, false) => Ipv6Addr::UNSPECIFIED.into(),
        (false, true) => Ipv4Addr::LOCALHOST.into(),
        (false, false) => Ipv4Addr::UNSPECIFIED.into(),
    }
}

fn startup_addresses(
    ip: Option<IpAddr>,
    seeds: &[SocketAddr],
    saved_ipv6_only: bool,
    _dns_selected: bool,
    port: Option<NonZeroU16>,
) -> io::Result<(SocketAddr, SocketAddr)> {
    startup_addresses_with_route(ip, seeds, saved_ipv6_only, port, node_ip)
}

fn startup_addresses_with_route(
    ip: Option<IpAddr>,
    seeds: &[SocketAddr],
    saved_ipv6_only: bool,
    port: Option<NonZeroU16>,
    route: impl FnOnce(Option<IpAddr>, &[SocketAddr]) -> io::Result<IpAddr>,
) -> io::Result<(SocketAddr, SocketAddr)> {
    let ipv6 = ip
        .or_else(|| seeds.first().map(SocketAddr::ip))
        .map_or(saved_ipv6_only, |ip| ip.is_ipv6());
    let (wildcard, loopback): (IpAddr, IpAddr) = if ipv6 {
        (Ipv6Addr::UNSPECIFIED.into(), Ipv6Addr::LOCALHOST.into())
    } else {
        (Ipv4Addr::UNSPECIFIED.into(), Ipv4Addr::LOCALHOST.into())
    };
    let configured = ip.unwrap_or(wildcard);
    let routed = if configured.is_unspecified() && !seeds.is_empty() {
        route(None, seeds).unwrap_or(loopback)
    } else {
        configured
    };
    let bind = node_address(automatic_bind_ip(ip, seeds, ipv6), port)?;
    // An unconfigured listener can accept any local interface. Until a peer
    // reports its observed source address, the ring still needs a real pointer.
    let pointer = SocketAddr::new(
        if routed.is_unspecified() {
            loopback
        } else {
            routed
        },
        bind.port(),
    );
    Ok((bind, pointer))
}

fn chat_node_options(data: &Path, recipe: &profiles::Recipe) -> BlockingOptions {
    BlockingOptions {
        path: data.join("state"),
        create: false,
        ring: None,
        levers: ReaderLevers {
            ask_while_discovering: recipe.ask_while_discovering,
            withhold: recipe.withhold,
        },
        read_depth: recipe.initial_read_depth,
        minimum_depth: recipe.k_min,
        prekey_policy: Some(PrekeyPolicy {
            window_epochs: recipe.prekey_window_epochs,
            settle_epochs: recipe.prekey_settle_epochs,
        }),
    }
}

#[derive(Clone)]
struct StartPointers {
    file: PathBuf,
    explicit: Vec<String>,
    ip: Option<IpAddr>,
    dns: Option<SocketAddr>,
    domains: Vec<String>,
}

impl StartPointers {
    fn resolve(&self, airplane: bool) -> Result<Vec<SocketAddr>> {
        self.resolve_cancellable(airplane, None)
    }

    fn resolve_cancellable(
        &self,
        airplane: bool,
        cancelled: Option<&AtomicBool>,
    ) -> Result<Vec<SocketAddr>> {
        if airplane {
            return Ok(Vec::new());
        }
        if !self.explicit.is_empty() {
            let seeds = self.explicit.iter().map(String::as_str);
            return if cancelled.is_some() {
                seed_addrs_cancellable(seeds, self.ip, cancelled)
            } else {
                seed_addrs(seeds, self.ip)
            };
        }
        match fs::read_to_string(&self.file) {
            Ok(text) => {
                let seeds = text.lines().map(str::trim).filter(|line| !line.is_empty());
                if cancelled.is_some() {
                    seed_addrs_cancellable(seeds, self.ip, cancelled)
                } else {
                    seed_addrs(seeds, self.ip)
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(format!("{}: {error}", self.file.display()).into()),
        }
    }

    fn ring(
        &self,
        recovered: RecoveredNetwork,
        port: Option<NonZeroU16>,
    ) -> io::Result<(BlockingRing, ChatNetwork)> {
        self.ring_cancellable(recovered, port, None)
    }

    fn ring_cancellable(
        &self,
        recovered: RecoveredNetwork,
        port: Option<NonZeroU16>,
        cancelled: Option<std::sync::Arc<AtomicBool>>,
    ) -> io::Result<(BlockingRing, ChatNetwork)> {
        let mut seeds = match &cancelled {
            Some(flag) => self.resolve_cancellable(recovered.airplane, Some(flag)),
            None => self.resolve(recovered.airplane),
        }
        .map_err(|error| io::Error::other(error.to_string()))?;
        if initial_selection_cancelled(cancelled.as_deref()) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let saved_v6_only = recovered.saved_ipv6_seeds && !recovered.saved_ipv4_seeds;
        let select_from_dns = !recovered.airplane
            && self.ip.is_none()
            && seeds.is_empty()
            && !recovered.saved_ipv4_seeds
            && !recovered.saved_ipv6_seeds;
        let mut initial = select_from_dns.then(|| match cancelled.clone() {
            Some(cancelled) => {
                discovery::first_candidate_cancellable(self.dns, self.domains.clone(), cancelled)
            }
            None => discovery::first_candidate(self.dns, self.domains.clone()),
        });
        if let Some(Ok(Some(initial))) = &initial {
            seeds.extend_from_slice(&initial.candidate.addresses);
        }
        if initial_selection_cancelled(cancelled.as_deref()) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let (bind, pointer) =
            startup_addresses(self.ip, &seeds, saved_v6_only, select_from_dns, port)?;
        seeds.retain(|&seed| destination_in_bind_scope(Some(bind.ip()), seed));
        if let Some(Ok(Some(initial))) = &mut initial {
            initial.bind_to(bind.ip());
        }
        let has_saved = if bind.is_ipv4() {
            recovered.saved_ipv4_seeds
        } else {
            recovered.saved_ipv6_seeds
        };
        let has_pointers = !seeds.is_empty() || has_saved;
        let network = ChatNetwork {
            bind,
            pointer,
            airplane: recovered.airplane,
            has_pointers,
            initial,
        };
        Ok((BlockingRing { bind, seeds }, network))
    }
}

struct ChatNetwork {
    bind: SocketAddr,
    pointer: SocketAddr,
    airplane: bool,
    has_pointers: bool,
    initial: Option<io::Result<Option<discovery::InitialScan>>>,
}

fn start_chat_node(
    args: &Args,
    data: &Path,
    recipe: &profiles::Recipe,
) -> Result<(BlockingNode, ChatNetwork)> {
    let remembered = if args.port.is_none() {
        load_remembered_port(data)?
    } else {
        None
    };
    let pointers = StartPointers {
        file: data.join("seeds.txt"),
        explicit: args.seed.clone(),
        ip: args.ip.map(|ip| ip.to_canonical()),
        dns: args.dns,
        domains: sticker_domains(args),
    };
    let start = |port| {
        let options = chat_node_options(data, recipe);
        let shelf_limit = args.shelf_limit.unwrap_or_default();
        let (chosen, network) = mpsc::sync_channel(1);
        let pointers = pointers.clone();
        let mut node = BlockingNode::open_with_ring_provider(
            options,
            shelf_limit,
            args.distribution_centre,
            move |recovered| {
                let (ring, network) = pointers.ring(recovered, port)?;
                let pointer = network.pointer;
                chosen.send(network).map_err(io::Error::other)?;
                Ok(Some((ring, pointer)))
            },
        )?;
        let network = network.recv().map_err(|_| BlockingError::WorkerStopped)?;
        if args.trace {
            node.enable_observations()?;
        }
        if args.activity {
            node.enable_activity()?;
        }
        node.start()?;
        Ok((node, network))
    };
    let (node, network) = match start(args.port.or(remembered)) {
        Err(BlockingError::Node(DriverError::Mover(MoverError::Socket(SocketError {
            operation: SocketOperation::Bind,
            error,
        }))))
            if args.port.is_none() && error.kind() == io::ErrorKind::AddrInUse =>
        {
            // The mover binds after the probe socket has been released.
            // Handle a collision even when the first port was OS-selected.
            let (node, network) = start(None)?;
            if let Some(port) = remembered {
                eprintln!(
                    "airgraph-chat: remembered UDP port {port} is in use; using {}",
                    network.bind.port()
                );
            }
            (node, network)
        }
        result => result?,
    };
    if remembered.is_none_or(|port| port.get() != network.bind.port()) {
        save_port(data, network.bind.port())?;
    }
    Ok((node, network))
}

fn sticker_domains(args: &Args) -> Vec<String> {
    if args.seed.is_empty() {
        args.domain.clone()
    } else {
        Vec::new()
    }
}

fn printable(payload: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(payload).ok()?;
    (!text.trim().is_empty()).then_some(text)
}

struct Conversation {
    state: ConversationState,
    hex: String,
    log: Log,
    unread: usize,
    probe: Option<probe::Batch>,
}

impl Conversation {
    fn new(state: ConversationState, directory: &Path) -> io::Result<Self> {
        Ok(Self {
            state,
            hex: hex(&state.conv_id),
            log: Log::open(directory, &state.conv_id)?,
            unread: 0,
            probe: None,
        })
    }

    fn start_probe(&mut self, count: u32) -> Result<()> {
        if self.probe.is_some() {
            return Err("A probe is already running in this conversation.".into());
        }
        self.probe = Some(probe::Batch::new(count));
        Ok(())
    }

    fn advance_probe(
        &mut self,
        label: &str,
        out: &mut impl Write,
    ) -> io::Result<Option<probe::Probe>> {
        let Some(batch) = &mut self.probe else {
            return Ok(None);
        };
        if let Some(timed_out) = batch.timeout(Instant::now()) {
            writeln!(
                out,
                "[{label}] Probe {} timed out after 10 minutes.",
                timed_out.seq
            )?;
        }
        if batch.completed() {
            write_probe_summary(out, label, batch)?;
            self.probe = None;
            return Ok(None);
        }
        Ok(batch.start_next(Instant::now(), probe::unix_ms()))
    }
}

fn write_probe_summary(out: &mut impl Write, label: &str, batch: &probe::Batch) -> io::Result<()> {
    let samples = batch.samples();
    writeln!(
        out,
        "[{label}] Probe summary: {}/{} replies.",
        samples.len(),
        batch.count()
    )?;
    for (metric, read) in [
        (
            "there (uncorrected)",
            (|s: &probe::Sample| s.there_ms) as fn(&probe::Sample) -> i128,
        ),
        ("back (uncorrected)", |s: &probe::Sample| s.back_ms),
        ("round trip", |s: &probe::Sample| s.rtt_ms),
    ] {
        if let Some(stats) = probe::stats(samples.iter().map(read)) {
            writeln!(
                out,
                "[{label}] {metric} ms: min={} median={} p90={} max={}",
                stats.min, stats.median, stats.p90, stats.max
            )?;
        }
    }
    Ok(())
}

fn write_probe_sample(
    out: &mut impl Write,
    label: &str,
    entry_id: &Id,
    sample: &probe::Sample,
) -> io::Result<()> {
    writeln!(
        out,
        "[{label}] Probe {}: there={}ms back={}ms rtt={}ms (one-way uncorrected; send_ms={} bot_recv_ms={} bot_send_ms={} recv_ms={} reply_entry={})",
        sample.probe.seq,
        sample.there_ms,
        sample.back_ms,
        sample.rtt_ms,
        sample.probe.sent_ms,
        sample.bot_recv_ms,
        sample.bot_send_ms,
        sample.recv_ms,
        hex(entry_id)
    )
}

struct Chat {
    conversations: BTreeMap<Id, Conversation>,
    contact_file: PathBuf,
    contacts: Contacts,
    history_directory: PathBuf,
    pending: PendingSends,
    active: Option<Id>,
    ready: bool,
    local_first: bool,
}

#[derive(Debug)]
struct CommandIssue {
    code: &'static str,
    detail: Cow<'static, str>,
}

impl CommandIssue {
    fn new(code: &'static str, detail: impl Into<Cow<'static, str>>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }

    fn render(&self, out: &mut impl Write, mode: Mode) -> io::Result<()> {
        render::command_error(out, mode, self.code, &self.detail)
    }
}

#[derive(Clone, Copy)]
enum SendTarget<'a> {
    Active,
    Selector(&'a str),
    Id(Id),
}

fn send_hold(state: ConversationState) -> Option<CommandIssue> {
    use ConversationCapability::*;
    let (code, detail) = match state.capability {
        WaitingForRoot => (
            "awaiting-witness",
            "Message not queued; retry when this conversation can send.",
        ),
        GenesisPending
            if state
                .contact_origin
                .is_none_or(|origin| origin.role != ContactRole::Requester) =>
        {
            (
                "opening-pending",
                "Message not queued; retry when this conversation can send.",
            )
        }
        Listener => (
            "listener",
            "Message not queued; this conversation has no local writer.",
        ),
        OpeningFailed => (
            "opening-failed",
            "Message not queued; the opening failed. Ask your contact to start a new invitation.",
        ),
        _ => return None,
    };
    Some(CommandIssue::new(code, detail))
}

impl Chat {
    fn new(rows: Vec<ConversationState>, contact_file: PathBuf) -> Result<Self> {
        let contacts = Contacts::load(&contact_file)
            .map_err(|e| format!("{}: {e}", contact_file.display()))?;
        let data = contact_file
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let history_directory = history::open_directory(data)?;
        let pending = PendingSends::load(&history_directory)?;
        let mut chat = Self {
            conversations: BTreeMap::new(),
            contact_file,
            contacts,
            history_directory,
            pending,
            active: None,
            ready: false,
            local_first: false,
        };
        chat.reconcile(rows)?;
        chat.recover_publications()?;
        Ok(chat)
    }

    fn reconcile(&mut self, rows: Vec<ConversationState>) -> io::Result<Vec<Id>> {
        let mut seen = BTreeSet::new();
        let mut changed = Vec::new();
        for state in rows {
            let id = state.conv_id;
            if !seen.insert(id) {
                continue;
            }
            if let Some(row) = self.conversations.get_mut(&id) {
                if row.state.capability != state.capability
                    || render::peer_status(Mode::Plain, row.state)
                        != render::peer_status(Mode::Plain, state)
                {
                    changed.push(id);
                }
                row.state = state;
            } else {
                self.conversations
                    .insert(id, Conversation::new(state, &self.history_directory)?);
                changed.push(id);
            }
        }
        self.conversations.retain(|id, _| seen.contains(id));
        self.active = self.active.filter(|id| seen.contains(id));
        if self.active.is_none()
            && self.conversations.len() == 1
            && let Some((&id, row)) = self.conversations.first_key_value()
            && row.state.capability != ConversationCapability::WaitingForRoot
        {
            self.active = Some(id);
            self.conversations.get_mut(&id).expect("sole row").unread = 0;
        }
        Ok(changed)
    }

    fn show_changes(&self, ids: Vec<Id>, mode: Mode, out: &mut impl Write) -> io::Result<()> {
        for id in ids {
            render::conversation_changed(
                out,
                mode,
                self.conversations[&id].state,
                self.prefix(&id),
                self.contacts.nickname(&id),
            )?;
        }
        Ok(())
    }

    fn refresh(
        &mut self,
        mode: Mode,
        out: &mut impl Write,
        query: impl FnOnce() -> std::result::Result<Vec<ConversationState>, BlockingError>,
    ) -> Result<()> {
        let changed = self.reconcile(query()?)?;
        self.show_changes(changed, mode, out)?;
        Ok(())
    }

    fn resolve(&self, selector: &str, by_name: bool) -> Result<Id> {
        let prefix = is_hex_prefix(selector).then(|| selector.to_ascii_lowercase());
        if let Some(prefix) = &prefix
            && prefix.len() == 64
            && let Some(row) = self.conversations.values().find(|row| row.hex == *prefix)
        {
            return Ok(row.state.conv_id);
        }
        let mut matches = self.conversations.values().filter(|row| {
            (by_name && self.contacts.nickname(&row.state.conv_id) == Some(selector))
                || prefix.as_ref().is_some_and(|p| row.hex.starts_with(p))
        });
        let id = matches
            .next()
            .ok_or("No matching conversation; use /list.")?
            .state
            .conv_id;
        if matches.next().is_some() {
            return Err("Ambiguous conversation; use a longer ID prefix.".into());
        }
        Ok(id)
    }

    fn select(&mut self, selector: &str) -> Result<Id> {
        let id = self.resolve(selector, true)?;
        self.active = Some(id);
        let row = self
            .conversations
            .get_mut(&id)
            .expect("selected conversation");
        row.unread = 0;
        Ok(id)
    }

    fn prefix(&self, id: &Id) -> &str {
        unique_prefix(
            &self.conversations[id].hex,
            self.conversations.values().map(|row| row.hex.as_str()),
        )
    }

    fn label_with_origin(&self, id: &Id) -> (&str, &'static str) {
        match self.contacts.nickname(id) {
            Some(name) => (name, "named"),
            None => (self.prefix(id), "unnamed"),
        }
    }

    fn label(&self, id: &Id) -> &str {
        self.label_with_origin(id).0
    }

    fn incoming_label(&self, id: &Id, mode: Mode) -> Cow<'_, str> {
        let label = self.label(id);
        let display = render::one_line(label);
        match mode {
            Mode::Plain if display != label || self.resolve(label, true).ok() != Some(*id) => {
                Cow::Borrowed(&self.conversations[id].hex)
            }
            Mode::Plain => Cow::Borrowed(label),
            Mode::Interactive => Cow::Owned(display),
        }
    }

    fn active_label(&self) -> Option<&str> {
        self.active.map(|id| self.label(&id))
    }

    fn send_target(&self, selector: Option<&str>) -> Result<Id> {
        match selector {
            Some(selector) => self.resolve(selector, true),
            None => self
                .active
                .ok_or_else(|| "Open a conversation first; use /list.".into()),
        }
    }

    fn check_send(
        &self,
        target: SendTarget<'_>,
    ) -> std::result::Result<ConversationState, CommandIssue> {
        let id = match target {
            SendTarget::Active => self.send_target(None),
            SendTarget::Selector(selector) => self.send_target(Some(selector)),
            SendTarget::Id(id) => Ok(id),
        }
        .map_err(|error| CommandIssue::new("send-target", error.to_string()))?;
        let row = self.conversations.get(&id).ok_or_else(|| {
            CommandIssue::new("send-target", "No matching conversation; use /list.")
        })?;
        if let Some(hold) = send_hold(row.state) {
            return Err(hold);
        }
        Ok(row.state)
    }

    fn admit_send(
        &mut self,
        target: SendTarget<'_>,
        mode: Mode,
        out: &mut impl Write,
        query: impl FnOnce() -> std::result::Result<Vec<ConversationState>, BlockingError>,
    ) -> Result<Option<ConversationState>> {
        if self.local_first && !self.ready {
            CommandIssue::new(
                "network-starting",
                "Message not queued; retry when the network is ready. Text is unchanged.",
            )
            .render(out, mode)?;
            return Ok(None);
        }
        if let Ok(state) = self.check_send(target) {
            return Ok(Some(state));
        }
        self.refresh(mode, out, query)?;
        match self.check_send(target) {
            Ok(state) => Ok(Some(state)),
            Err(hold) => {
                hold.render(out, mode)?;
                Ok(None)
            }
        }
    }

    fn contact_link(&self, thread: Id, role: ContactRole) -> Option<ConversationState> {
        let mut matches = self.conversations.values().filter_map(|row| {
            row.state
                .contact_origin
                .is_some_and(|origin| {
                    origin.thread_id == thread
                        && origin.role == role
                        && row.state.capability != ConversationCapability::WaitingForRoot
                })
                .then_some(row.state)
        });
        let first = matches.next()?;
        matches.next().is_none().then_some(first)
    }

    fn inbound_threads(&self, knocks: &Knocks) -> BTreeSet<Id> {
        knocks
            .inbound
            .iter()
            .map(|row| row.thread_id)
            .chain(self.conversations.values().filter_map(|row| {
                let origin = row.state.contact_origin?;
                (origin.role == ContactRole::Accepter).then_some(origin.thread_id)
            }))
            .collect()
    }

    fn resolve_knock(
        &self,
        knocks: &Knocks,
        selector: &str,
    ) -> std::result::Result<Id, CommandIssue> {
        // The parser has already limited selectors to at most a full ID.
        // An exact full ID cannot share its prefix with a distinct candidate.
        let selector = selector.to_ascii_lowercase();
        let mut matches = self
            .inbound_threads(knocks)
            .into_iter()
            .filter(|thread| hex(thread).starts_with(&selector));
        match (matches.next(), matches.next()) {
            (Some(thread), None) => Ok(thread),
            (Some(_), Some(_)) => Err(CommandIssue::new(
                "ambiguous-knock",
                "Use more hex digits from /knocks.",
            )),
            _ => {
                let outbound = knocks
                    .outbound
                    .iter()
                    .any(|row| hex(&row.thread_id).starts_with(&selector));
                let detail = if outbound {
                    "Only inbound knocks can be accepted."
                } else {
                    "No matching inbound knock; use /knocks."
                };
                Err(CommandIssue::new("unknown-knock", detail))
            }
        }
    }

    fn accept(
        &mut self,
        selector: &str,
        knocks: &Knocks,
        mode: Mode,
        out: &mut impl Write,
        submit: impl FnOnce(Id) -> std::result::Result<Vec<ConversationState>, BlockingError>,
    ) -> Result<()> {
        let thread = match self.resolve_knock(knocks, selector) {
            Ok(id) => id,
            Err(issue) => return Ok(issue.render(out, mode)?),
        };
        let thread_hex = hex(&thread);
        let inbound: Vec<_> = self.inbound_threads(knocks).iter().map(hex).collect();
        let prefix = unique_prefix(&thread_hex, inbound.iter().map(String::as_str));
        if let Some(row) = self.contact_link(thread, ContactRole::Accepter) {
            render::accepted(
                out,
                mode,
                thread,
                prefix,
                row,
                self.prefix(&row.conv_id),
                true,
            )?;
            return Ok(());
        }
        let rows = match submit(thread) {
            Ok(rows) => rows,
            Err(BlockingError::CommandRejected(rejection)) => {
                return Ok(accept_rejection(rejection).render(out, mode)?);
            }
            Err(error) => return Err(error.into()),
        };
        let changes = self.reconcile(rows)?;
        let row = self
            .contact_link(thread, ContactRole::Accepter)
            .ok_or_else(|| io::Error::other("accepted knock has no durable local conversation"))?;
        render::accepted(
            out,
            mode,
            thread,
            prefix,
            row,
            self.prefix(&row.conv_id),
            false,
        )?;
        self.show_changes(changes, mode, out)?;
        Ok(())
    }

    fn knocks(&self, knocks: &Knocks, mode: Mode, out: &mut impl Write) -> io::Result<()> {
        let count = knocks.outbound.len() + knocks.inbound.len() + knocks.waiting.len();
        match mode {
            Mode::Plain => writeln!(out, "knocks\t{count}")?,
            Mode::Interactive if count == 0 => return writeln!(out, "No knocks."),
            Mode::Interactive => {}
        }
        let requests: Vec<_> = request_ids(knocks).map(|id| hex(&id)).collect();
        for row in &knocks.waiting {
            let id = hex(&row.request_id);
            let prefix = unique_prefix(&id, requests.iter().map(String::as_str));
            render::pending_knock(out, mode, prefix, row)?;
        }
        let inbound: Vec<_> = self.inbound_threads(knocks).iter().map(hex).collect();
        let outbound: Vec<_> = knocks
            .outbound
            .iter()
            .map(|row| hex(&row.thread_id))
            .collect();
        for (role, rows, ids) in [
            (ContactRole::Requester, &knocks.outbound, &outbound),
            (ContactRole::Accepter, &knocks.inbound, &inbound),
        ] {
            for row in rows {
                let id = hex(&row.thread_id);
                let prefix = unique_prefix(&id, ids.iter().map(String::as_str));
                render::knock_row(
                    out,
                    mode,
                    prefix,
                    row,
                    role,
                    self.contact_link(row.thread_id, role).is_some(),
                )?;
            }
        }
        if mode == Mode::Plain {
            for link in &knocks.links {
                let conversation = self
                    .contact_link(link.thread_id, ContactRole::Requester)
                    .map(|state| hex(&state.conv_id));
                writeln!(
                    out,
                    "contact-link\t{}\t{}\t{}",
                    hex(&link.request_id),
                    hex(&link.thread_id),
                    conversation.as_deref().unwrap_or("-")
                )?;
            }
        }
        Ok(())
    }

    fn history(&self, count: usize, out: &mut impl Write) -> io::Result<()> {
        if let Some(id) = self.active {
            for record in self.conversations[&id].log.tail(count) {
                render::history(out, record)?;
            }
        }
        Ok(())
    }

    fn resume_pending(
        &mut self,
        node: &mut BlockingNode,
        mode: Mode,
        out: &mut impl Write,
    ) -> Result<()> {
        // Reconcile exact keys before applying the gate for new sends.
        let keys: Vec<_> = self.pending.items.keys().copied().collect();
        let mut lines = Vec::new();
        for key in keys {
            self.submit_pending(node, key, mode, &mut lines)?;
        }
        render::background_output(out, self.local_first, &lines)?;
        Ok(())
    }

    fn submit_pending(
        &mut self,
        node: &mut BlockingNode,
        key: u64,
        mode: Mode,
        out: &mut impl Write,
    ) -> Result<bool> {
        let pending = self
            .pending
            .items
            .get_mut(&key)
            .expect("staged publication");
        let id = pending.conversation;
        match node.submit_keyed_publish(id, key, pending.text.as_bytes().to_vec()) {
            Ok(command) => {
                pending.command = Some(command);
                self.pending.set_state(
                    &self.history_directory,
                    key,
                    history::PendingState::Queued,
                )?;
                Ok(true)
            }
            Err(BlockingError::CommandRejected(rejection)) => {
                let keep = should_keep_pending_on_rejection(rejection);
                self.retire_attempt(key, keep)?;
                publish_rejection(rejection, id, keep).render(out, mode)?;
                Ok(false)
            }
            Err(error) => {
                self.pending.set_state(
                    &self.history_directory,
                    key,
                    history::PendingState::Unknown,
                )?;
                let detail = format!(
                    "Submission outcome is unknown for {}. Text retained locally: {error}",
                    hex(&id),
                );
                render::command_error(out, mode, "submit-fault", detail)?;
                Ok(false)
            }
        }
    }

    fn publish_committed(
        &mut self,
        conversation: Id,
        key: u64,
        entry_id: Id,
        position: airgraph_core::stream::Position,
        mode: Mode,
        out: &mut impl Write,
    ) -> io::Result<()> {
        let Some(pending) = self.pending.items.get(&key) else {
            for (id, row) in &self.conversations {
                if let Some(action) = row.log.published_action(key)
                    && (*id != conversation
                        || row
                            .log
                            .action(action)
                            .is_none_or(|r| r.entry_id != hex(&entry_id)))
                {
                    return Err(io::Error::other("conflicting repeated publish receipt"));
                }
            }
            return Ok(());
        };
        if pending.conversation != conversation || !self.is_installed(conversation) {
            return render::command_error(
                out,
                mode,
                "unattributed-commit",
                format_args!(
                    "Cannot attribute a publish receipt for {}; text retained locally.",
                    hex(&conversation)
                ),
            );
        }
        let row = self
            .conversations
            .get_mut(&conversation)
            .expect("installed conversation");
        let mut record = Record::new(
            history::unix_elapsed().as_secs(),
            Direction::Out,
            entry_id,
            pending.text.clone(),
        )
        .with_position(row.state.local_author, position);
        record.publication = pending
            .action
            .clone()
            .map(|action| history::Publication { action, key });
        row.log.append(record)?;
        self.pending.remove(&self.history_directory, key)
    }

    fn retire_attempt(&mut self, key: u64, keep: bool) -> io::Result<()> {
        let item = self
            .pending
            .items
            .get_mut(&key)
            .expect("matched publication");
        item.command = None;
        if keep {
            self.pending
                .set_state(&self.history_directory, key, history::PendingState::Held)
        } else if let Some(action) = item.action.clone() {
            let id = item.conversation;
            self.pending
                .reject(&self.history_directory, id, action, Some(key))
        } else {
            self.pending.remove(&self.history_directory, key)
        }
    }

    fn publish_failed(
        &mut self,
        command: Option<CommandId>,
        conversation: Id,
        keep: bool,
    ) -> io::Result<bool> {
        let key = command.and_then(|command| {
            self.pending.items.iter().find_map(|(&key, pending)| {
                (pending.command == Some(command) && pending.conversation == conversation)
                    .then_some(key)
            })
        });
        if let Some(key) = key {
            self.retire_attempt(key, keep)?;
        }
        Ok(key.is_some())
    }

    fn rename(&mut self, selector: &str, nickname: &str) -> Result<()> {
        let id = self.resolve(selector, false)?;
        let mut updated = Contacts::load(&self.contact_file)?;
        updated.set(&id, nickname)?;
        updated.save(&self.contact_file, true)?;
        self.contacts = updated;
        Ok(())
    }

    fn list(&self, mode: Mode, out: &mut impl Write) -> io::Result<()> {
        match mode {
            Mode::Plain => writeln!(out, "conversations\t{}", self.conversations.len())?,
            Mode::Interactive if self.conversations.is_empty() => {
                return writeln!(out, "No established conversations.");
            }
            Mode::Interactive => writeln!(
                out,
                "  Nickname | ID | Unread | Last message | Status | Peer"
            )?,
        }
        for (&id, row) in &self.conversations {
            let active = if self.active == Some(id) { '*' } else { ' ' };
            let last = row
                .log
                .tail(1)
                .last()
                .map_or_else(|| "-".into(), |record| render::snippet(&record.text));
            let (label, origin) = self.label_with_origin(&id);
            let label = render::one_line(label);
            let unread = row.unread;
            let status = render::status(mode, row.state.capability);
            let peer = render::peer_status(mode, row.state);
            match mode {
                Mode::Plain => writeln!(
                    out,
                    "{label}\t{}\t{unread}\t{last}\t{status}\t{peer}\t{}\t{origin}",
                    &row.hex[..8],
                    row.hex,
                )?,
                Mode::Interactive => writeln!(
                    out,
                    "{active} {label} | {} | {unread} | {last} | {status} | {peer}",
                    self.prefix(&id),
                )?,
            }
        }
        Ok(())
    }

    fn event(
        &mut self,
        event: OwnedEvent,
        now: Instant,
        mode: Mode,
        out: &mut impl Write,
        query: impl FnOnce() -> std::result::Result<Vec<ConversationState>, BlockingError>,
    ) -> Result<Option<Id>> {
        let OwnedEvent { command, event } = event;
        match event {
            NodeEvent::LocalReady { .. } if !self.ready => {
                self.ready = true;
                match mode {
                    Mode::Plain => writeln!(out, "ready")?,
                    Mode::Interactive => writeln!(out, "Ready.")?,
                }
            }
            NodeEvent::PublishFull { conv_id } => {
                let retained = self.publish_failed(command, conv_id, true)?;
                let hint = if retained {
                    "Text retained locally. Free space and restart chat to retry."
                } else {
                    "Free space and retry."
                };
                render::command_error(
                    out,
                    mode,
                    "publish-full",
                    format_args!("Message not sent to {}: store full. {hint}", hex(&conv_id)),
                )?;
            }
            NodeEvent::PublishRejected { conv_id, rejection } => {
                let keep = should_keep_pending_on_rejection(rejection);
                let matched = self.publish_failed(command, conv_id, keep)?;
                publish_rejection(rejection, conv_id, keep && matched).render(out, mode)?;
            }
            NodeEvent::ContentFlagged { conv_id, .. } => {
                writeln!(out, "[flag] content flagged in {}", &hex(&conv_id)[..8])?;
            }
            NodeEvent::PayloadConflict { blob_ref, index } => {
                writeln!(
                    out,
                    "[flag] payload conflict: {} piece {index}",
                    &hex(&blob_ref)[..8]
                )?;
            }
            NodeEvent::PublishCommitted {
                conv_id,
                key,
                entry_id,
                position,
            } => {
                if self.pending.items.contains_key(&key) && !self.is_installed(conv_id) {
                    self.refresh(mode, out, query)?;
                }
                self.publish_committed(conv_id, key, entry_id, position, mode, out)?;
            }
            NodeEvent::Message {
                conv_id,
                author_cert,
                entry_id,
                position,
                payload,
            } => {
                if !self.is_installed(conv_id) {
                    self.refresh(mode, out, query)?;
                }
                if !self.is_installed(conv_id) {
                    render::command_error(
                        out,
                        mode,
                        "unattributed-message",
                        format_args!(
                            "Cannot attribute a received message for {}; receipt left unacknowledged.",
                            hex(&conv_id)
                        ),
                    )?;
                    return Ok(None);
                }
                let recv_ms = probe::unix_ms();
                let label = self.incoming_label(&conv_id, mode).into_owned();
                let row = self
                    .conversations
                    .get_mut(&conv_id)
                    .expect("installed conversation");
                if row.state.local_author == Some(author_cert) {
                    return Ok(Some(entry_id));
                }
                let text = String::from_utf8_lossy(&payload);
                let result = row.log.append(
                    Record::new(recv_ms / 1000, Direction::In, entry_id, text.into_owned())
                        .with_position(Some(author_cert), position),
                )?;
                let Append::Stored { late } = result else {
                    return Ok(Some(entry_id));
                };
                let inactive = self.active != Some(conv_id);
                if inactive {
                    row.unread += 1;
                }
                if let Some(reply) = probe::parse_reply(&payload)
                    && let Some(batch) = &mut row.probe
                    && let Some(sample) = batch.accept(reply, now, recv_ms)
                {
                    write_probe_sample(out, &label, &entry_id, sample)?;
                } else if let Some(text) = printable(&payload) {
                    render::message(out, mode, &local_time::now(), &label, inactive, late, text)?;
                }
                return Ok(Some(entry_id));
            }
            NodeEvent::ConversationChanged(_) | NodeEvent::ConversationForgotten { .. } => {
                // The event can be older than a command-triggered snapshot.
                self.refresh(mode, out, query)?;
            }
            NodeEvent::AcceptanceCandidate {
                thread_id, conv_id, ..
            } => {
                let changes = self.reconcile(query()?)?;
                let fallback = hex(&conv_id);
                let (prefix, capability) = self
                    .conversations
                    .get(&conv_id)
                    .map_or((&fallback[..8], None), |row| {
                        (self.prefix(&conv_id), Some(row.state.capability))
                    });
                render::acceptance_candidate(out, mode, thread_id, conv_id, prefix, capability)?;
                self.show_changes(changes, mode, out)?;
            }
            NodeEvent::KnockReceived {
                thread_id,
                persona_fingerprint,
                intro,
            } => {
                render::knock(
                    out,
                    "Knock received",
                    &thread_id,
                    &persona_fingerprint,
                    true,
                    intro.as_deref(),
                )?;
            }
            _ => {}
        }
        Ok(None)
    }

    fn is_installed(&self, id: Id) -> bool {
        self.conversations
            .get(&id)
            .is_some_and(|row| row.state.capability != ConversationCapability::WaitingForRoot)
    }

    fn advance_probes(
        &mut self,
        node: &mut BlockingNode,
        mode: Mode,
        out: &mut impl Write,
    ) -> Result<()> {
        let ids: Vec<_> = self
            .conversations
            .iter()
            .filter_map(|(&id, row)| row.probe.is_some().then_some(id))
            .collect();
        for id in ids {
            if !self.conversations.contains_key(&id) {
                continue;
            }
            let label = render::one_line(self.label(&id));
            let row = self.conversations.get_mut(&id).expect("known probe row");
            if let Some(probe) = row.advance_probe(&label, out)? {
                if send_text(self, node, mode, out, SendTarget::Id(id), &probe.text())? {
                    writeln!(
                        out,
                        "[{label}] Probe {} submitted (send_ms={}).",
                        probe.seq, probe.sent_ms
                    )?;
                } else if let Some(row) = self.conversations.get_mut(&id) {
                    row.probe = None;
                }
            }
        }
        Ok(())
    }
}

fn accept_rejection(rejection: CommandRejection) -> CommandIssue {
    use CommandRejection::*;
    let (code, detail) = match rejection {
        UnknownKnockThread => ("unknown-knock", "No matching inbound knock; use /knocks."),
        KnockLifetimeOver => (
            "expired-knock",
            "This knock has expired; ask your contact to send a new knock.",
        ),
        AcceptanceRejected => (
            "acceptance-rejected",
            "Could not accept this knock. Check /knocks or ask your contact to send a new one.",
        ),
        AcceptanceFull => (
            "acceptance-full",
            "The store has no room to accept this knock. Free space and retry.",
        ),
        UnsupportedContactEpoch => (
            "unsupported-contact-epoch",
            "This knock uses an unsupported conversation epoch. Ask your contact to send a new knock with a supported epoch.",
        ),
        PrekeyPolicyRequired => (
            "prekey-policy-required",
            "A valid chat opening profile is required to accept this knock.",
        ),
        _ => return CommandIssue::new("acceptance-rejected", rejection.to_string()),
    };
    CommandIssue::new(code, detail)
}

fn should_keep_pending_on_rejection(rejection: CommandRejection) -> bool {
    matches!(
        rejection,
        CommandRejection::OpeningFailed
            | CommandRejection::OpeningPending
            | CommandRejection::MissingAuthor
            | CommandRejection::MissingKnowledge
    )
}

fn publish_rejection(rejection: CommandRejection, id: Id, retained: bool) -> CommandIssue {
    let id = hex(&id);
    let (code, mut detail) = match rejection {
        CommandRejection::OpeningPending => (
            "opening-pending",
            format!("Message not queued for {id}; opening is pending."),
        ),
        CommandRejection::OpeningFailed => (
            "opening-failed",
            format!("Message not sent to {id}; opening failed."),
        ),
        _ => (
            "publish-rejected",
            format!("Message not sent to {id}: {rejection}."),
        ),
    };
    detail.push_str(if retained {
        " Text retained locally for retry when chat restarts."
    } else {
        match rejection {
            CommandRejection::OpeningPending => " Retry when this conversation can send.",
            CommandRejection::OpeningFailed => "",
            _ => " Review the error before retrying.",
        }
    });
    CommandIssue::new(code, detail)
}

fn chat_output(
    row: Output,
    trace: bool,
    out: &mut impl Write,
    diagnostics: &mut impl Write,
) -> io::Result<Option<OwnedEvent>> {
    match row {
        Output::Event(row) => {
            if trace {
                trace_chat_event(&row.event, diagnostics)?;
            }
            Ok(Some(row))
        }
        Output::Observation(row) if trace => {
            writeln!(diagnostics, "{} {row:?}", probe::unix_ms())?;
            Ok(None)
        }
        Output::PollWarning(warning) => {
            writeln!(out, "[warning] {warning}")?;
            Ok(None)
        }
        Output::Observation(_) | Output::TransferAdmission(_) => Ok(None),
    }
}

fn trace_chat_event(event: &NodeEvent, out: &mut impl Write) -> io::Result<()> {
    match event {
        NodeEvent::RemoteJoined { .. } => writeln!(out, "{} Remote peer joined.", probe::unix_ms()),
        NodeEvent::ContentPlaced {
            conv_id,
            entry_id,
            blob_id,
            ..
        } => writeln!(
            out,
            "{} ContentPlaced conv={} entry={} blob={}",
            probe::unix_ms(),
            hex(conv_id),
            hex(entry_id),
            hex(blob_id),
        ),
        NodeEvent::PieceArrived {
            blob_ref,
            index,
            count,
            kind,
        } => writeln!(
            out,
            "{} PieceArrived blob={} index={index} count={count} kind={kind}",
            probe::unix_ms(),
            hex(blob_ref),
        ),
        NodeEvent::PayloadComplete { blob_ref } => writeln!(
            out,
            "{} PayloadComplete blob={}",
            probe::unix_ms(),
            hex(blob_ref),
        ),
        _ => Ok(()),
    }
}

fn apply_output(
    row: Output,
    chat: &mut Chat,
    node: &mut BlockingNode,
    mode: Mode,
    trace: bool,
    lines: &mut impl Write,
) -> Result<Option<Id>> {
    let mut background = Vec::new();
    let entry = match chat_output(row, trace, &mut background, &mut io::stderr().lock())? {
        Some(row) => chat.event(row, Instant::now(), mode, &mut background, || {
            node.list_conversation_states()
        })?,
        None => None,
    };
    render::background_output(lines, chat.local_first, &background)?;
    Ok(entry)
}

type ReadKeys<'a> = dyn FnMut() -> io::Result<Option<InputEvent>> + 'a;

enum Console<'a> {
    Lines(Receiver<io::Result<InputEvent>>),
    Keys(Box<ReadKeys<'a>>, bool),
}

impl Console<'_> {
    fn next(&mut self) -> io::Result<Option<InputEvent>> {
        match self {
            Self::Lines(lines) => match lines.try_recv() {
                Ok(line) => line.map(Some),
                Err(TryRecvError::Disconnected) => Ok(Some(InputEvent::Eof)),
                Err(TryRecvError::Empty) => Ok(None),
            },
            Self::Keys(read, _) => read(),
        }
    }

    fn uses_legacy_console(&self) -> bool {
        matches!(self, Self::Keys(_, true))
    }
}

fn console(raw_input: bool) -> io::Result<Console<'static>> {
    if raw_input {
        let mut input = prompt::TerminalInput::open()?;
        let legacy = input.uses_legacy_console();
        return Ok(Console::Keys(Box::new(move || input.next()), legacy));
    }
    let (tx, rx) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("chat-input".into())
        .spawn(move || {
            for line in io::stdin().lock().lines() {
                if tx.send(line.map(InputEvent::Line)).is_err() {
                    break;
                }
            }
        })?;
    Ok(Console::Lines(rx))
}

fn install_stop_handlers(_handle_termination: bool) -> Result<()> {
    ctrlc::set_handler(|| STOP_REQUESTED.store(true, Ordering::Relaxed))?;
    #[cfg(unix)]
    if _handle_termination {
        install_termination_handler()?;
    }
    Ok(())
}

#[cfg(unix)]
fn install_termination_handler() -> io::Result<()> {
    extern "C" fn terminate(_: libc::c_int) {
        STOP_REQUESTED.store(true, Ordering::Relaxed);
    }

    // SAFETY: Initialize the C structure and its signal mask before installing
    // a handler that only stores to a lock-free atomic.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = terminate as *const () as libc::sighandler_t;
        action.sa_flags = libc::SA_RESTART;
        if libc::sigemptyset(&mut action.sa_mask) != 0
            || libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut()) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

struct SessionOptions {
    mode: Mode,
    trace: bool,
    discovery: Option<(discovery::StartupDiscovery, ChatNetwork)>,
    initial: Option<startup::LocalStartup>,
}

fn warning_is_distinct(previous: Option<&str>, current: &str) -> bool {
    previous != Some(current)
}

struct SessionNetwork {
    discovery: Option<discovery::StartupDiscovery>,
    previous_warning: Option<String>,
    initial: Option<startup::LocalStartup>,
}

impl SessionNetwork {
    fn service_output(
        &mut self,
        row: Option<Output>,
        chat: &mut Chat,
        node: &mut BlockingNode,
        mode: Mode,
        trace: bool,
        lines: &mut impl Write,
    ) -> Result<Option<Id>> {
        let mut entry = None;
        if let Some(row) = row {
            if let Some(discovery) = &mut self.discovery {
                match &row {
                    Output::Event(event) => discovery.node_event(&event.event, mode, lines)?,
                    Output::PollWarning(warning)
                        if airgraph_transport::udp::classify_socket_fault(
                            warning.operation,
                            &warning.error,
                        ) == airgraph_transport::path_health::FaultClass::PathUnavailable =>
                    {
                        discovery.note_path_unavailable(mode, lines)?;
                    }
                    _ => {}
                }
            }
            let visible = match &row {
                Output::PollWarning(warning) => {
                    let current = warning.to_string();
                    let visible = warning_is_distinct(self.previous_warning.as_deref(), &current);
                    self.previous_warning = Some(current);
                    visible
                }
                Output::Event(_) => {
                    self.previous_warning = None;
                    true
                }
                // Opt-in trace rows do not interrupt consecutive warnings.
                _ => true,
            };
            if visible {
                entry = apply_output(row, chat, node, mode, trace, lines)?;
            }
        }
        // Discovery is control work, not an idle-queue activity. Poll even
        // when every node turn produced a warning, trace row or app event.
        if let Some(initial) = &mut self.initial
            && let Some(discovery) = initial.poll(node, chat, mode, lines)?
        {
            self.discovery = Some(discovery);
            self.initial = None;
        }
        if let Some(discovery) = &mut self.discovery {
            discovery.poll(node, mode, lines)?;
        }
        Ok(entry)
    }
}

fn run_chat(
    node: &mut BlockingNode,
    chat: &mut Chat,
    mut keys: Option<Console<'_>>,
    stop: &AtomicBool,
    options: SessionOptions,
    out: impl Write,
) -> Result<()> {
    let SessionOptions {
        mode,
        trace,
        discovery,
        mut initial,
    } = options;
    let mut editor = matches!(keys, Some(Console::Keys(..))).then(PromptEditor::default);
    let legacy = keys.as_ref().is_some_and(Console::uses_legacy_console);
    let mut terminal = render::Terminal::new(out, mode, Box::new(prompt::terminal_columns))
        .with_legacy_console(legacy)?;
    let mut lines = Vec::new();
    chat.local_first = initial.is_some();
    if !chat.local_first {
        chat.resume_pending(node, mode, &mut lines)?;
    }
    if mode == Mode::Interactive {
        lines.extend_from_slice(b"Connecting...\n");
        chat.history(DEFAULT_HISTORY_COUNT, &mut lines)?;
    }
    if chat.conversations.is_empty() {
        lines.extend_from_slice(
            b"No established conversations. Use /card or /connect to start, /knocks and /accept to answer, or /help.\n",
        );
    }
    let discovery = discovery
        .map(|(mut discovery, network)| {
            if !network.airplane {
                discovery.start(network.has_pointers, network.initial, mode, &mut lines)?;
            }
            Ok::<_, io::Error>(discovery)
        })
        .transpose()?;
    let mut network = SessionNetwork {
        discovery,
        previous_warning: None,
        initial: None,
    };
    if let Some(startup) = &mut initial {
        // Chat, histories, pending keys and stdin are all attached now. Flush
        // local readiness before starting any optional address selection.
        render::kit_ready(&mut lines)?;
        terminal.show(&lines, chat.active_label())?;
        lines.clear();
        startup.begin(node, chat, mode, &mut lines)?;
    }
    network.initial = initial;
    if let Some(editor) = &editor {
        terminal.show_with_edit(&lines, chat.active_label(), Some(editor.edit()))?;
    } else {
        terminal.show(&lines, chat.active_label())?;
    }
    lines.clear();
    while !stop.load(Ordering::Relaxed) {
        let event = keys.as_mut().map(Console::next).transpose()?.flatten();
        // Drain queued keystrokes without spending the network wait on each key.
        let wait = if matches!(event, Some(InputEvent::Key(_))) {
            Duration::ZERO
        } else {
            POLL
        };
        let line = match event {
            Some(InputEvent::Line(line)) => {
                terminal.input_received();
                Some(line)
            }
            Some(InputEvent::Key(key)) => {
                let editor = editor.as_mut().expect("key input has an editor");
                match editor.apply(key) {
                    EditAction::Redraw => {
                        terminal.redraw_prompt(chat.active_label(), editor.edit())?;
                        None
                    }
                    EditAction::Submit(line) => {
                        terminal.commit_input()?;
                        Some(line)
                    }
                    EditAction::Interrupt | EditAction::Eof => {
                        terminal.commit_input()?;
                        return Ok(());
                    }
                    EditAction::Noop => None,
                }
            }
            Some(InputEvent::Eof) => return Ok(()),
            None => None,
        };
        if let Some(line) = line
            && !(chat.local_first
                && mode == Mode::Plain
                && chat.desktop_command(&line, node, &mut lines)?)
        {
            match input(&line) {
                Ok(Input::Quit) => return Ok(()),
                Ok(command) => {
                    let result = run_command(command, chat, node, mode, &mut lines);
                    finish_command(result, mode, &mut lines)?;
                }
                Err(detail) => render::error(&mut lines, mode, detail)?,
            }
        }
        let mut background = Vec::new();
        chat.advance_probes(node, mode, &mut background)?;
        render::background_output(&mut lines, chat.local_first, &background)?;
        let edit = editor.as_ref().map(PromptEditor::edit);
        terminal.show_with_edit(&lines, chat.active_label(), edit)?;
        lines.clear();
        let row = node.poll_output(wait)?;
        let entry = network.service_output(row, chat, node, mode, trace, &mut lines)?;
        terminal.show_with_edit(&lines, chat.active_label(), edit)?;
        lines.clear();
        if let Some(entry) = entry {
            node.acknowledge(entry)?;
        }
    }
    Ok(())
}

fn finish_command(result: Result<()>, mode: Mode, out: &mut impl Write) -> Result<()> {
    match result {
        Err(error) if mode == Mode::Interactive => {
            render::error(out, mode, format_args!("Command failed: {error}"))?;
            Ok(())
        }
        result => result,
    }
}

fn run_command(
    command: Input<'_>,
    chat: &mut Chat,
    node: &mut BlockingNode,
    mode: Mode,
    out: &mut impl Write,
) -> Result<()> {
    match command {
        Input::List => {
            chat.refresh(mode, out, || node.list_conversation_states())?;
            chat.list(mode, out)?;
        }
        Input::Card => show_card(node, mode, out)?,
        Input::Connect(card, intro) => {
            send_contact_knock(card, intro, mode, out, |card, terms| {
                node.request_knock(card, terms)
            })?
        }
        Input::Cancel(selector) => {
            cancel_contact(&node.list_knocks()?, selector, mode, out, |id| {
                node.cancel_knock(id)
            })?;
        }
        Input::Activity => {
            if mode == Mode::Plain
                && let Some(snapshot) = node.activity()?
            {
                render_activity(&snapshot, out)?;
            } else {
                render::error(out, mode, "Use --plain --activity for local box activity.")?;
            }
        }
        Input::Knocks => {
            let knocks = node.list_knocks()?;
            chat.refresh(mode, out, || node.list_conversation_states())?;
            chat.knocks(&knocks, mode, out)?;
            if chat.local_first {
                writeln!(out, "contact-links\t{}", knocks.links.len())?;
            }
        }
        Input::Accept(selector) => {
            let knocks = node.list_knocks()?;
            chat.refresh(mode, out, || node.list_conversation_states())?;
            chat.accept(selector, &knocks, mode, out, |id| {
                node.accept_knock(id)?;
                node.list_conversation_states()
            })?;
        }
        Input::Open(selector) => {
            chat.refresh(mode, out, || node.list_conversation_states())?;
            match chat.select(selector) {
                Ok(id) => {
                    render::opened(out, mode, chat.conversations[&id].state, chat.label(&id))?;
                    if mode == Mode::Interactive {
                        chat.history(DEFAULT_HISTORY_COUNT, out)?;
                    }
                }
                Err(error) => render::error(out, mode, error)?,
            }
        }
        Input::Name(id, nickname) => {
            chat.refresh(mode, out, || node.list_conversation_states())?;
            match chat.rename(id, nickname) {
                Ok(()) => writeln!(out, "Named {}.", render::one_line(nickname))?,
                Err(error) => {
                    render::error(out, mode, format!("Could not name conversation: {error}"))?
                }
            }
        }
        Input::Probe(count) => {
            if let Some(state) = chat.admit_send(SendTarget::Active, mode, out, || {
                node.list_conversation_states()
            })? && let Err(error) = chat
                .conversations
                .get_mut(&state.conv_id)
                .expect("admitted conversation")
                .start_probe(count)
            {
                render::error(out, mode, error)?;
            }
        }
        Input::History(count) => match chat.send_target(None) {
            Ok(_) => chat.history(count, out)?,
            Err(error) => render::error(out, mode, error)?,
        },
        Input::Send(target, text) => {
            send_text(chat, node, mode, out, SendTarget::Selector(&target), text)?;
        }
        Input::Publish(text) => {
            send_text(chat, node, mode, out, SendTarget::Active, text)?;
        }
        Input::Help => writeln!(out, "{HELP}\n{HUB_HELP}")?,
        Input::Ignore | Input::Quit => {}
    }
    Ok(())
}

fn request_ids(knocks: &Knocks) -> impl Iterator<Item = Id> + '_ {
    knocks
        .waiting
        .iter()
        .map(|row| row.request_id)
        .chain(knocks.links.iter().map(|row| row.request_id))
}

fn cancel_contact(
    knocks: &Knocks,
    selector: &str,
    mode: Mode,
    out: &mut impl Write,
    cancel: impl FnOnce(Id) -> std::result::Result<u64, BlockingError>,
) -> Result<()> {
    let prefix = selector.to_ascii_lowercase();
    let mut matches = request_ids(knocks).filter(|id| hex(id).starts_with(&prefix));
    let missing = CommandIssue::new(
        "unknown-request",
        "No matching pending request; use /knocks.",
    );
    let id = match (matches.next(), matches.next()) {
        (Some(_), Some(_)) => {
            return Ok(
                CommandIssue::new("ambiguous-request", "Use more hex digits from /knocks.")
                    .render(out, mode)?,
            );
        }
        (Some(id), None) if knocks.waiting.iter().any(|row| row.request_id == id) => id,
        _ => return Ok(missing.render(out, mode)?),
    };
    match cancel(id) {
        Ok(_) => match mode {
            Mode::Plain => writeln!(out, "cancelled\t{}", hex(&id))?,
            Mode::Interactive => writeln!(out, "Pending request cancelled.")?,
        },
        Err(BlockingError::CommandRejected(CommandRejection::KnockRejected)) => {
            missing.render(out, mode)?
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn compact_contact(text: &str) -> Option<airgraph_wire::schema::Card> {
    match decode_contact_card(text) {
        Ok((card, None)) => Some(card),
        _ => None,
    }
}

fn send_contact_knock(
    card: &str,
    intro: Option<&str>,
    mode: Mode,
    out: &mut impl Write,
    send: impl FnOnce(String, KnockTerms) -> std::result::Result<Id, BlockingError>,
) -> Result<()> {
    if compact_contact(card).is_none() {
        return Ok(render::error(
            out,
            mode,
            "Expected a compact contact card from /card.",
        )?);
    }
    let terms = KnockTerms {
        epoch_hours: airgraph_wire::v0::MIN_EPOCH_HOURS,
        window_hours: CONTACT_WINDOW_HOURS,
        intro: intro.map(|text| text.as_bytes().to_vec()),
    };
    match send(card.to_owned(), terms) {
        Ok(id) => {
            writeln!(out, "Knock queued.")?;
            match mode {
                Mode::Plain => writeln!(out, "request\t{}", hex(&id))?,
                Mode::Interactive => {
                    writeln!(out, "Checking for a current contact key. Use /knocks.")?
                }
            }
        }
        Err(error) => render::error(out, mode, error)?,
    }
    Ok(())
}

fn render_activity(
    snapshot: &airgraph_transport::activity::Snapshot,
    out: &mut impl Write,
) -> io::Result<()> {
    use airgraph_transport::activity::{Kind, Ownership};
    writeln!(out, "activity\t{}", snapshot.rows.len())?;
    for row in &snapshot.rows {
        let kind = match row.kind {
            Kind::Held => "held",
            Kind::Created => "created",
            Kind::Received => "received",
            Kind::Sent => "sent",
        };
        let owner = match row.ownership {
            Ownership::Local => "local",
            Ownership::Incoming => "incoming",
            Ownership::Unknown => "unknown",
        };
        writeln!(
            out,
            "{kind}\t{}\t{}\t{owner}\t{}",
            row.shelf, row.number, row.sequence
        )?;
    }
    Ok(())
}

fn show_card(node: &mut BlockingNode, mode: Mode, out: &mut impl Write) -> Result<()> {
    match node.export_compact_card()? {
        Some(encoded) => {
            let card = compact_contact(&encoded).ok_or("node exported an invalid compact card")?;
            let fingerprint = author_fingerprint(&card.persona_pub)?;
            render::contact_card(out, &fingerprint, &encoded)?;
        }
        None => render::error(out, mode, "This store has no contact card.")?,
    }
    Ok(())
}

fn send_text(
    chat: &mut Chat,
    node: &mut BlockingNode,
    mode: Mode,
    out: &mut impl Write,
    target: SendTarget<'_>,
    text: &str,
) -> Result<bool> {
    let Some(state) = chat.admit_send(target, mode, out, || node.list_conversation_states())?
    else {
        return Ok(false);
    };
    let id = state.conv_id;
    let key = chat
        .pending
        .stage(&chat.history_directory, id, text.into())?;
    let submitted = chat.submit_pending(node, key, mode, out)?;
    if submitted
        && matches!(
            state.capability,
            ConversationCapability::Undesignated | ConversationCapability::GenesisPending
        )
    {
        render::send_submitted(out, mode, &id)?;
    }
    Ok(submitted)
}

fn drain_stopped_chat(
    node: &mut BlockingNode,
    chat: &mut Chat,
    mode: Mode,
    trace: bool,
    mut out: impl Write,
) -> Result<()> {
    while let Some(row) = node.poll_output(Duration::ZERO)? {
        let entry = apply_output(row, chat, node, mode, trace, &mut out)?;
        out.flush()?;
        if let Some(entry) = entry {
            node.acknowledge(entry)?;
        }
    }
    Ok(())
}

fn run(args: Args) -> Result<()> {
    if let Some(domain) = &args.dial_info {
        let unix_seconds = SystemClock::default().sample()?.wall.0.as_secs();
        let info =
            dial::format_dial_info(unix_seconds, domain.as_deref(), args.namespace.as_deref())?;
        io::stdout().lock().write_all(info.as_bytes())?;
        return Ok(());
    }
    let mode = if args.no_input {
        Mode::Plain
    } else {
        Mode::detect(args.plain, args.interactive)
    };
    let raw_input =
        mode == Mode::Interactive && io::stdin().is_terminal() && io::stdout().is_terminal();
    let data = match &args.data {
        Some(data) => data.clone(),
        None => std::env::current_exe()?
            .parent()
            .ok_or("binary has no parent folder")?
            .to_path_buf(),
    };
    let recipe = profiles::load_recipe(&args.profile)?;
    let fresh = ensure_state(&data).map_err(|error| format!("{}: {error}", data.display()))?;
    install_stop_handlers(args.no_input || raw_input)?;
    let (mut node, network, initial) = if args.local_first {
        let (node, initial) = startup::open_local(&args, &data, &recipe, fresh)?;
        (node, None, Some(initial))
    } else {
        let (node, network) = start_chat_node(&args, &data, &recipe)
            .map_err(|error| format!("{}: {error}", data.join("state").display()))?;
        (node, Some(network), None)
    };
    if args.distribution_centre {
        let status = node.status()?;
        eprintln!(
            "Distribution centre: {} floor shelves",
            status.distribution_centre_shelves
        );
    }
    if fresh && !args.local_first {
        save_supplied_seeds(&data, &args.seed)?;
    }
    let domains = sticker_domains(&args);
    let discovery = network.map(|network| {
        let discovery = discovery::StartupDiscovery::new(args.dns, domains, network.bind.ip());
        (discovery, network)
    });
    let mut chat = Chat::new(node.list_conversation_states()?, data.join(FILE_NAME))?;
    let result = (|| {
        run_chat(
            &mut node,
            &mut chat,
            (!args.no_input).then(|| console(raw_input)).transpose()?,
            &STOP_REQUESTED,
            SessionOptions {
                mode,
                trace: args.trace,
                discovery,
                initial,
            },
            io::stdout().lock(),
        )
    })();
    // The input channel reports EOF only after every buffered command was read.
    // Stop waits for foreground durability, including resumed deferred sends.
    let stopped = node.stop();
    result?;
    stopped?;
    drain_stopped_chat(&mut node, &mut chat, mode, args.trace, io::stdout().lock())
}

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("airgraph-chat: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancellation_between_hostname_seeds_never_starts_the_next_resolution() {
        let cancelled = AtomicBool::new(false);
        let mut calls = 0;
        let result = seed_addrs_with_resolver(
            ["first.example:1700", "second.example:1700"],
            None,
            Some(&cancelled),
            |_| {
                calls += 1;
                assert_eq!(calls, 1, "cancelled selection started another resolver");
                cancelled.store(true, Ordering::Relaxed);
                Ok(vec!["127.0.0.1:1700".parse().unwrap()])
            },
        );
        assert!(result.unwrap_err().to_string().contains("interrupted"));
        assert_eq!(calls, 1);
    }

    fn listener(conv_id: Id) -> ConversationState {
        ConversationState {
            conv_id,
            capability: ConversationCapability::Listener,
            peer_proven: false,
            peer_genesis: false,
            local_author: None,
            contact_origin: None,
        }
    }

    fn no_refresh() -> std::result::Result<Vec<ConversationState>, BlockingError> {
        panic!("an installed conversation did not need refreshing")
    }

    fn uncorrelated(event: NodeEvent) -> OwnedEvent {
        OwnedEvent {
            command: None,
            event,
        }
    }

    #[test]
    fn chat_configures_prekey_policy_for_both_profiles() {
        for profile in profiles::PROFILE_NAMES {
            let recipe = profiles::load_recipe(profile).unwrap();
            let options = chat_node_options(Path::new("kit"), &recipe);
            let policy = options.prekey_policy.expect("chat has an opening policy");
            assert_eq!(policy.window_epochs, 16);
            assert_eq!(policy.settle_epochs, 4);
        }
    }

    #[test]
    fn run_chat_recalls_commands_and_preserves_a_draft_during_live_output() {
        use crate::render::test_support::Screen;
        use std::cell::RefCell;

        struct Frame {
            rows: Vec<String>,
            cursor_row: usize,
        }

        impl Frame {
            fn active_line(&self) -> &str {
                self.rows[self.cursor_row].trim_end()
            }
        }

        struct TerminalDisplay<'a> {
            screen: Screen,
            pending: Vec<u8>,
            frames: &'a RefCell<Vec<Frame>>,
        }

        impl Write for TerminalDisplay<'_> {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.pending.write(bytes)
            }

            fn flush(&mut self) -> io::Result<()> {
                self.screen.apply(&self.pending);
                self.pending.clear();
                self.frames.borrow_mut().push(Frame {
                    rows: self.screen.rows().collect(),
                    cursor_row: self.screen.cursor.0,
                });
                Ok(())
            }
        }

        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("chat");
        ensure_state(&data).unwrap();
        let addr = node_address("127.0.0.1".parse().unwrap(), None).unwrap();
        let dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let args = Args::try_parse_from([
            "airgraph-chat",
            "--port",
            &addr.port().to_string(),
            "--seed",
            &addr.to_string(),
            "--dns",
            &dns.local_addr().unwrap().to_string(),
        ])
        .unwrap();
        let recipe = profiles::load_recipe(&args.profile).unwrap();
        let (mut node, _) = start_chat_node(&args, &data, &recipe).unwrap();
        let mut chat = Chat::new(Vec::new(), data.join(FILE_NAME)).unwrap();

        let frames = RefCell::new(Vec::<Frame>::new());
        let mut first = Some(Key::Char('x'));
        let mut saw_ready = false;
        let mut tail = [Key::CtrlU]
            .into_iter()
            .chain("/help".chars().map(Key::Char))
            .chain([Key::Enter, Key::Char('d'), Key::Up, Key::Down, Key::CtrlC]);
        let deadline = Instant::now() + Duration::from_secs(60);
        let keys = Console::Keys(
            Box::new(|| {
                if let Some(key) = first.take() {
                    return Ok(Some(InputEvent::Key(key)));
                }
                let frames = frames.borrow();
                let frame = frames.last().expect("prompt was shown");
                if !saw_ready {
                    let Some(ready_row) = frame
                        .rows
                        .iter()
                        .position(|line| line.trim_end() == "Ready.")
                    else {
                        assert!(Instant::now() < deadline, "no visible Ready notice");
                        return Ok(None);
                    };
                    assert_eq!(frame.cursor_row, ready_row + 1);
                    assert_eq!(frame.active_line(), "> x");
                    saw_ready = true;
                }
                let key = tail.next().expect("last key interrupts chat");
                match key {
                    Key::Char('d') => assert!(
                        frames.iter().any(|frame| {
                            frame.cursor_row > 0
                                && frame.active_line().is_empty()
                                && frame.rows[frame.cursor_row - 1].trim_end() == "> /help"
                        }),
                        "the submitted command remained visible above the next row"
                    ),
                    Key::Up => assert_eq!(frame.active_line(), "> d"),
                    Key::Down => assert_eq!(frame.active_line(), "> /help"),
                    Key::CtrlC => assert_eq!(frame.active_line(), "> d"),
                    _ => {}
                }
                Ok(Some(InputEvent::Key(key)))
            }),
            false,
        );
        run_chat(
            &mut node,
            &mut chat,
            Some(keys),
            &AtomicBool::new(false),
            SessionOptions {
                mode: Mode::Interactive,
                trace: false,
                discovery: None,
                initial: None,
            },
            TerminalDisplay {
                screen: Screen::new(80),
                pending: Vec::new(),
                frames: &frames,
            },
        )
        .unwrap();
        node.stop().unwrap();
        assert!(saw_ready, "the Ready notice was visible above the draft");
    }

    #[test]
    fn hub_flags_parse_and_report_invalid_combinations() {
        let parse = |flags: &[&str]| {
            Args::try_parse_from(std::iter::once("airgraph-chat").chain(flags.iter().copied()))
        };
        let default = parse(&[]).unwrap();
        assert!(!default.no_input);
        assert!(!default.distribution_centre);
        assert_eq!(default.shelf_limit, None);
        let hub = parse(&[
            "--no-input",
            "--plain",
            "--distribution-centre",
            "--shelf-limit",
            "disk",
        ])
        .unwrap();
        assert!(hub.no_input);
        assert!(hub.distribution_centre);
        assert_eq!(hub.shelf_limit, Some(ShelfLimit::Disk));
        let interactive = parse(&["--distribution-centre", "--shelf-limit", "1024"]).unwrap();
        assert!(!interactive.no_input);
        assert!(interactive.distribution_centre);
        assert_eq!(interactive.shelf_limit, Some(ShelfLimit::Fixed(1024)));
        for invalid in ["0", "garbage", "18446744073709551616"] {
            let error = parse(&["--shelf-limit", invalid]).err().unwrap();
            assert!(error.to_string().contains("positive byte count or disk"));
        }
        assert_eq!(
            parse(&["--no-input", "--interactive"])
                .err()
                .unwrap()
                .kind(),
            clap::error::ErrorKind::ArgumentConflict
        );
    }

    #[test]
    fn prototype_output_mode_flags_are_mutually_exclusive() {
        for mode in ["--plain", "--interactive"] {
            assert!(Args::try_parse_from(["airgraph-chat", mode]).is_ok());
        }
        assert!(Args::try_parse_from(["airgraph-chat", "--plain", "--interactive"]).is_err());
    }

    #[test]
    fn activity_plain_rows_have_only_local_labels_and_sequence() {
        use airgraph_transport::activity::{Kind, Ownership, Row, Snapshot};
        assert_eq!(input("/activity"), Ok(Input::Activity));
        assert!(input("/activity 1").is_err());
        let mut output = Vec::new();
        render_activity(&Snapshot::default(), &mut output).unwrap();
        let held = Row {
            kind: Kind::Held,
            shelf: 2,
            number: 7,
            ownership: Ownership::Unknown,
            sequence: 0,
        };
        let snapshot = Snapshot {
            rows: vec![
                held,
                Row {
                    kind: Kind::Sent,
                    sequence: 3,
                    ..held
                },
                Row {
                    kind: Kind::Received,
                    ownership: Ownership::Incoming,
                    number: 8,
                    sequence: 2,
                    ..held
                },
                Row {
                    kind: Kind::Created,
                    ownership: Ownership::Local,
                    number: 9,
                    sequence: 1,
                    ..held
                },
            ],
        };
        render_activity(&snapshot, &mut output).unwrap();
        assert_eq!(output, b"activity\t0\nactivity\t4\nheld\t2\t7\tunknown\t0\nsent\t2\t7\tunknown\t3\nreceived\t2\t8\tincoming\t2\ncreated\t2\t9\tlocal\t1\n");
    }

    #[test]
    fn card_command_accepts_no_arguments() {
        assert_eq!(input(" /card "), Ok(Input::Card));
        assert!(input("/card extra").is_err());
    }

    #[test]
    fn knock_commands_parse_the_card_and_optional_intro() {
        assert_eq!(
            input("/connect airgraph1:example"),
            Ok(Input::Connect("airgraph1:example", None))
        );
        assert_eq!(
            input("/connect airgraph1:example  hello bob"),
            Ok(Input::Connect("airgraph1:example", Some("hello bob")))
        );
        assert!(input("/connect").is_err());
        assert_eq!(input("/knocks"), Ok(Input::Knocks));
        assert!(input("/knocks extra").is_err());
    }

    #[test]
    fn connect_sends_a_64_hour_invitation() {
        let kit = tempfile::tempdir().unwrap();
        provision_fresh_kit(kit.path(), SystemClock::default().sample().unwrap().wall).unwrap();
        let recipe = profiles::load_recipe("relaxed").unwrap();
        let mut node = BlockingNode::open(chat_node_options(kit.path(), &recipe)).unwrap();
        let mut displayed = Vec::new();
        show_card(&mut node, Mode::Plain, &mut displayed).unwrap();
        let display = String::from_utf8(displayed).unwrap();
        let text = display
            .lines()
            .find(|line| line.starts_with("airgraph1:"))
            .unwrap();
        assert_eq!(text.len(), 148);
        let (public, key) = decode_contact_card(text).unwrap();
        assert_eq!(public.encode().len(), 103);
        assert!(key.is_none());
        let command = format!("/connect {text} hello bob");
        let Input::Connect(card, intro) = input(&command).unwrap() else {
            panic!("expected /connect input");
        };
        let mut output = Vec::new();
        send_contact_knock(card, intro, Mode::Plain, &mut output, |sent_card, terms| {
            assert_eq!(sent_card, text);
            assert_eq!(terms.window_hours, 64);
            assert_eq!(terms.intro.as_deref(), Some(b"hello bob".as_slice()));
            Ok([0xab; 32])
        })
        .unwrap();
        assert_eq!(
            output,
            format!("Knock queued.\nrequest\t{}\n", "ab".repeat(32)).as_bytes()
        );
        for invalid in ["airgraph1:example", &node.export_card().unwrap().unwrap()] {
            output.clear();
            send_contact_knock(invalid, None, Mode::Plain, &mut output, |_, _| {
                panic!("invalid pilot input reached submission")
            })
            .unwrap();
            assert!(output.starts_with(b"error: "));
        }
    }

    #[test]
    fn prototype_accepts_help_and_addressed_sends() {
        assert_eq!(input("/help"), Ok(Input::Help));
        for (command, target, text) in [
            ("/send Friend A hello", "Friend", "A hello"),
            (r#"/send "Friend A" hello"#, "Friend A", "hello"),
            (r#"/send "Friend: A" hello"#, "Friend: A", "hello"),
            (
                r#"/send "Friend \"A\" \\" hello"#,
                "Friend \"A\" \\",
                "hello",
            ),
            ("/send 1234abcd hello", "1234abcd", "hello"),
        ] {
            assert_eq!(input(command), Ok(Input::Send(Cow::Borrowed(target), text)));
        }
        for invalid in [
            "/send",
            "/send Friend",
            r#"/send "Friend"hello"#,
            r#"/send "Friend\q" hello"#,
        ] {
            assert!(input(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn prototype_addressed_send_keeps_the_active_conversation() {
        let dir = tempfile::tempdir().unwrap();
        let conversations = [[0x11; 32], [0x22; 32]].map(listener);
        let mut chat = Chat::new(conversations.to_vec(), dir.path().join(FILE_NAME)).unwrap();
        chat.rename("1111", "Friend").unwrap();
        chat.rename("2222", "Friend A").unwrap();
        chat.select("Friend").unwrap();
        for selector in ["Friend A", "2222"] {
            assert_eq!(chat.send_target(Some(selector)).unwrap(), [0x22; 32]);
            assert_eq!(chat.active, Some([0x11; 32]));
        }
    }

    #[test]
    fn prototype_auto_opens_a_single_conversation() {
        let dir = tempfile::tempdir().unwrap();
        let conv_id = [0x12; 32];
        let chat = Chat::new(vec![listener(conv_id)], dir.path().join(FILE_NAME)).unwrap();
        assert_eq!(chat.active, Some(conv_id));
    }

    #[test]
    fn prototype_history_records_incoming_before_returning_ack() {
        let dir = tempfile::tempdir().unwrap();
        let conv_id = [0x12; 32];
        let entry_id = [0x23; 32];
        let mut chat = Chat::new(vec![listener(conv_id)], dir.path().join(FILE_NAME)).unwrap();
        let event = NodeEvent::Message {
            conv_id,
            entry_id,
            author_cert: [0x34; 32],
            position: airgraph_core::stream::Position {
                epoch: 1,
                counter: 0,
            },
            payload: b"persist me".to_vec(),
        };
        assert_eq!(
            chat.event(
                uncorrelated(event),
                Instant::now(),
                Mode::Plain,
                &mut Vec::new(),
                no_refresh
            )
            .unwrap(),
            Some(entry_id)
        );
        let file = dir
            .path()
            .join("history")
            .join(format!("{}.jsonl", hex(&conv_id)));
        let stored = fs::read_to_string(file).unwrap();
        assert!(stored.contains("persist me"));
        assert!(stored.contains(&hex(&entry_id)));
    }

    #[test]
    fn prototype_history_command_accepts_a_count() {
        assert_eq!(input("/history"), Ok(Input::History(20)));
        assert_eq!(input("/history 5"), Ok(Input::History(5)));
        assert!(input("/history -1").is_err());
    }

    #[test]
    fn prototype_history_marks_late_interactive_messages() {
        assert_late_history(Mode::Interactive);
    }

    #[test]
    fn prototype_history_keeps_plain_messages_and_reopens_in_chain_order() {
        assert_late_history(Mode::Plain);
    }

    fn assert_late_history(mode: Mode) {
        let dir = tempfile::tempdir().unwrap();
        let conv_id = [0x12; 32];
        let author_cert = [0x34; 32];
        let path = dir.path().join(FILE_NAME);
        let rows = vec![listener(conv_id)];
        let mut chat = Chat::new(rows.clone(), path.clone()).unwrap();
        let label = chat.incoming_label(&conv_id, mode).into_owned();
        let mut visible = Vec::new();
        let mut terminal = render::Terminal::new(&mut visible, mode, Box::new(|| Some(80)));
        for (counter, text) in [(4, "later position"), (1, "earlier position")] {
            let entry_id = [counter as u8; 32];
            let mut lines = Vec::new();
            assert_eq!(
                chat.event(
                    uncorrelated(NodeEvent::Message {
                        conv_id,
                        author_cert,
                        entry_id,
                        position: airgraph_core::stream::Position { epoch: 1, counter },
                        payload: text.as_bytes().to_vec(),
                    }),
                    Instant::now(),
                    mode,
                    &mut lines,
                    no_refresh,
                )
                .unwrap(),
                Some(entry_id)
            );
            terminal.show(&lines, chat.active_label()).unwrap();
        }
        let visible = String::from_utf8(visible).unwrap();
        assert!(visible.contains(&format!("{label}: later position\n")));
        let late = if mode == Mode::Interactive {
            " (earlier message, arrived late)"
        } else {
            ""
        };
        assert!(
            visible.contains(&format!("{label}{late}: earlier position\n")),
            "{visible}"
        );

        let history = |chat: &Chat| {
            let mut output = Vec::new();
            chat.history(5, &mut output).unwrap();
            String::from_utf8(output).unwrap()
        };
        let displayed = history(&chat);
        let displayed_lines: Vec<_> = displayed.lines().collect();
        assert_eq!(displayed_lines.len(), 2);
        assert!(displayed_lines[0].ends_with("in: earlier position"));
        assert!(displayed_lines[1].ends_with("in: later position"));
        drop(chat);
        assert_eq!(history(&Chat::new(rows, path).unwrap()), displayed);

        let file = dir
            .path()
            .join("history")
            .join(format!("{}.jsonl", hex(&conv_id)));
        let disk = fs::read_to_string(file).unwrap();
        let disk_rows: Vec<serde_json::Value> = disk
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(disk_rows[0]["counter"], 4);
        assert_eq!(disk_rows[1]["counter"], 1);
        assert_eq!(disk_rows[0]["author"], hex(&author_cert));
    }

    #[test]
    fn prototype_history_reconciles_the_exact_key_and_keeps_the_latest_five() {
        let dir = tempfile::tempdir().unwrap();
        let conv_id = [0x12; 32];
        let local_author = [0x56; 32];
        let mut row = listener(conv_id);
        row.local_author = Some(local_author);
        let rows = vec![row];
        let path = dir.path().join(FILE_NAME);
        let mut chat = Chat::new(rows.clone(), path.clone()).unwrap();
        let keys: Vec<_> = (1..=6)
            .map(|n| {
                chat.pending
                    .stage(&chat.history_directory, conv_id, n.to_string())
                    .unwrap()
            })
            .collect();
        for (i, &key) in keys.iter().enumerate().rev() {
            let event = NodeEvent::PublishCommitted {
                conv_id,
                key,
                entry_id: [i as u8; 32],
                position: airgraph_core::stream::Position {
                    epoch: 1,
                    counter: i as u64,
                },
            };
            chat.event(
                uncorrelated(event),
                Instant::now(),
                Mode::Plain,
                &mut Vec::new(),
                no_refresh,
            )
            .unwrap();
        }
        assert!(chat.pending.items.is_empty());
        let reopened = Chat::new(rows, path).unwrap();
        let log = &reopened.conversations[&conv_id].log;
        assert_eq!(log.tail(20).len(), 6);
        assert_eq!(log.tail(20)[0].entry_id, hex(&[0; 32]));
        for (i, record) in log.tail(20).iter().enumerate() {
            assert_eq!(record.entry_id, hex(&[i as u8; 32]));
            assert_eq!(record.text, (i + 1).to_string());
            assert_eq!(record.dir, Direction::Out);
        }
        let mut out = Vec::new();
        reopened.history(5, &mut out).unwrap();
        let lines = String::from_utf8(out).unwrap();
        assert_eq!(lines.lines().count(), 5);
        assert!(lines.lines().next().unwrap().ends_with("out: 2"));
        assert!(lines.lines().last().unwrap().ends_with("out: 6"));
        let raw = fs::read_to_string(
            dir.path()
                .join("history")
                .join(format!("{}.jsonl", hex(&conv_id))),
        )
        .unwrap();
        for (counter, line) in (0..6).rev().zip(raw.lines()) {
            let row: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(row["author"], hex(&local_author));
            assert_eq!(row["epoch"], 1);
            assert_eq!(row["counter"], counter);
        }
    }

    #[test]
    fn prototype_history_write_failure_never_returns_an_ack() {
        let dir = tempfile::tempdir().unwrap();
        let conv_id = [0x12; 32];
        let mut chat = Chat::new(vec![listener(conv_id)], dir.path().join(FILE_NAME)).unwrap();
        fs::create_dir(
            chat.history_directory
                .join(format!("{}.jsonl", hex(&conv_id))),
        )
        .unwrap();
        let event = NodeEvent::Message {
            conv_id,
            entry_id: [0x23; 32],
            author_cert: [0x34; 32],
            position: airgraph_core::stream::Position {
                epoch: 1,
                counter: 0,
            },
            payload: b"cannot save".to_vec(),
        };
        let mut out = Vec::new();
        assert!(
            chat.event(
                uncorrelated(event),
                Instant::now(),
                Mode::Plain,
                &mut out,
                no_refresh
            )
            .is_err()
        );
        assert!(out.is_empty());
    }

    #[test]
    fn prototype_retiring_a_failed_publish_only_removes_its_command() {
        let dir = tempfile::tempdir().unwrap();
        let mut chat = Chat::new(vec![], dir.path().join(FILE_NAME)).unwrap();
        let id = [1; 32];
        let first = chat
            .pending
            .stage(&chat.history_directory, id, "first".into())
            .unwrap();
        let second = chat
            .pending
            .stage(&chat.history_directory, id, "second".into())
            .unwrap();
        chat.pending.items.get_mut(&first).unwrap().command = Some(CommandId(8));
        chat.pending.items.get_mut(&second).unwrap().command = Some(CommandId(9));
        chat.publish_failed(None, id, false).unwrap();
        assert_eq!(chat.pending.items.len(), 2);
        chat.publish_failed(Some(CommandId(8)), id, false).unwrap();
        assert!(!chat.pending.items.contains_key(&first));
        assert!(chat.pending.items.contains_key(&second));
    }

    #[test]
    fn recoverable_publish_failures_keep_text_on_disk() {
        let id = [1; 32];
        for event in [
            NodeEvent::PublishFull { conv_id: id },
            NodeEvent::PublishRejected {
                conv_id: id,
                rejection: CommandRejection::OpeningPending,
            },
            NodeEvent::PublishRejected {
                conv_id: id,
                rejection: CommandRejection::OpeningFailed,
            },
            NodeEvent::PublishRejected {
                conv_id: id,
                rejection: CommandRejection::MissingAuthor,
            },
            NodeEvent::PublishRejected {
                conv_id: id,
                rejection: CommandRejection::MissingKnowledge,
            },
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(FILE_NAME);
            let mut chat = Chat::new(Vec::new(), path.clone()).unwrap();
            let key = chat
                .pending
                .stage(&chat.history_directory, id, "keep this exact text".into())
                .unwrap();
            let command = Some(CommandId(8));
            chat.pending.items.get_mut(&key).unwrap().command = command;
            let mut out = Vec::new();
            chat.event(
                OwnedEvent { command, event },
                Instant::now(),
                Mode::Interactive,
                &mut out,
                no_refresh,
            )
            .unwrap();
            assert_eq!(chat.pending.items[&key].command, None);
            let reopened = Chat::new(Vec::new(), path).unwrap();
            assert_eq!(reopened.pending.items[&key].text, "keep this exact text");
            assert!(
                String::from_utf8(out)
                    .unwrap()
                    .contains("Text retained locally")
            );
        }
    }

    #[test]
    fn interactive_command_error_returns_to_the_prompt() {
        let failure = || Err(io::Error::other("transient command error").into());
        let mut lines = Vec::new();
        finish_command(failure(), Mode::Interactive, &mut lines).unwrap();
        let mut out = Vec::new();
        let mut terminal =
            render::Terminal::new(&mut out, Mode::Interactive, Box::new(|| Some(80)));
        terminal.input_received();
        terminal.show(&lines, Some("friend")).unwrap();
        assert_eq!(out, b"Command failed: transient command error\n[friend]> ");

        lines.clear();
        assert!(finish_command(failure(), Mode::Plain, &mut lines).is_err());
        assert!(lines.is_empty());
    }

    #[test]
    fn ea3_chat_accepts_both_offered_profiles() {
        for (profile, discover) in [("relaxed", true), ("paranoid", false)] {
            let args = Args::try_parse_from(["airgraph-chat", "--profile", profile])
                .unwrap_or_else(|_| panic!("chat rejected an offered profile: {profile}"));
            let recipe = profiles::load_recipe(&args.profile).unwrap();
            let options = chat_node_options(Path::new("kit"), &recipe);
            assert_eq!(options.levers.ask_while_discovering, discover);
            assert_eq!(options.levers.withhold, recipe.withhold);
            assert_eq!(options.read_depth, recipe.initial_read_depth);
            assert_eq!(options.minimum_depth, recipe.k_min);
        }
        let args = Args::try_parse_from(["airgraph-chat"]).unwrap();
        assert_eq!(args.profile, "relaxed");
        assert!(Args::try_parse_from(["airgraph-chat", "--profile", "other"]).is_err());
    }

    #[test]
    fn ea1_chat_displays_flags_but_keeps_piece_progress_quiet() {
        let root = tempfile::tempdir().unwrap();
        let mut chat = Chat::new(vec![], root.path().join(FILE_NAME)).unwrap();
        let now = Instant::now();
        let mut out = Vec::new();
        let blob_ref = [0xab; 32];
        for event in [
            NodeEvent::PieceArrived {
                blob_ref,
                index: 0,
                count: 1,
                kind: 0,
            },
            NodeEvent::PayloadComplete { blob_ref },
        ] {
            assert_eq!(
                chat.event(uncorrelated(event), now, Mode::Plain, &mut out, no_refresh)
                    .unwrap(),
                None
            );
        }
        assert!(out.is_empty());
        for event in [
            NodeEvent::ContentFlagged {
                conv_id: [0x12; 32],
                author_cert: [0x34; 32],
            },
            NodeEvent::PayloadConflict { blob_ref, index: 0 },
        ] {
            assert_eq!(
                chat.event(uncorrelated(event), now, Mode::Plain, &mut out, no_refresh)
                    .unwrap(),
                None
            );
        }
        let output = String::from_utf8(out).unwrap();
        assert!(
            output.contains("content flagged in 12121212"),
            "chat hid authenticated content flags"
        );
        assert!(
            output.contains("payload conflict"),
            "chat hid payload conflicts"
        );
    }

    #[test]
    fn warning_identity_keeps_the_first_and_all_changes() {
        assert!(warning_is_distinct(None, "one"));
        assert!(!warning_is_distinct(Some("one"), "one"));
        assert!(warning_is_distinct(Some("one"), "two"));
    }

    #[test]
    fn ea1_poll_output_shows_warnings_and_traces_piece_progress_only_on_request() {
        use airgraph_transport::OwnedEvent;
        use airgraph_transport::udp::{SocketError, SocketOperation};

        for trace in [false, true] {
            let mut out = Vec::new();
            let mut diagnostics = Vec::new();
            let warning = Output::PollWarning(SocketError {
                operation: SocketOperation::Receive,
                error: io::Error::other("recoverable test warning"),
            });
            assert!(
                chat_output(warning, trace, &mut out, &mut diagnostics)
                    .unwrap()
                    .is_none()
            );
            let output = String::from_utf8(out.clone()).unwrap();
            assert_eq!(output.lines().count(), 1);
            assert!(output.contains("[warning] UDP recv_from"));
            assert!(output.contains("recoverable test warning"));
            let blob_ref = [0x12; 32];
            for event in [
                NodeEvent::PieceArrived {
                    blob_ref,
                    index: 0,
                    count: 1,
                    kind: 0,
                },
                NodeEvent::PayloadComplete { blob_ref },
            ] {
                let row = Output::Event(OwnedEvent {
                    command: None,
                    event: event.clone(),
                });
                assert_eq!(
                    chat_output(row, trace, &mut out, &mut diagnostics)
                        .unwrap()
                        .map(|row| row.event),
                    Some(event)
                );
            }
            assert_eq!(out, output.as_bytes());
            let diagnostics = String::from_utf8(diagnostics).unwrap();
            assert_eq!(diagnostics.contains("PieceArrived"), trace);
            assert_eq!(diagnostics.contains("PayloadComplete"), trace);
        }
    }

    #[test]
    fn prototype_ready_once_and_remote_join_only_in_trace() {
        use airgraph_core::contract::{AddressFamily, ConnectionId, Peer, RingKey};
        use airgraph_transport::OwnedEvent;

        let dir = tempfile::tempdir().unwrap();
        let mut chat = Chat::new(vec![], dir.path().join(FILE_NAME)).unwrap();
        let ring = RingKey {
            connection: ConnectionId(1),
            family: AddressFamily::Ipv4,
        };
        let mut out = Vec::new();
        let mut diagnostics = Vec::new();
        let remote = NodeEvent::RemoteJoined {
            ring,
            peer: Peer {
                id: [0; 32],
                pointer: "127.0.0.1:1701".parse().unwrap(),
            },
        };
        for trace in [false, true] {
            for event in [
                NodeEvent::LocalReady {
                    ring,
                    id: [1; 32],
                    epoch: 1,
                },
                remote.clone(),
            ] {
                let row = Output::Event(OwnedEvent {
                    command: None,
                    event,
                });
                let event = chat_output(row, trace, &mut out, &mut diagnostics)
                    .unwrap()
                    .unwrap();
                chat.event(event, Instant::now(), Mode::Plain, &mut out, no_refresh)
                    .unwrap();
            }
            assert_eq!(!diagnostics.is_empty(), trace);
        }
        assert_eq!(out, b"ready\n");
        assert!(
            String::from_utf8(diagnostics)
                .unwrap()
                .contains("Remote peer joined.")
        );
    }

    #[test]
    fn commands_do_not_reinterpret_plain_text() {
        assert_eq!(input("  a b  "), Ok(Input::Publish("  a b  ")));
        assert_eq!(input("@friend hello"), Ok(Input::Publish("@friend hello")));
        assert_eq!(input(" /list "), Ok(Input::List));
        assert_eq!(input("/open Friend A"), Ok(Input::Open("Friend A")));
        assert_eq!(
            input("/name abc Friend A"),
            Ok(Input::Name("abc", "Friend A"))
        );
        assert_eq!(input("/quit"), Ok(Input::Quit));
        assert_eq!(input("/probe"), Ok(Input::Probe(10)));
        assert_eq!(input("/probe 42"), Ok(Input::Probe(42)));
        assert!(input("/probe 0").is_err());
        assert!(input("/probe 4 2").is_err());
        assert!(input("/name abc").is_err());
        assert!(input("/who").is_err());
    }

    #[test]
    fn automatic_public_seed_binds_wildcard_with_a_concrete_pointer() {
        let seeds = ["192.0.2.1:1702".parse().unwrap()];
        let (bind, pointer) =
            startup_addresses(None, &seeds, false, false, NonZeroU16::new(1702)).unwrap();
        assert!(bind.ip().is_unspecified(), "{bind}");
        assert!(!pointer.ip().is_unspecified(), "{pointer}");
        assert_eq!(bind.port(), pointer.port());
    }

    #[test]
    fn automatic_bind_honors_explicit_addresses_and_loopback_scope_in_both_families() {
        for (seed, loopback, wildcard) in [
            ("192.0.2.1:1702", "127.0.0.1", "0.0.0.0"),
            ("[2001:db8::1]:1702", "::1", "::"),
        ] {
            let seed: SocketAddr = seed.parse().unwrap();
            let loopback: IpAddr = loopback.parse().unwrap();
            let wildcard: IpAddr = wildcard.parse().unwrap();
            assert_eq!(automatic_bind_ip(None, &[seed], seed.is_ipv6()), wildcard);
            assert_eq!(
                automatic_bind_ip(None, &[SocketAddr::new(loopback, 1702)], seed.is_ipv6()),
                loopback
            );
            for explicit in [seed.ip(), loopback, wildcard] {
                assert_eq!(
                    automatic_bind_ip(Some(explicit), &[seed], seed.is_ipv6()),
                    explicit
                );
            }
            let (bind, pointer) = startup_addresses_with_route(
                None,
                &[seed],
                false,
                NonZeroU16::new(1702),
                |_, _| Err(io::ErrorKind::NetworkUnreachable.into()),
            )
            .unwrap();
            assert_eq!(bind, SocketAddr::new(wildcard, 1702));
            assert_eq!(pointer, SocketAddr::new(loopback, 1702));
        }
    }

    #[test]
    fn single_port_and_route() {
        let seeds = seed_addrs(["127.0.0.1:1700"], None).unwrap();
        assert_eq!(
            node_address(node_ip(None, &seeds).unwrap(), NonZeroU16::new(65535)).unwrap(),
            "127.0.0.1:65535".parse().unwrap()
        );
        assert!(seed_addrs(["127.0.0.1:0"], None).is_err());
        assert!(seed_addrs(["garbage"], None).is_err());
        assert_eq!(
            render::one_line(printable(b"hey\n\x1b[2J").unwrap()),
            "hey\\n [2J"
        );
        assert_eq!(printable(&[0xff]), None);
    }

    #[test]
    fn node_address_chooses_a_nonzero_available_udp_port() {
        let occupied = UdpSocket::bind("127.0.0.1:0").unwrap();
        let occupied_address = occupied.local_addr().unwrap();
        let bind = node_address(occupied_address.ip(), None).unwrap();
        assert_eq!(bind.ip(), occupied_address.ip());
        assert_ne!(bind.port(), 0);
        assert_ne!(bind, occupied_address);
    }

    #[test]
    fn seed_names_resolve_on_the_same_ring_and_duplicate_addresses_collapse() {
        let bind = Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        let seeds = seed_addrs(["localhost:7890", "127.0.0.1:7890"], bind).unwrap();
        assert_eq!(seeds, ["127.0.0.1:7890".parse::<SocketAddr>().unwrap()]);
        assert!(seed_addrs(["127.0.0.1:7890", "[::1]:7890"], None).is_err());
        assert!(resolve_seed("[::ffff:0.0.0.0]:7890").is_err());
    }

    #[test]
    fn offline_start_uses_the_bind_override_or_saved_family_without_resolving_seeds() {
        let dir = tempfile::tempdir().unwrap();
        let mut start = StartPointers {
            file: dir.path().join("seeds.txt"),
            explicit: vec!["invalid seed hostname".into()],
            ip: None,
            dns: None,
            domains: Vec::new(),
        };
        let port = NonZeroU16::new(1700);
        let mut saved = RecoveredNetwork {
            airplane: true,
            saved_ipv4_seeds: false,
            saved_ipv6_seeds: true,
        };
        let (ring, network) = start.ring(saved, port).unwrap();
        assert_eq!(ring.bind.ip(), Ipv6Addr::UNSPECIFIED);
        assert!(ring.seeds.is_empty() && network.airplane);

        saved.saved_ipv6_seeds = false;
        let (ring, _) = start.ring(saved, port).unwrap();
        assert_eq!(ring.bind.ip(), Ipv4Addr::UNSPECIFIED);

        start.ip = Some(Ipv4Addr::LOCALHOST.into());
        saved.saved_ipv6_seeds = true;
        let (ring, _) = start.ring(saved, port).unwrap();
        assert_eq!(ring.bind.ip(), Ipv4Addr::LOCALHOST);
    }

    #[test]
    fn first_seed_file_is_saved_without_overwriting_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seeds.txt");
        save_supplied_seeds(dir.path(), &[]).unwrap();
        assert!(!path.exists());
        for seed in ["localhost:7890", "[::1]:7891"] {
            save_supplied_seeds(dir.path(), &[seed.into()]).unwrap();
            assert_eq!(fs::read_to_string(&path).unwrap(), "localhost:7890\n");
        }
    }

    #[test]
    fn select_and_rename_only_verified_ids_and_refuse_ambiguity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let a = [0xab; 32];
        let mut b = a;
        b[4] = 0xcd;
        let mut contacts = Contacts::default();
        contacts.set(&[0; 32], "Unknown").unwrap();
        contacts.save(&path, false).unwrap();
        let rows = || [a, b].map(listener).to_vec();
        let mut chat = Chat::new(rows(), path.clone()).unwrap();
        assert!(chat.select("Unknown").is_err());
        assert!(chat.select("abababab").is_err());
        assert!(chat.active.is_none());
        assert_eq!(chat.select("ABABABABCD").unwrap(), b);
        assert_eq!(chat.label(&b), "ababababc");
        assert_eq!(chat.active, Some(b));
        assert!(chat.rename("abababab", "Buddy").is_err());
        chat.rename("ababababcd", "Buddy").unwrap();
        assert!(chat.rename("ababababab", "Buddy").is_err());
        assert_eq!(chat.select("Buddy").unwrap(), b);
        assert_eq!(chat.label(&b), "Buddy");
        let mut reopened = Chat::new(rows(), path).unwrap();
        assert_eq!(reopened.select("Buddy").unwrap(), b);
        assert_eq!(reopened.label(&b), "Buddy");
    }

    #[test]
    fn plain_list_distinguishes_explicit_prefixes_after_reopening_the_kit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let a = [0xab; 32];
        let mut b = a;
        b[4] = 0xac;
        let c = [0xcd; 32];
        let rows = || [a, b, c].map(listener).to_vec();
        let check = |chat: &Chat, origin: &str| {
            let mut out = Vec::new();
            chat.list(Mode::Plain, &mut out).unwrap();
            assert_eq!(
                String::from_utf8(out).unwrap(),
                format!(
                    "conversations\t3\n\
                     ababababab\tabababab\t0\t-\tlistener\t-\t{}\t{origin}\n\
                     ababababac\tabababab\t0\t-\tlistener\t-\t{}\tunnamed\n\
                     cdcdcdcd\tcdcdcdcd\t0\t-\tlistener\t-\t{}\t{origin}\n",
                    hex(&a),
                    hex(&b),
                    hex(&c)
                )
            );
        };
        let mut chat = Chat::new(rows(), path.clone()).unwrap();
        check(&chat, "unnamed");
        chat.rename(&hex(&a), "ababababab").unwrap();
        chat.rename(&hex(&c), "cdcdcdcd").unwrap();
        check(&chat, "named");
        drop(chat);
        check(&Chat::new(rows(), path).unwrap(), "named");
    }

    #[test]
    fn verified_message_updates_its_own_row_not_the_selected_row() {
        let dir = tempfile::tempdir().unwrap();
        let a = [0x12; 32];
        let b = [0x34; 32];
        let own = [0x56; 32];
        let rows = [a, b]
            .map(|conv_id| ConversationState {
                capability: ConversationCapability::Writable,
                local_author: Some(own),
                ..listener(conv_id)
            })
            .to_vec();
        let mut chat = Chat::new(rows, dir.path().join(FILE_NAME)).unwrap();
        chat.select("12121212").unwrap();
        chat.rename("34343434", "Buddy").unwrap();
        let event = |author_cert| {
            uncorrelated(NodeEvent::Message {
                conv_id: b,
                author_cert,
                entry_id: [7; 32],
                position: airgraph_core::stream::Position {
                    epoch: 1,
                    counter: 0,
                },
                payload: b"hello".to_vec(),
            })
        };
        let now = Instant::now();
        let mut out = Vec::new();
        assert_eq!(
            chat.event(event(own), now, Mode::Plain, &mut out, no_refresh)
                .unwrap(),
            Some([7; 32])
        );
        assert!(out.is_empty());
        assert_eq!(
            chat.event(event([0; 32]), now, Mode::Plain, &mut out, no_refresh)
                .unwrap(),
            Some([7; 32])
        );
        assert_eq!(chat.conversations[&b].unread, 1);
        let output_before_duplicate = out.clone();
        assert_eq!(
            chat.event(event([0; 32]), now, Mode::Plain, &mut out, no_refresh)
                .unwrap(),
            Some([7; 32])
        );
        assert_eq!(chat.conversations[&b].unread, 1);
        assert_eq!(out, output_before_duplicate);
        chat.list(Mode::Interactive, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("] Buddy: hello\n"));
        assert!(text.contains("* 12121212 | 12121212 | 0 | - | Ready to chat | -\n"));
        assert!(text.contains("  Buddy | 34343434 | 1 | hello | Ready to chat | -\n"));
        chat.select("Buddy").unwrap();
        let mut out = Vec::new();
        chat.list(Mode::Plain, &mut out).unwrap();
        assert!(String::from_utf8(out).unwrap().contains(&format!(
            "Buddy\t34343434\t0\thello\tready\t-\t{}\tnamed\n",
            hex(&b)
        )));
    }
}
