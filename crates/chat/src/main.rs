use airgraph_chat_contacts::{Contacts, FILE_NAME, Id, hex};
use airgraph_core::contract::CommandId;
use airgraph_core::identity::{author_fingerprint, decode_shareable_card};
use airgraph_core::opening::PrekeyPolicy;
use airgraph_transport::blocking::{
    BlockingError, BlockingNode, BlockingOptions, BlockingRing, ReaderLevers, ShelfLimit,
};
use airgraph_transport::driver::{DriverError, Output, OwnedEvent, SystemClock};
use airgraph_transport::provision::provision_fresh_kit;
use airgraph_transport::udp::{SocketError, SocketOperation};
use airgraph_transport::{ConversationInfo, KnockTerms, MoverError, NodeEvent};
use clap::Parser;
use history::{Direction, Log, PendingSend, PendingSends, Record};
use mode::Mode;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::io::{self, BufRead, Write};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

mod dial;
mod dns;
mod history;
mod local_time;
mod mode;
mod probe;
#[path = "../../cli/src/profiles.rs"]
mod profiles;
mod render;

const POLL: Duration = Duration::from_millis(25);
const DEFAULT_HISTORY_COUNT: usize = 20;
const HELP: &str = "/list | /card | /connect <airgraph1:...> [intro...] | /knocks | /open <target> | /send <target> <text> | /history [n] | /name <ID prefix> <nickname> | /probe [n] | /help | /quit";
const HUB_HELP: &str = "Startup options: --distribution-centre (tenant every floor shelf) | --shelf-limit <BYTES|disk> | --no-input (plain output until interrupted)";
const CONTACT_WINDOW_HOURS: u64 = airgraph_wire::v0::NETWORK_EPOCH_HOURS;
static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Parser)]
#[command(version, about = "Run an Airgraph chat participant")]
struct Args {
    /// Data directory to open or initialize (default: beside the binary).
    #[arg(long)]
    data: Option<PathBuf>,
    /// Seed address or hostname and UDP port; repeat as needed. Overrides discovery.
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
    /// Override the local address selected from the route to the seed.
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
    /// Use line-oriented input and output, even on a terminal.
    #[arg(long, conflicts_with = "interactive")]
    plain: bool,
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
    List,
    Card,
    Connect(&'a str, Option<&'a str>),
    Knocks,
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
            _ => Err("Usage: /name <ID prefix> <nickname>"),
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
    let resolved = seeds
        .into_iter()
        .map(resolve_seed)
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

fn load_seeds(data: &Path, args: &Args) -> Result<(Vec<SocketAddr>, Vec<String>)> {
    if !args.seed.is_empty() {
        let seeds = seed_addrs(args.seed.iter().map(String::as_str), args.ip)?;
        return Ok((seeds, args.seed.clone()));
    }
    let path = data.join("seeds.txt");
    if args.domain.is_empty() {
        match fs::read_to_string(&path) {
            Ok(text) => {
                let entries = text.lines().map(str::trim).filter(|line| !line.is_empty());
                return Ok((seed_addrs(entries, args.ip)?, Vec::new()));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("{}: {error}", path.display()).into()),
        }
    }
    let hint = || {
        format!(
            "Pass --domain DOMAIN, --seed ADDR:PORT, or supply {}",
            path.display()
        )
    };
    let discovered =
        discover_seeds(args).map_err(|error| format!("DNS bootstrap: {error}. {}", hint()))?;
    let Some(first) = discovered.first() else {
        return Err(format!("DNS bootstrap found no seed. {}", hint()).into());
    };
    // Persist only the family used by this single-ring chat instance, so
    // rediscovery is not needed when the file is read on the next run.
    let seeds: Vec<_> = discovered
        .iter()
        .copied()
        .filter(|seed| seed.is_ipv4() == first.is_ipv4())
        .collect();
    let saved = seeds.iter().map(SocketAddr::to_string).collect();
    Ok((seeds, saved))
}

fn discover_seeds(args: &Args) -> Result<Vec<SocketAddr>> {
    let resolver = dns::Resolver::new(args.dns)?;
    let unix_seconds = SystemClock::default().sample()?.wall.0.as_secs();
    if args.domain.is_empty() {
        eprintln!("Looking for an Airgraph bootstrap seed using DNS...");
        return Ok(dial::scan_dial_seeds(&resolver, unix_seconds, args.ip)?);
    }
    let mut seeds = Vec::new();
    let mut seen = BTreeSet::new();
    for domain in &args.domain {
        seeds.extend(
            dial::resolve_domain_seeds(&resolver, domain, unix_seconds, args.ip)?
                .into_iter()
                .filter(|seed| seen.insert(*seed)),
        );
    }
    Ok(seeds)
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

fn ensure_state(data: &Path) -> Result<()> {
    match fs::symlink_metadata(data.join("state")) {
        Ok(_) => return Ok(()),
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
    Ok(())
}

fn node_ip(ip: Option<IpAddr>, seeds: &[SocketAddr]) -> io::Result<IpAddr> {
    let seed = seeds[0]; // seed_addrs requires one or more addresses.
    match ip {
        Some(ip) => Ok(ip),
        None => {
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

fn chat_node_options(
    data: &Path,
    bind: SocketAddr,
    seeds: Vec<SocketAddr>,
    recipe: &profiles::Recipe,
) -> BlockingOptions {
    BlockingOptions {
        path: data.join("state"),
        create: false,
        ring: Some(BlockingRing { bind, seeds }),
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

fn start_chat_node(
    args: &Args,
    data: &Path,
    ip: IpAddr,
    seeds: Vec<SocketAddr>,
    recipe: &profiles::Recipe,
) -> Result<BlockingNode> {
    let remembered = if args.port.is_none() {
        load_remembered_port(data)?
    } else {
        None
    };
    let mut bind = node_address(ip, args.port.or(remembered))?;
    let start = |bind| {
        let options = chat_node_options(data, bind, seeds.clone(), recipe);
        let shelf_limit = args.shelf_limit.unwrap_or_default();
        let mut node = if args.distribution_centre {
            BlockingNode::open_distribution_centre(options, shelf_limit)?
        } else {
            BlockingNode::open_with_shelf_limit(options, shelf_limit)?
        };
        if args.trace {
            node.enable_observations()?;
        }
        node.start()?;
        Ok(node)
    };
    let node = match start(bind) {
        Err(BlockingError::Node(DriverError::Mover(MoverError::Socket(SocketError {
            operation: SocketOperation::Bind,
            error,
        }))))
            if args.port.is_none() && error.kind() == io::ErrorKind::AddrInUse =>
        {
            // The mover binds after the probe socket has been released.
            // Handle a collision even when the first port was OS-selected.
            bind = node_address(ip, None)?;
            if let Some(port) = remembered {
                eprintln!(
                    "airgraph-chat: remembered UDP port {port} is in use; using {}",
                    bind.port()
                );
            }
            start(bind)?
        }
        result => result?,
    };
    if remembered.is_none_or(|port| port.get() != bind.port()) {
        save_port(data, bind.port())?;
    }
    Ok(node)
}

fn printable(payload: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(payload).ok()?;
    (!text.trim().is_empty()).then_some(text)
}

struct Conversation {
    id: Id,
    hex: String,
    local_author: Option<Id>,
    log: Log,
    unread: usize,
    probe: Option<probe::Batch>,
}

impl Conversation {
    fn new(info: ConversationInfo, directory: &Path) -> io::Result<Self> {
        Ok(Self {
            id: info.conv_id,
            hex: hex(&info.conv_id),
            local_author: info.local_author,
            log: Log::open(directory, &info.conv_id)?,
            unread: 0,
            probe: None,
        })
    }

    fn short_id(&self) -> &str {
        &self.hex[..8]
    }

    fn label<'a>(&'a self, contacts: &'a Contacts) -> &'a str {
        contacts
            .nickname(&self.id)
            .unwrap_or_else(|| self.short_id())
    }

    fn start_probe(&mut self, count: u32) -> Result<()> {
        if self.local_author.is_none() {
            return Err("This conversation has no local writer.".into());
        }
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
        publish: impl FnOnce(Id, String) -> Result<()>,
    ) -> Result<()> {
        let Some(batch) = &mut self.probe else {
            return Ok(());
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
        } else if let Some(probe) = batch.start_next(Instant::now(), probe::unix_ms()) {
            publish(self.id, probe.text())?;
            writeln!(
                out,
                "[{label}] Probe {} sent (send_ms={}).",
                probe.seq, probe.sent_ms
            )?;
        }
        Ok(())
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
}

impl Chat {
    fn new(rows: Vec<ConversationInfo>, contact_file: PathBuf) -> Result<Self> {
        let contacts = Contacts::load(&contact_file)
            .map_err(|e| format!("{}: {e}", contact_file.display()))?;
        let data = contact_file
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let history_directory = history::open_directory(data)?;
        let pending = PendingSends::load(&history_directory)?;
        let active = (rows.len() == 1).then(|| rows[0].conv_id);
        let conversations = rows
            .into_iter()
            .map(|row| Ok((row.conv_id, Conversation::new(row, &history_directory)?)))
            .collect::<io::Result<_>>()?;
        Ok(Self {
            conversations,
            contact_file,
            contacts,
            history_directory,
            pending,
            active,
            ready: false,
        })
    }

    fn resolve(&self, selector: &str, by_name: bool) -> Result<Id> {
        let prefix = (!selector.is_empty() && selector.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| selector.to_ascii_lowercase());
        let mut matches = self.conversations.values().filter(|row| {
            (by_name && self.contacts.nickname(&row.id) == Some(selector))
                || prefix.as_ref().is_some_and(|p| row.hex.starts_with(p))
        });
        let id = matches
            .next()
            .ok_or("No matching conversation; use /list.")?
            .id;
        if matches.next().is_some() {
            return Err("Ambiguous conversation; use a longer ID prefix.".into());
        }
        Ok(id)
    }

    fn select(&mut self, selector: &str) -> Result<&str> {
        let id = self.resolve(selector, true)?;
        self.active = Some(id);
        let row = self
            .conversations
            .get_mut(&id)
            .expect("selected conversation");
        row.unread = 0;
        Ok(row.label(&self.contacts))
    }

    fn active_label(&self) -> Option<&str> {
        self.active
            .map(|id| self.conversations[&id].label(&self.contacts))
    }

    fn send_target(&self, selector: Option<&str>) -> Result<Id> {
        match selector {
            Some(selector) => self.resolve(selector, true),
            None => self
                .active
                .ok_or_else(|| "Open a conversation first; use /list.".into()),
        }
    }

    fn history(&self, count: usize, out: &mut impl Write) -> io::Result<()> {
        if let Some(id) = self.active {
            for record in self.conversations[&id].log.tail(count) {
                render::history(out, record)?;
            }
        }
        Ok(())
    }

    fn resume_pending(&mut self, node: &mut BlockingNode) -> Result<()> {
        for (&key, pending) in &mut self.pending.items {
            submit_pending(node, key, pending)?;
        }
        Ok(())
    }

    fn publish_committed(&mut self, conversation: Id, key: u64, entry_id: Id) -> io::Result<()> {
        if let Some(pending) = self.pending.items.get(&key) {
            if pending.conversation != conversation {
                return Err(io::Error::other(
                    "chat publish receipt conversation mismatch",
                ));
            }
            let row = self
                .conversations
                .get_mut(&conversation)
                .ok_or_else(|| io::Error::other("chat publish receipt for unknown conversation"))?;
            row.log.append(Record::new(
                history::unix_elapsed().as_secs(),
                Direction::Out,
                entry_id,
                pending.text.clone(),
            ))?;
            self.pending.remove(&self.history_directory, key)?;
        }
        Ok(())
    }

    fn publish_failed(&mut self, command: Option<CommandId>, conversation: Id) -> io::Result<()> {
        let key = command.and_then(|command| {
            self.pending.items.iter().find_map(|(&key, pending)| {
                (pending.command == Some(command) && pending.conversation == conversation)
                    .then_some(key)
            })
        });
        if let Some(key) = key {
            self.pending.remove(&self.history_directory, key)?;
        }
        Ok(())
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
        if mode == Mode::Interactive {
            if self.conversations.is_empty() {
                return writeln!(out, "No established conversations.");
            }
            writeln!(out, "  Nickname | ID | Unread | Last message")?;
        }
        for row in self.conversations.values() {
            let active = if self.active == Some(row.id) {
                '*'
            } else {
                ' '
            };
            let last = row
                .log
                .tail(1)
                .last()
                .map_or_else(|| "-".into(), |record| render::snippet(&record.text));
            let label = row.label(&self.contacts);
            let id = row.short_id();
            let unread = row.unread;
            match mode {
                Mode::Plain => writeln!(out, "{label}\t{id}\t{unread}\t{last}")?,
                Mode::Interactive => writeln!(out, "{active} {label} | {id} | {unread} | {last}")?,
            }
        }
        Ok(())
    }

    fn event(
        &mut self,
        event: NodeEvent,
        now: Instant,
        mode: Mode,
        out: &mut impl Write,
    ) -> io::Result<Option<Id>> {
        match event {
            NodeEvent::LocalReady { .. } if !self.ready => {
                self.ready = true;
                match mode {
                    Mode::Plain => writeln!(out, "ready")?,
                    Mode::Interactive => writeln!(out, "Ready.")?,
                }
            }
            NodeEvent::PublishFull { .. } => {
                render::error(out, mode, "Message not sent: store full.")?;
            }
            NodeEvent::PublishRejected { rejection, .. } => {
                render::error(out, mode, format!("Could not publish: {rejection}"))?;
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
                ..
            } => {
                self.publish_committed(conv_id, key, entry_id)?;
            }
            NodeEvent::Message {
                conv_id,
                author_cert,
                entry_id,
                payload,
                ..
            } => {
                let recv_ms = probe::unix_ms();
                if let Some(row) = self.conversations.get_mut(&conv_id) {
                    if row.local_author == Some(author_cert) {
                        return Ok(Some(entry_id));
                    }
                    let text = String::from_utf8_lossy(&payload);
                    let fresh = row.log.append(Record::new(
                        recv_ms / 1000,
                        Direction::In,
                        entry_id,
                        text.into_owned(),
                    ))?;
                    if !fresh {
                        return Ok(Some(entry_id));
                    }
                    let inactive = self.active != Some(conv_id);
                    if inactive {
                        row.unread += 1;
                    }
                    let label = self.contacts.nickname(&row.id).unwrap_or(&row.hex[..8]);
                    if let Some(reply) = probe::parse_reply(&payload)
                        && let Some(batch) = &mut row.probe
                        && let Some(sample) = batch.accept(reply, now, recv_ms)
                    {
                        write_probe_sample(out, label, &entry_id, sample)?;
                    } else if let Some(text) = printable(&payload) {
                        render::message(out, mode, &local_time::now(), label, inactive, text)?;
                    }
                    return Ok(Some(entry_id));
                }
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

    fn start_probe(&mut self, count: u32) -> Result<()> {
        let id = self.active.ok_or("Open a conversation first; use /list.")?;
        self.conversations
            .get_mut(&id)
            .expect("selected conversation")
            .start_probe(count)
    }

    fn advance_probes(&mut self, node: &mut BlockingNode, out: &mut impl Write) -> Result<()> {
        for row in self
            .conversations
            .values_mut()
            .filter(|row| row.probe.is_some())
        {
            let label = row.label(&self.contacts).to_owned();
            row.advance_probe(&label, out, |id, text| {
                stage_publish(&self.history_directory, &mut self.pending, node, id, text)
            })?;
        }
        Ok(())
    }
}

fn submit_pending(node: &mut BlockingNode, key: u64, send: &mut PendingSend) -> Result<()> {
    send.command =
        Some(node.submit_keyed_publish(send.conversation, key, send.text.as_bytes().to_vec())?);
    Ok(())
}

fn stage_publish(
    directory: &Path,
    pending: &mut PendingSends,
    node: &mut BlockingNode,
    id: Id,
    text: String,
) -> Result<()> {
    let key = pending.stage(directory, id, text)?;
    submit_pending(node, key, pending.items.get_mut(&key).expect("just staged"))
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
    mode: Mode,
    trace: bool,
    lines: &mut impl Write,
) -> io::Result<Option<Id>> {
    let Some(row) = chat_output(row, trace, lines, &mut io::stderr().lock())? else {
        return Ok(None);
    };
    if let NodeEvent::PublishFull { conv_id } | NodeEvent::PublishRejected { conv_id, .. } =
        &row.event
    {
        chat.publish_failed(row.command, *conv_id)?;
    }
    chat.event(row.event, Instant::now(), mode, lines)
}

fn console() -> io::Result<Receiver<io::Result<String>>> {
    let (tx, rx) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("chat-input".into())
        .spawn(move || {
            for line in io::stdin().lock().lines() {
                if tx.send(line).is_err() {
                    break;
                }
            }
        })?;
    Ok(rx)
}

fn install_stop_handlers(_no_input: bool) -> Result<()> {
    ctrlc::set_handler(|| STOP_REQUESTED.store(true, Ordering::Relaxed))?;
    #[cfg(unix)]
    if _no_input {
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

fn run_chat(
    node: &mut BlockingNode,
    chat: &mut Chat,
    keys: Option<Receiver<io::Result<String>>>,
    stop: &AtomicBool,
    mode: Mode,
    trace: bool,
    out: impl Write,
) -> Result<()> {
    let mut terminal = render::Terminal::new(out, mode);
    let mut lines = Vec::new();
    chat.resume_pending(node)?;
    if mode == Mode::Interactive {
        lines.extend_from_slice(b"Connecting...\n");
        chat.history(DEFAULT_HISTORY_COUNT, &mut lines)?;
    }
    if chat.conversations.is_empty() {
        lines.extend_from_slice(b"No established conversations. Use /card, /connect, or /help.\n");
    }
    terminal.show(&lines, chat.active_label())?;
    lines.clear();
    while !stop.load(Ordering::Relaxed) {
        if let Some(keys) = &keys {
            match keys.try_recv() {
                Ok(line) => {
                    terminal.input_received();
                    match input(&line?) {
                        Ok(Input::Quit) => return Ok(()),
                        Ok(command) => run_command(command, chat, node, mode, &mut lines)?,
                        Err(detail) => render::error(&mut lines, mode, detail)?,
                    }
                }
                Err(TryRecvError::Disconnected) => return Ok(()),
                Err(TryRecvError::Empty) => {}
            }
        }
        chat.advance_probes(node, &mut lines)?;
        terminal.show(&lines, chat.active_label())?;
        lines.clear();
        if let Some(row) = node.poll_output(POLL)? {
            let entry = apply_output(row, chat, mode, trace, &mut lines)?;
            terminal.show(&lines, chat.active_label())?;
            lines.clear();
            if let Some(entry) = entry {
                node.acknowledge(entry)?;
            }
        }
    }
    Ok(())
}

fn run_command(
    command: Input<'_>,
    chat: &mut Chat,
    node: &mut BlockingNode,
    mode: Mode,
    out: &mut impl Write,
) -> Result<()> {
    match command {
        Input::List => chat.list(mode, out)?,
        Input::Card => show_card(node, mode, out)?,
        Input::Connect(card, intro) => {
            send_contact_knock(card, intro, mode, out, |card, terms| {
                node.send_knock(card, terms)
            })?
        }
        Input::Knocks => render::knocks(out, node.list_knocks()?)?,
        Input::Open(selector) => match chat.select(selector) {
            Ok(label) => {
                writeln!(out, "Opened {label}.")?;
                if mode == Mode::Interactive {
                    chat.history(DEFAULT_HISTORY_COUNT, out)?;
                }
            }
            Err(error) => render::error(out, mode, error)?,
        },
        Input::Name(id, nickname) => match chat.rename(id, nickname) {
            Ok(()) => writeln!(out, "Named {nickname}.")?,
            Err(error) => {
                render::error(out, mode, format!("Could not name conversation: {error}"))?
            }
        },
        Input::Probe(count) => match chat.start_probe(count) {
            Ok(()) => {}
            Err(error) => render::error(out, mode, error)?,
        },
        Input::History(count) => match chat.send_target(None) {
            Ok(_) => chat.history(count, out)?,
            Err(error) => render::error(out, mode, error)?,
        },
        Input::Send(target, text) => send_text(chat, node, mode, out, Some(&target), text)?,
        Input::Publish(text) => send_text(chat, node, mode, out, None, text)?,
        Input::Help => writeln!(out, "{HELP}\n{HUB_HELP}")?,
        Input::Ignore | Input::Quit => {}
    }
    Ok(())
}

fn send_contact_knock(
    card: &str,
    intro: Option<&str>,
    mode: Mode,
    out: &mut impl Write,
    send: impl FnOnce(String, KnockTerms) -> std::result::Result<u64, BlockingError>,
) -> Result<()> {
    let terms = KnockTerms {
        epoch_hours: airgraph_wire::v0::MIN_EPOCH_HOURS,
        window_hours: CONTACT_WINDOW_HOURS,
        intro: intro.map(|text| text.as_bytes().to_vec()),
    };
    match send(card.to_owned(), terms) {
        Ok(_) => writeln!(out, "Knock queued.")?,
        Err(error) => render::error(out, mode, error)?,
    }
    Ok(())
}

fn show_card(node: &mut BlockingNode, mode: Mode, out: &mut impl Write) -> Result<()> {
    match node.export_card()? {
        Some(encoded) => {
            let (card, _) = decode_shareable_card(&encoded)
                .map_err(|error| format!("node exported an invalid contact card: {error:?}"))?;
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
    target: Option<&str>,
    text: &str,
) -> Result<()> {
    match chat.send_target(target) {
        Ok(id) => stage_publish(
            &chat.history_directory,
            &mut chat.pending,
            node,
            id,
            text.into(),
        ),
        Err(error) => Ok(render::error(out, mode, error)?),
    }
}

fn drain_stopped_chat(
    node: &mut BlockingNode,
    chat: &mut Chat,
    mode: Mode,
    trace: bool,
    mut out: impl Write,
) -> Result<()> {
    while let Some(row) = node.poll_output(Duration::ZERO)? {
        let entry = apply_output(row, chat, mode, trace, &mut out)?;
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
    let data = match &args.data {
        Some(data) => data.clone(),
        None => std::env::current_exe()?
            .parent()
            .ok_or("binary has no parent folder")?
            .to_path_buf(),
    };
    let (seeds, supplied) = load_seeds(&data, &args)?;
    let ip = node_ip(args.ip, &seeds)?;
    let recipe = profiles::load_recipe(&args.profile)?;
    ensure_state(&data).map_err(|error| format!("{}: {error}", data.display()))?;
    install_stop_handlers(args.no_input)?;
    let mut node = start_chat_node(&args, &data, ip, seeds, &recipe)
        .map_err(|error| format!("{}: {error}", data.join("state").display()))?;
    if args.distribution_centre {
        let status = node.status()?;
        eprintln!(
            "Distribution centre: {} floor shelves",
            status.distribution_centre_shelves
        );
    }
    save_supplied_seeds(&data, &supplied)?;
    let mut chat = Chat::new(node.list_conversations()?, data.join(FILE_NAME))?;
    let result = (|| {
        run_chat(
            &mut node,
            &mut chat,
            (!args.no_input).then(console).transpose()?,
            &STOP_REQUESTED,
            mode,
            args.trace,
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
    fn chat_configures_prekey_policy_for_both_profiles() {
        for profile in profiles::PROFILE_NAMES {
            let recipe = profiles::load_recipe(profile).unwrap();
            let addr = "127.0.0.1:1701".parse().unwrap();
            let options = chat_node_options(Path::new("kit"), addr, vec![addr], &recipe);
            let policy = options.prekey_policy.expect("chat has an opening policy");
            assert_eq!(policy.window_epochs, 16);
            assert_eq!(policy.settle_epochs, 4);
        }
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
        let Input::Connect(card, intro) = input("/connect airgraph1:example hello bob").unwrap()
        else {
            panic!("expected /connect input");
        };
        let mut output = Vec::new();
        send_contact_knock(card, intro, Mode::Plain, &mut output, |sent_card, terms| {
            assert_eq!(sent_card, "airgraph1:example");
            assert_eq!(terms.window_hours, 64);
            assert_eq!(terms.intro.as_deref(), Some(b"hello bob".as_slice()));
            Ok(1)
        })
        .unwrap();
        assert_eq!(output, b"Knock queued.\n");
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
        let conversations = [[0x11; 32], [0x22; 32]].map(|conv_id| ConversationInfo {
            conv_id,
            local_author: None,
        });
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
        let chat = Chat::new(
            vec![ConversationInfo {
                conv_id,
                local_author: None,
            }],
            dir.path().join(FILE_NAME),
        )
        .unwrap();
        assert_eq!(chat.active, Some(conv_id));
    }

    #[test]
    fn prototype_history_records_incoming_before_returning_ack() {
        let dir = tempfile::tempdir().unwrap();
        let conv_id = [0x12; 32];
        let entry_id = [0x23; 32];
        let mut chat = Chat::new(
            vec![ConversationInfo {
                conv_id,
                local_author: None,
            }],
            dir.path().join(FILE_NAME),
        )
        .unwrap();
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
            chat.event(event, Instant::now(), Mode::Plain, &mut Vec::new())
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
    fn prototype_history_reconciles_the_exact_key_and_keeps_the_latest_five() {
        let dir = tempfile::tempdir().unwrap();
        let conv_id = [0x12; 32];
        let rows = vec![ConversationInfo {
            conv_id,
            local_author: None,
        }];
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
            chat.event(event, Instant::now(), Mode::Plain, &mut Vec::new())
                .unwrap();
        }
        assert!(chat.pending.items.is_empty());
        let reopened = Chat::new(rows, path).unwrap();
        let log = &reopened.conversations[&conv_id].log;
        assert_eq!(log.tail(20).len(), 6);
        assert_eq!(log.tail(20)[0].entry_id, hex(&[5; 32]));
        for (i, record) in log.tail(20).iter().rev().enumerate() {
            assert_eq!(record.entry_id, hex(&[i as u8; 32]));
            assert_eq!(record.text, (i + 1).to_string());
            assert_eq!(record.dir, Direction::Out);
        }
        let mut out = Vec::new();
        reopened.history(5, &mut out).unwrap();
        let lines = String::from_utf8(out).unwrap();
        assert_eq!(lines.lines().count(), 5);
        assert!(lines.lines().next().unwrap().ends_with("out: 5"));
        assert!(lines.lines().last().unwrap().ends_with("out: 1"));
    }

    #[test]
    fn prototype_history_write_failure_never_returns_an_ack() {
        let dir = tempfile::tempdir().unwrap();
        let conv_id = [0x12; 32];
        let mut chat = Chat::new(
            vec![ConversationInfo {
                conv_id,
                local_author: None,
            }],
            dir.path().join(FILE_NAME),
        )
        .unwrap();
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
            chat.event(event, Instant::now(), Mode::Plain, &mut out)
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
        chat.publish_failed(None, id).unwrap();
        assert_eq!(chat.pending.items.len(), 2);
        chat.publish_failed(Some(CommandId(8)), id).unwrap();
        assert!(!chat.pending.items.contains_key(&first));
        assert!(chat.pending.items.contains_key(&second));
    }

    #[test]
    fn ea3_chat_accepts_both_offered_profiles() {
        for (profile, discover) in [("relaxed", true), ("paranoid", false)] {
            let args = Args::try_parse_from(["airgraph-chat", "--profile", profile])
                .unwrap_or_else(|_| panic!("chat rejected an offered profile: {profile}"));
            let recipe = profiles::load_recipe(&args.profile).unwrap();
            let addr = "127.0.0.1:1701".parse().unwrap();
            let options = chat_node_options(Path::new("kit"), addr, vec![addr], &recipe);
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
            assert_eq!(chat.event(event, now, Mode::Plain, &mut out).unwrap(), None);
        }
        assert!(out.is_empty());
        for event in [
            NodeEvent::ContentFlagged {
                conv_id: [0x12; 32],
                author_cert: [0x34; 32],
            },
            NodeEvent::PayloadConflict { blob_ref, index: 0 },
        ] {
            assert_eq!(chat.event(event, now, Mode::Plain, &mut out).unwrap(), None);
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
                chat.event(event.event, Instant::now(), Mode::Plain, &mut out)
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
        let rows = || {
            [a, b]
                .map(|conv_id| ConversationInfo {
                    conv_id,
                    local_author: None,
                })
                .to_vec()
        };
        let mut chat = Chat::new(rows(), path.clone()).unwrap();
        assert!(chat.select("Unknown").is_err());
        assert!(chat.select("abababab").is_err());
        assert!(chat.active.is_none());
        assert_eq!(chat.select("ABABABABCD").unwrap(), "abababab");
        assert_eq!(chat.active, Some(b));
        assert!(chat.rename("abababab", "Buddy").is_err());
        chat.rename("ababababcd", "Buddy").unwrap();
        assert!(chat.rename("ababababab", "Buddy").is_err());
        assert_eq!(chat.select("Buddy").unwrap(), "Buddy");
        assert_eq!(
            Chat::new(rows(), path).unwrap().select("Buddy").unwrap(),
            "Buddy"
        );
    }

    #[test]
    fn verified_message_updates_its_own_row_not_the_selected_row() {
        let dir = tempfile::tempdir().unwrap();
        let a = [0x12; 32];
        let b = [0x34; 32];
        let own = [0x56; 32];
        let rows = [a, b]
            .map(|conv_id| ConversationInfo {
                conv_id,
                local_author: Some(own),
            })
            .to_vec();
        let mut chat = Chat::new(rows, dir.path().join(FILE_NAME)).unwrap();
        chat.select("12121212").unwrap();
        chat.rename("34343434", "Buddy").unwrap();
        let event = |author_cert| NodeEvent::Message {
            conv_id: b,
            author_cert,
            entry_id: [7; 32],
            position: airgraph_core::stream::Position {
                epoch: 1,
                counter: 0,
            },
            payload: b"hello".to_vec(),
        };
        let now = Instant::now();
        let mut out = Vec::new();
        assert_eq!(
            chat.event(event(own), now, Mode::Plain, &mut out).unwrap(),
            Some([7; 32])
        );
        assert!(out.is_empty());
        assert_eq!(
            chat.event(event([0; 32]), now, Mode::Plain, &mut out)
                .unwrap(),
            Some([7; 32])
        );
        assert_eq!(chat.conversations[&b].unread, 1);
        let output_before_duplicate = out.clone();
        assert_eq!(
            chat.event(event([0; 32]), now, Mode::Plain, &mut out)
                .unwrap(),
            Some([7; 32])
        );
        assert_eq!(chat.conversations[&b].unread, 1);
        assert_eq!(out, output_before_duplicate);
        chat.list(Mode::Interactive, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("] Buddy: hello\n"));
        assert!(text.contains("* 12121212 | 12121212 | 0 | -\n"));
        assert!(text.contains("  Buddy | 34343434 | 1 | hello\n"));
        chat.select("Buddy").unwrap();
        let mut out = Vec::new();
        chat.list(Mode::Plain, &mut out).unwrap();
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("Buddy\t34343434\t0\thello\n")
        );
    }
}
