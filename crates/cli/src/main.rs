//! Headless app. Node calls use the FFI handle, including Rust-only keyed publish.

use airgraph::*;
use commands::{Command, Line, NodeArgs, parse_command, parse_line};
use inbox::{Inbox, Item};
use profiles::{Recipe, load_recipe};
use serde_json::{Value, json};
use std::ffi::CStr;
use std::io::{self, BufRead, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::mpsc::{self, TryRecvError};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{fs, ptr, thread};

pub mod commands;
pub mod inbox;
pub mod profiles;

fn main() {
    let command = parse_command(std::env::args_os()).unwrap_or_else(|err| err.exit());
    let output = io::stdout();
    let mut output = Rows::new(output.lock());
    let result = match command {
        Command::Version => writeln!(output.writer, "{}", render_version()),
        Command::Node(args) => run_node(&args, &mut output),
        Command::Import {
            state,
            bundle,
            author,
        } => import(&state, &bundle, &author, &mut output),
    };
    if let Err(error) = result {
        eprintln!("airgraph: {error}");
        std::process::exit(1);
    }
}

struct Rows<W> {
    writer: W,
    process: String,
    sequence: u64,
}

impl<W: Write> Rows<W> {
    fn new(writer: W) -> Self {
        let start = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        Self {
            writer,
            process: format!("{}-{start}", std::process::id()),
            sequence: 0,
        }
    }
    fn emit(&mut self, mut value: Value) -> io::Result<()> {
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| io::Error::other("sequence exhausted"))?;
        value["process"] = json!(self.process);
        value["seq"] = json!(self.sequence);
        serde_json::to_writer(&mut self.writer, &value)?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()
    }
}

fn checked(handle: *const AgNode, operation: &str, code: AgResult) -> io::Result<()> {
    if code == AG_OK {
        Ok(())
    } else {
        // The ABI owns this string only until the next result call or free.
        let diagnostic = unsafe { ag_last_error(handle) };
        let detail = if diagnostic.is_null() {
            String::new()
        } else {
            format!(
                ": {}",
                unsafe { CStr::from_ptr(diagnostic) }.to_string_lossy()
            )
        };
        Err(io::Error::other(format!(
            "{operation}: C ABI result {code}{detail}"
        )))
    }
}

fn bytes(value: &[u8]) -> io::Result<AgBytes> {
    Ok(AgBytes {
        data: value.as_ptr(),
        len: value.len().try_into().map_err(io::Error::other)?,
    })
}

impl Node {
    fn publish(&mut self, conv_id: [u8; 32], text: &str) -> io::Result<()> {
        match unsafe { publish_with_capacity(self.0, conv_id, text.as_bytes().to_vec()) } {
            Ok(true) => Ok(()),
            Ok(false) => Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "box archive full",
            )),
            Err(code) => self.checked("publish", code),
        }
    }

    fn publish_once(&mut self, conv_id: [u8; 32], key: u64, text: String) -> io::Result<()> {
        match unsafe { publish_keyed(self.0, conv_id, key, text.into_bytes()) } {
            Ok(PublishOutcome::Committed(_)) => Ok(()),
            Ok(PublishOutcome::Full) => Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "box archive full",
            )),
            Err(code) => self.checked("publish", code),
        }
    }
}

fn list_conversations(node: &Node) -> io::Result<Value> {
    let mut count = 0;
    node.checked("list conversations", unsafe {
        ag_list_conversations(node.0, ptr::null_mut(), 0, &mut count)
    })?;
    let mut rows = vec![AgConversation::default(); count.try_into().map_err(io::Error::other)?];
    node.checked("list conversations", unsafe {
        ag_list_conversations(node.0, rows.as_mut_ptr(), count, &mut count)
    })?;
    let list: Vec<_> = rows
        .iter()
        .map(|row| {
            json!({
                "conv_id": hex(&row.conv_id),
                "local_author": (row.has_writer != 0).then(|| hex(&row.local_author)),
            })
        })
        .collect();
    Ok(json!({"event":"conversations", "conversations":list}))
}

fn encode_address(pointer: SocketAddr) -> io::Result<AgAddress> {
    let mut address = AgAddress {
        port: pointer.port(),
        ..AgAddress::default()
    };
    match pointer {
        SocketAddr::V4(v4) => {
            address.family = 4;
            address.bytes[..4].copy_from_slice(&v4.ip().octets());
        }
        SocketAddr::V6(v6) if v6.scope_id() == 0 && v6.flowinfo() == 0 => {
            address.family = 6;
            address.bytes = v6.ip().octets();
        }
        _ => {
            return Err(io::Error::other(
                "scoped IPv6 is not supported by the working ABI",
            ));
        }
    }
    Ok(address)
}

fn text_address(address: AgAddress) -> Option<String> {
    let ip = match address.family {
        4 => IpAddr::V4(Ipv4Addr::from(
            <[u8; 4]>::try_from(&address.bytes[..4]).unwrap(),
        )),
        6 => IpAddr::V6(Ipv6Addr::from(address.bytes)),
        _ => return None,
    };
    Some(SocketAddr::new(ip, address.port).to_string())
}

fn hex(input: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(input.len() * 2);
    for &byte in input {
        text.push(DIGITS[(byte >> 4) as usize] as char);
        text.push(DIGITS[(byte & 15) as usize] as char);
    }
    text
}

fn fingerprint(text: &str) -> io::Result<[u8; 32]> {
    let text = text.trim();
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::other(
            "expected a 64-hex-character author fingerprint",
        ));
    }
    let mut value = [0; 32];
    for (index, byte) in value.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).map_err(io::Error::other)?;
    }
    Ok(value)
}

struct Node(*mut AgNode);

impl Node {
    fn open(
        state: &Path,
        bind: AgAddress,
        seeds: &[AgAddress],
        recipe: &Recipe,
    ) -> io::Result<Self> {
        let create = match fs::symlink_metadata(state) {
            Ok(_) => false,
            Err(err) if err.kind() == io::ErrorKind::NotFound => true,
            Err(err) => return Err(err),
        };
        let path = state
            .to_str()
            .ok_or_else(|| io::Error::other("state path is not UTF-8"))?;
        let options = AgNodeOptions {
            state_path: bytes(path.as_bytes())?,
            bind,
            seeds: seeds.as_ptr(),
            seed_count: seeds.len().try_into().map_err(io::Error::other)?,
            read_depth: recipe.initial_read_depth,
            minimum_depth: recipe.k_min,
            create: u8::from(create),
            ask_while_discovering: u8::from(recipe.ask_while_discovering),
            withhold: u8::from(recipe.withhold),
            reserved: 0,
        };
        let mut node = ptr::null_mut();
        // Options, slices and result storage are live and distinct for the call.
        checked(ptr::null(), "open", unsafe {
            ag_node_open(&options, &mut node)
        })?;
        Ok(Self(node))
    }

    fn status(&mut self) -> io::Result<AgNodeStatus> {
        let mut status = AgNodeStatus::default();
        self.checked("status", unsafe { ag_node_status(self.0, &mut status) })?;
        Ok(status)
    }

    fn session_slots(&mut self) -> io::Result<Vec<Value>> {
        let mut snapshot = ptr::null();
        self.checked("session slots", unsafe {
            ag_node_session_slots(self.0, &mut snapshot)
        })?;
        let snapshot = OwnedSessionSlots(snapshot);
        // The snapshot and both levels of arrays are owned until drop below.
        Ok(unsafe { session_slots_json(&*snapshot.0) })
    }

    fn poll(&mut self, wait: u32) -> io::Result<Option<Event>> {
        let mut event = ptr::null();
        let code = unsafe { ag_poll_event(self.0, wait, &mut event) };
        if code == AG_NO_EVENT {
            return Ok(None);
        }
        self.checked("poll", code)?;
        Ok(Some(Event(event)))
    }

    fn checked(&self, operation: &str, code: AgResult) -> io::Result<()> {
        checked(self.0, operation, code)
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        unsafe { ag_node_free(self.0) };
    }
}

struct OwnedSessionSlots(*const AgSessionSlots);

impl Drop for OwnedSessionSlots {
    fn drop(&mut self) {
        unsafe { ag_session_slots_free(self.0) };
    }
}

struct Event(*const AgEvent);

impl Event {
    fn view(&self) -> &AgEvent {
        unsafe { &*self.0 }
    }
    fn data(&self) -> &[u8] {
        let bytes = self.view().payload;
        if bytes.len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(bytes.data, bytes.len as usize) }
        }
    }

    fn row(&self) -> io::Result<Option<Value>> {
        if self.view().kind == AG_TRACE_SESSION_SLOTS {
            // The typed view and its arrays are borrowed from this live event.
            let snapshot = unsafe { ag_event_session_slots(self.0).as_ref() }
                .ok_or_else(|| io::Error::other("missing session-slot trace view"))?;
            Ok(Some(
                json!({"event":"session_slots", "movers":unsafe { session_slots_json(snapshot) }}),
            ))
        } else {
            event_row(self.view(), self.data())
        }
    }
}

impl Drop for Event {
    fn drop(&mut self) {
        unsafe { ag_event_free(self.0) };
    }
}

fn import(
    state: &Path,
    bundle: &Path,
    author: &Path,
    output: &mut Rows<impl Write>,
) -> io::Result<()> {
    let fingerprint = fingerprint(&fs::read_to_string(author)?)?;
    let bundle = fs::read(bundle)?;
    let recipe = load_recipe("relaxed").map_err(io::Error::other)?;
    let mut node = Node::open(state, AgAddress::default(), &[], &recipe)?;
    node.checked("import", unsafe {
        ag_import_bundle(node.0, bytes(&bundle)?, bytes(&fingerprint)?)
    })?;
    while let Some(event) = node.poll(0)? {
        if event.view().kind == AG_IMPORTED {
            return output.emit(json!({"event":"imported", "conv_id":hex(&event.view().id)}));
        }
    }
    Err(io::Error::other("import returned no verified import event"))
}

fn render_content(kind: &str, item: &Item) -> Value {
    let text = std::str::from_utf8(&item.payload).ok();
    json!({"event":kind, "entry_id":item.entry_id, "conv_id":item.conv_id, "author_cert":item.author_cert, "epoch":item.epoch, "position":item.counter,
        "text":text, "payload_hex":text.is_none().then(|| hex(&item.payload))})
}

fn show_inbox(inbox: &Inbox, output: &mut Rows<impl Write>) -> io::Result<()> {
    let items: Vec<_> = inbox
        .items()
        .iter()
        .map(|item| render_content("saved", item))
        .collect();
    output.emit(json!({"event":"show", "items":items}))
}

fn deliver_once(
    inbox: &mut Inbox,
    item: &Item,
    ack: impl FnOnce(&Inbox) -> io::Result<()>,
) -> io::Result<Option<Value>> {
    let fresh = inbox.save_once(item)?;
    ack(inbox)?;
    Ok(fresh.then(|| render_content("message", item)))
}

fn digest_list(payload: &[u8]) -> io::Result<Vec<String>> {
    if !payload.len().is_multiple_of(32) {
        return Err(io::Error::other("invalid digest-list event"));
    }
    Ok(payload.chunks_exact(32).map(hex).collect())
}

fn request_row(v: &AgEvent, data: &[u8]) -> io::Result<Value> {
    let labels = std::str::from_utf8(data).map_err(io::Error::other)?;
    let (stage, reason) = labels
        .split_once('\0')
        .ok_or_else(|| io::Error::other("invalid request trace labels"))?;
    if stage == "evicted_holdings" {
        return Ok(json!({"event": stage, "reason": reason, "count": v.count}));
    }
    let has = |flag| v.cohort & flag != 0;
    Ok(json!({
        "event": "request_path", "stage": stage, "reason": reason,
        "connection": has(AG_REQUEST_CONTEXT).then_some(v.connection_id),
        "family": (v.ring_family != 0).then_some(v.ring_family),
        "generation": has(AG_REQUEST_CONTEXT).then_some(v.generation),
        "token": has(AG_REQUEST_TOKEN).then(|| hex(&v.request)),
        "pull": has(AG_REQUEST_ASK).then_some(v.pull_id),
        "shelf": has(AG_REQUEST_ASK).then(|| hex(&v.shelf)),
        "depth": has(AG_REQUEST_ASK).then_some(v.shelf_depth),
        "peer": has(AG_REQUEST_ASK).then(|| hex(&v.id)),
        "ask": has(AG_REQUEST_ASK).then_some(if v.piece_kind == 1 {"index"} else {"get"}),
        "consumer": has(AG_REQUEST_ASK).then_some(if v.online == 0 {"reader"} else {"copy"}),
        "owner_token": has(AG_REQUEST_OWNER).then(|| hex(&v.blob_id)),
        "owner_generation": has(AG_REQUEST_OWNER).then_some(v.position_epoch),
        "pointer": text_address(v.pointer),
        "session": has(AG_REQUEST_SESSION).then(|| hex(&v.exact_digest[..16])),
        "direction": (!has(AG_REQUEST_ASK) && v.piece_kind != 0).then_some(if v.piece_kind == 1 {"request"} else {"reply"}),
        "round": has(AG_REQUEST_ROUND).then_some(v.index),
        "occupied": has(AG_REQUEST_OCCUPANCY).then_some(v.count),
        "bound": has(AG_REQUEST_OCCUPANCY).then_some(v.held_boxes),
        "os_error": has(AG_REQUEST_OS_ERROR).then_some(v.position_counter as i64),
    }))
}

fn slot_roles(roles: u8) -> impl Iterator<Item = &'static str> {
    [
        (AG_SLOT_HELLO, "hello"),
        (AG_SLOT_CONFIRM, "confirm"),
        (AG_SLOT_PREFERRED, "preferred"),
        (AG_SLOT_PROVEN, "proven"),
        (AG_SLOT_CANDIDATE, "candidate"),
        (AG_SLOT_DRAINING, "draining"),
        (AG_SLOT_UNOWNED, "unowned"),
    ]
    .into_iter()
    .filter_map(move |(mask, role)| (roles & mask != 0).then_some(role))
}

// The caller keeps the ABI view and its arrays alive for the call.
unsafe fn session_slots_json(snapshot: &AgSessionSlots) -> Vec<Value> {
    if snapshot.mover_count == 0 {
        return Vec::new();
    }
    unsafe { std::slice::from_raw_parts(snapshot.movers, snapshot.mover_count as usize) }
        .iter()
        .map(|mover| {
            let slots = if mover.occupied == 0 {
                &[]
            } else {
                unsafe { std::slice::from_raw_parts(mover.slots, mover.occupied as usize) }
            };
            let slots: Vec<_> = slots
                .iter()
                .map(|slot| {
                    json!({"id":hex(&slot.id), "pointer":text_address(slot.pointer),
                        "age_ms":slot.age_ms, "roles":slot_roles(slot.roles).collect::<Vec<_>>()})
                })
                .collect();
            json!({"connection":mover.connection_id, "family":mover.ring_family,
                "generation":(mover.has_generation != 0).then_some(mover.generation),
                "occupied":mover.occupied, "limit":mover.limit, "slots":slots})
        })
        .collect()
}

fn event_row(v: &AgEvent, data: &[u8]) -> io::Result<Option<Value>> {
    let id = || hex(&v.id);
    let token = || hex(&v.request);
    let pointer = || text_address(v.pointer);
    let row = match v.kind {
        AG_LOCAL_READY => json!({"event":"local_ready", "ring_id":id(), "edition":v.network_epoch}),
        AG_REMOTE_JOINED => json!({"event":"remote_joined", "peer":id(), "pointer":pointer()}),
        AG_CONTENT_PLACED => {
            json!({"event":"content_placed", "entry_id":id(), "conv_id":hex(&v.conv_id), "blob_id":hex(&v.blob_id), "epoch":v.position_epoch, "position":v.position_counter})
        }
        AG_CONTENT_FLAGGED => {
            json!({"event":"content_flagged", "conv_id":hex(&v.conv_id), "author_cert":hex(&v.author_cert)})
        }
        AG_PAYLOAD_CONFLICT => {
            json!({"event":"payload_conflict", "blob_ref":hex(&v.blob_id), "index":v.index})
        }
        AG_OFFLINE => json!({"event":"offline", "airplane":v.airplane != 0}),
        AG_PUBLISH_FULL => {
            json!({"event":"publish_error", "reason":"store_full", "conv_id":hex(&v.conv_id)})
        }
        AG_EMISSION_BLOCKED => json!({"event":"emission_blocked", "conv_id":hex(&v.conv_id)}),
        AG_POLL_WARNING => {
            json!({"event":"poll_warning", "detail":std::str::from_utf8(data).map_err(io::Error::other)?})
        }
        AG_TRANSFER_ADMISSION => {
            let outcome = if v.count == 0 {
                "duplicate"
            } else {
                "conflict"
            };
            json!({"event":"transfer_admission", "outcome":outcome, "token":token(), "round":v.index,
                "detail":std::str::from_utf8(data).map_err(io::Error::other)?})
        }
        AG_TRACE_UDP_SENT => {
            json!({"event":"udp_sent", "token":token(), "pointer":pointer(), "reply":v.count != 0})
        }
        AG_TRACE_UDP_RECEIVED => {
            json!({"event":"udp_received", "token":token(), "pointer":pointer(), "generation":v.generation})
        }
        AG_TRACE_JOIN => {
            json!({"event":"join_accepted", "token":token(), "peer":id(), "pointer":pointer(), "generation":v.generation})
        }
        AG_TRACE_DIRECTORY => json!({"event":"directory_settled", "members":digest_list(data)?}),
        AG_TRACE_INDEX_ISSUED => json!({"event":"index_issued", "token":token(), "peer":id()}),
        AG_TRACE_GET_ISSUED => json!({"event":"get_issued", "token":token(), "peer":id()}),
        AG_TRACE_PULL_FINISHED => json!({"event":"pull_finished"}),
        AG_TRACE_REGISTER => {
            json!({"event":"register_accepted", "token":token(), "peer":id(), "pointer":pointer(), "edition":v.network_epoch})
        }
        AG_TRACE_LISTING => {
            json!({"event":"index_listing", "token":token(), "peer":id(), "pointer":pointer(), "holders":digest_list(data)?})
        }
        AG_TRACE_DATA => {
            json!({"event":"data_verified", "token":token(), "peer":id(), "pointer":pointer(), "blobs":digest_list(data)?})
        }
        AG_TRACE_STATE => {
            json!({"event":"durable_state", "airplane":v.airplane != 0, "conversation":(v.count != 0).then(id), "author":digest_list(data)?})
        }
        AG_TRACE_RING => {
            json!({"event":"durable_ring", "ring_id":id(), "pointer":pointer(), "generation":v.generation, "edition":v.network_epoch})
        }
        AG_TRACE_EXACT => {
            json!({"event":"durable_exact", "entry_id":id(), "conv_id":hex(&v.conv_id), "blob_id":hex(&v.blob_id), "digest":hex(&v.exact_digest), "epoch":v.position_epoch, "position":v.position_counter})
        }
        AG_TRACE_REQUEST => request_row(v, data)?,
        AG_PIECE_ARRIVED => {
            json!({"event":"piece_arrived", "blob_ref":hex(&v.blob_id), "index":v.index, "count":v.count, "kind":v.piece_kind})
        }
        AG_CONVERSATION_FORGOTTEN => json!({"event":"conversation_forgotten", "conv_id":id()}),
        AG_PAYLOAD_COMPLETE => {
            json!({"event":"payload_complete", "blob_ref":hex(&v.blob_id)})
        }
        AG_CENSUS_PRESSURE => {
            let expected = (v.has_expected != 0)
                .then(|| json!({"numerator":hex(data), "denominator":v.expected_denominator}));
            json!({"event":"census_pressure", "cohort":v.cohort, "read_depth":v.read_depth,
                "observed_heartbeats":v.observed_heartbeats, "observed_shelves":v.observed_shelves,
                "expected":expected})
        }
        AG_CENSUS_SPACING => json!({
            "event":"census-spacing", "cohort":v.cohort, "observed_heartbeats":v.observed_heartbeats,
            "largest_id":hex(&v.blob_id),
        }),
        AG_REGISTRANTS_PER_SHELF => json!({
            "event":"registrants_per_shelf", "connection_id":v.connection_id,
            "ring_family":v.ring_family, "edition":v.network_epoch,
            "shelf":hex(&v.shelf), "depth":v.shelf_depth, "count":v.count,
        }),
        AG_K_BAND => json!({
            "event":"k-band", "conv_id":hex(&v.conv_id), "author_cert":hex(&v.author_cert),
            "local_depth":v.index, "peer_depth":v.count,
        }),
        _ => return Ok(None),
    };
    let mut row = row;
    if matches!(v.kind, AG_TRACE_DIRECTORY..=AG_TRACE_DATA) {
        row["shelf"] = json!(hex(&v.shelf));
        row["depth"] = json!(v.shelf_depth);
        row["generation"] = json!(v.generation);
        if v.kind <= AG_TRACE_PULL_FINISHED {
            row["pull"] = json!(v.pull_id);
        }
    }
    Ok(Some(row))
}

fn drain_events(
    node: &mut Node,
    inbox: &mut Inbox,
    output: &mut Rows<impl Write>,
    wait: u32,
) -> io::Result<bool> {
    let Some(event) = node.poll(wait)? else {
        return Ok(false);
    };
    let view = event.view();
    let row = if view.kind == AG_MESSAGE {
        let item = Item {
            conv_id: hex(&view.conv_id),
            author_cert: hex(&view.author_cert),
            entry_id: hex(&view.id),
            epoch: view.position_epoch,
            counter: view.position_counter,
            payload: event.data().to_vec(),
        };
        deliver_once(inbox, &item, |_| {
            node.checked("acknowledge", unsafe {
                ag_ack_entry(node.0, bytes(&view.id)?)
            })
        })?
    } else {
        event.row()?
    };
    if let Some(row) = row {
        output.emit(row)?;
    }
    Ok(true)
}

fn seeds(path: &Path) -> io::Result<Vec<AgAddress>> {
    fs::read_to_string(path)?
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| encode_address(line.trim().parse().map_err(io::Error::other)?))
        .collect()
}

fn run_node(args: &NodeArgs, output: &mut Rows<impl Write>) -> io::Result<()> {
    let recipe = load_recipe(&args.profile).map_err(io::Error::other)?;
    let mut node = Node::open(
        &args.state,
        encode_address(args.bind)?,
        &seeds(&args.seeds)?,
        &recipe,
    )?;
    let mut inbox = Inbox::open(&args.state)?;
    if args.trace {
        node.checked("enable trace", unsafe { ag_enable_trace(node.0) })?;
    }
    node.checked("start", unsafe { ag_node_start(node.0) })?;
    output.emit(json!({"event":"started", "profile":args.profile, "ask_while_discovering":recipe.ask_while_discovering,
        "withhold":recipe.withhold, "bind":args.bind.to_string(), "trace":args.trace}))?;
    eprintln!(
        "airgraph> status | airplane on|off | list | publish CONV_ID TEXT | forget CONV_ID | show | quit"
    );
    let (send, receive) = mpsc::sync_channel(1);
    // Only stdin is on this thread. The ABI handle and stdout have one owner.
    let _reader = thread::Builder::new()
        .name("airgraph-stdin".into())
        .spawn(move || {
            for line in io::stdin().lock().lines() {
                let failed = line.is_err();
                if send.send(line).is_err() || failed {
                    break;
                }
            }
        })?;
    loop {
        drain_events(&mut node, &mut inbox, output, 50)?;
        let line = match receive.try_recv() {
            Ok(line) => line?,
            Err(TryRecvError::Empty) => continue,
            Err(TryRecvError::Disconnected) => break,
        };
        match parse_line(&line) {
            Ok(Some(Line::Status)) => {
                let status = node.status()?;
                let session_slots = node.session_slots()?;
                let transfers = unsafe { outbound_transfers(node.0) }.map_err(|code| {
                    io::Error::other(format!("outbound transfers: result {code}"))
                })?;
                let store = unsafe { store_status(node.0) }
                    .map_err(|code| io::Error::other(format!("store status: result {code}")))?;
                let usage = store.usage;
                output.emit(json!({"event":"status", "online":status.online != 0, "airplane":status.airplane != 0,
                    "held_boxes":status.held_boxes, "foreground":status.open_foreground, "bound":text_address(status.bound),
                    "ring_id":(status.own_pointer.family != 0).then(|| hex(&status.own_id)), "pointer":text_address(status.own_pointer),
                    "session_slots":session_slots, "outbound_transfers":transfers,
                    "store":{"store_bytes":usage.total_bytes,"image_bytes":usage.image_bytes,"journal_bytes":usage.journal_bytes,
                    "body_bytes":usage.body_bytes,"reference_bytes":usage.reference_bytes,"body_files":usage.body_count,
                    "reference_files":usage.reference_count,"held_for_others":store.held_for_others}}))?;
            }
            Ok(Some(Line::Airplane(on))) => {
                node.checked("airplane", unsafe { ag_set_airplane(node.0, u8::from(on)) })?;
                output.emit(json!({"event":"airplane_set", "on":on}))?;
            }
            Ok(Some(Line::List)) => {
                output.emit(list_conversations(&node)?)?;
            }
            Ok(Some(Line::Forget(conv_id))) => {
                if let Err(error) = node.checked("forget", unsafe {
                    ag_forget_conversation(node.0, bytes(&conv_id)?)
                }) {
                    output.emit(json!({"event":"forget_error", "conv_id":hex(&conv_id), "detail":error.to_string()}))?;
                }
            }
            Ok(Some(Line::Policy(conv_id, mode, count, seconds))) => {
                let result = node.checked("set emission policy", unsafe {
                    ag_set_emission_policy(node.0, bytes(&conv_id)?, mode, count, seconds)
                });
                emission_command_row(output, "policy", conv_id, result)?;
            }
            Ok(Some(Line::Flush(conv_id))) => {
                let result = node.checked("flush emission queue", unsafe {
                    ag_flush_emission_queue(node.0, bytes(&conv_id)?)
                });
                emission_command_row(output, "flush", conv_id, result)?;
            }
            Ok(Some(Line::Publish(conv_id, text))) => match node.publish(conv_id, text) {
                Ok(()) => {
                    output.emit(json!({"event":"publish_submitted", "conv_id":hex(&conv_id)}))?
                }
                Err(err) if err.kind() == io::ErrorKind::StorageFull => (),
                Err(err) => return Err(err),
            },
            Ok(Some(Line::PublishOnce(conv_id, id, text))) => {
                match node.publish_once(conv_id, id, text) {
                    Ok(()) => output.emit(json!({"event":"publish_committed", "conv_id":hex(&conv_id), "key":id}))?,
                    Err(err) if err.kind() == io::ErrorKind::StorageFull => output.emit(json!({"event":"publish_error", "reason":"store_full", "conv_id":hex(&conv_id), "key":id}))?,
                    Err(err) => return Err(err),
                }
            }
            Ok(Some(Line::Show)) => show_inbox(&inbox, output)?,
            Ok(Some(Line::Quit)) => break,
            Ok(None) => {}
            Err(error) => {
                eprintln!("airgraph: {error}");
            }
        }
    }
    node.checked("stop", unsafe { ag_node_stop(node.0) })?;
    while drain_events(&mut node, &mut inbox, output, 0)? {}
    output.emit(json!({"event":"stopped"}))
}

fn emission_command_row(
    output: &mut Rows<impl Write>,
    command: &str,
    conv_id: [u8; 32],
    result: io::Result<()>,
) -> io::Result<()> {
    match result {
        Ok(()) => output.emit(json!({"event":"emission_command", "command":command, "conv_id":hex(&conv_id)})),
        Err(error) => output.emit(json!({"event":"emission_command_error", "command":command, "conv_id":hex(&conv_id), "detail":error.to_string()})),
    }
}

/// Render local package metadata without implying a protocol or product release.
pub fn render_version() -> String {
    format!(
        "airgraph {} (provisional scaffold)",
        env!("CARGO_PKG_VERSION")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_identifies_the_provisional_tool() {
        assert_eq!(render_version(), "airgraph 0.0.0 (provisional scaffold)");
    }

    fn inbox_item(id: u8, counter: u64, payload: &[u8]) -> Item {
        Item {
            entry_id: hex(&[id; 32]),
            conv_id: "b2".repeat(32),
            author_cert: "c3".repeat(32),
            epoch: 2,
            counter,
            payload: payload.to_vec(),
        }
    }

    #[test]
    fn two_shows_read_items_only_at_startup() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("node");
        let mut initial = Inbox::open(&state).unwrap();
        let first = inbox_item(2, 1, b"first");
        let second = inbox_item(1, 3, &[0xff, 0x00]);
        let third = inbox_item(3, 3, b"third");
        for item in [&third, &second, &first] {
            assert!(initial.save_once(item).unwrap());
        }
        drop(initial);

        inbox::LOAD_READS.with(|reads| reads.set(0));
        let inbox = Inbox::open(&state).unwrap();
        let mut counts = vec![inbox::LOAD_READS.with(|reads| reads.get())];
        let mut output = Rows::new(Vec::new());
        for _ in 0..2 {
            show_inbox(&inbox, &mut output).unwrap();
            counts.push(inbox::LOAD_READS.with(|reads| reads.get()));
        }
        let rows: Vec<Value> = String::from_utf8(output.writer)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let items = json!([
            {"event":"saved", "entry_id":first.entry_id, "conv_id":first.conv_id,
             "author_cert":first.author_cert, "epoch":2, "position":1, "text":"first", "payload_hex":null},
            {"event":"saved", "entry_id":second.entry_id, "conv_id":second.conv_id,
             "author_cert":second.author_cert, "epoch":2, "position":3, "text":null, "payload_hex":"ff00"},
            {"event":"saved", "entry_id":third.entry_id, "conv_id":third.conv_id,
             "author_cert":third.author_cert, "epoch":2, "position":3, "text":"third", "payload_hex":null}
        ]);
        assert_eq!(
            rows,
            vec![
                json!({"event":"show", "items":items, "process":output.process, "seq":1}),
                json!({"event":"show", "items":items, "process":output.process, "seq":2}),
            ]
        );
        eprintln!("inbox item reads at startup/first show/second show: {counts:?}");
        assert_eq!(counts, [3, 3, 3]);
    }

    #[test]
    fn failed_ack_does_not_undo_commit_or_allow_duplicate_display() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("node");
        let item = inbox_item(1, 1, b"checked");
        let mut inbox = Inbox::open(&state).unwrap();
        let err = deliver_once(&mut inbox, &item, |inbox| {
            assert_eq!(inbox.items(), std::slice::from_ref(&item));
            assert_eq!(Inbox::open(&state)?.items(), inbox.items());
            Err(io::Error::other("cut before durable ack"))
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "cut before durable ack");
        assert_eq!(inbox.items(), std::slice::from_ref(&item));
        let mut inbox = Inbox::open(&state).unwrap();
        let mut acked = 0;
        assert!(
            deliver_once(&mut inbox, &item, |_| {
                acked += 1;
                Ok(())
            })
            .unwrap()
            .is_none()
        );
        assert_eq!(acked, 1);
        let mut conflict = item.clone();
        conflict.payload.push(0);
        let err = deliver_once(&mut inbox, &conflict, |_| panic!("conflict ACKed")).unwrap_err();
        assert_eq!(
            err.to_string(),
            "inbox entry conflicts with committed bytes"
        );
        assert_eq!(inbox.items(), &[item]);
    }

    #[test]
    fn live_save_is_visible_in_order_before_ack_and_in_next_show() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("node");
        let mut inbox = Inbox::open(&state).unwrap();
        let first = inbox_item(3, 1, b"first");
        let middle = inbox_item(2, 2, b"middle");
        let last = inbox_item(1, 3, b"last");
        for item in [&last, &first] {
            inbox.save_once(item).unwrap();
        }
        let mut inbox = Inbox::open(&state).unwrap();
        let expected = [first, middle.clone(), last];
        let row = deliver_once(&mut inbox, &middle, |inbox| {
            assert_eq!(inbox.items(), &expected);
            assert_eq!(Inbox::open(&state)?.items(), &expected);
            Ok(())
        })
        .unwrap()
        .unwrap();
        assert_eq!(row["event"], "message");
        assert_eq!(row["entry_id"], middle.entry_id);
        let mut output = Rows::new(Vec::new());
        show_inbox(&inbox, &mut output).unwrap();
        let row: Value = serde_json::from_slice(&output.writer).unwrap();
        assert_eq!(row["event"], "show");
        assert_eq!(
            row["items"],
            Value::Array(
                expected
                    .iter()
                    .map(|item| render_content("saved", item))
                    .collect()
            )
        );
    }

    #[test]
    fn failed_save_does_not_enter_show_or_ack() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("node");
        let mut inbox = Inbox::open(&state).unwrap();
        let item = inbox_item(1, 1, b"blocked");
        fs::create_dir(
            state
                .with_file_name("node.cli-inbox")
                .join(format!("{}.stage", item.entry_id)),
        )
        .unwrap();
        assert!(deliver_once(&mut inbox, &item, |_| panic!("failed save ACKed")).is_err());
        assert!(inbox.items().is_empty());
        assert!(Inbox::open(&state).unwrap().items().is_empty());
    }

    #[test]
    fn census_pressure_json_preserves_exact_operands_and_absence() {
        let mut view = AgEvent {
            kind: AG_CENSUS_PRESSURE,
            cohort: 42,
            read_depth: 205,
            observed_heartbeats: 2,
            observed_shelves: 7,
            ..AgEvent::default()
        };
        assert_eq!(
            event_row(&view, &[]).unwrap().unwrap(),
            json!({"event":"census_pressure", "cohort":42, "read_depth":205,
                "observed_heartbeats":2, "observed_shelves":7, "expected":null})
        );
        view.has_expected = 1;
        view.expected_denominator = 3;
        assert_eq!(
            event_row(&view, &[1, 0]).unwrap().unwrap()["expected"],
            json!({"numerator":"0100", "denominator":3})
        );
    }

    #[test]
    fn census_spacing_json_preserves_exact_operands() {
        let mut largest_id = [0x80; 32];
        largest_id[0] = 0;
        largest_id[31] = 0xfe;
        let view = AgEvent {
            kind: AG_CENSUS_SPACING,
            cohort: 42,
            observed_heartbeats: u64::MAX,
            blob_id: largest_id,
            ..AgEvent::default()
        };
        assert_eq!(
            event_row(&view, &[]).unwrap(),
            Some(json!({"event":"census-spacing", "cohort":42,
                "observed_heartbeats":u64::MAX, "largest_id":format!("00{}fe", "80".repeat(30))}))
        );
    }

    #[test]
    fn trace_cannot_render_a_message() {
        let view = AgEvent {
            kind: AG_TRACE_DATA,
            ..AgEvent::default()
        };
        let row = event_row(&view, &[8; 32]).unwrap().unwrap();
        assert_eq!(row["event"], "data_verified");
        assert!(row.get("text").is_none());
        assert_eq!(fingerprint(&hex(&[42; 32])).unwrap(), [42; 32]);
        assert!(fingerprint("xx").is_err());
    }

    #[test]
    fn request_path_json_distinguishes_absent_token_from_zero_fields() {
        let view = AgEvent {
            kind: AG_TRACE_REQUEST,
            cohort: AG_REQUEST_CONTEXT | AG_REQUEST_ASK | AG_REQUEST_OWNER,
            ring_family: 4,
            connection_id: 1,
            generation: 2,
            pull_id: 0,
            id: [4; 32],
            blob_id: [9; 32],
            position_epoch: 2,
            piece_kind: 2,
            ..AgEvent::default()
        };
        let row = event_row(&view, b"reservation_wait\0remote_owner")
            .unwrap()
            .unwrap();
        assert_eq!(row["event"], "request_path");
        assert_eq!(row["reason"], "remote_owner");
        assert!(row["token"].is_null());
        assert_eq!(row["pull"], 0);
        assert_eq!(row["ask"], "get");
        assert_eq!(row["owner_token"], hex(&[9; 32]));
        assert!(row.get("text").is_none());
    }

    #[test]
    fn session_slots_json_renders_nonempty_typed_snapshot() {
        let pointer = encode_address("127.0.0.1:1700".parse().unwrap()).unwrap();
        let slots = [
            AgSessionSlot {
                id: [0x22; 16],
                pointer,
                age_ms: 27,
                roles: AG_SLOT_CONFIRM,
            },
            AgSessionSlot {
                id: [0x33; 16],
                pointer,
                age_ms: 410,
                roles: AG_SLOT_PREFERRED | AG_SLOT_CANDIDATE,
            },
        ];
        let movers = [AgMoverSessionSlots {
            slots: slots.as_ptr(),
            occupied: slots.len() as u32,
            limit: 128,
            connection_id: 7,
            generation: 0,
            ring_family: 4,
            has_generation: 1,
        }];
        let snapshot = AgSessionSlots {
            movers: movers.as_ptr(),
            mover_count: movers.len() as u32,
        };
        assert_eq!(
            unsafe { session_slots_json(&snapshot) },
            vec![json!({
                "connection": 7, "family": 4, "generation": 0, "occupied": 2, "limit": 128,
                "slots": [
                    {"id": "22".repeat(16), "pointer": "127.0.0.1:1700", "age_ms": 27,
                     "roles": ["confirm"]},
                    {"id": "33".repeat(16), "pointer": "127.0.0.1:1700", "age_ms": 410,
                     "roles": ["preferred", "candidate"]},
                ]
            })]
        );
    }

    #[test]
    fn payload_completion_renders_the_fragment_reference() {
        let event = AgEvent {
            kind: AG_PAYLOAD_COMPLETE,
            blob_id: [0x71; 32],
            ..AgEvent::default()
        };
        assert_eq!(
            event_row(&event, &[]).unwrap(),
            Some(json!({
                "event": "payload_complete", "blob_ref": "71".repeat(32),
            }))
        );
    }

    #[test]
    fn k_band_row_uses_the_depths_and_verified_peer_identity() {
        let view = AgEvent {
            kind: AG_K_BAND,
            index: 1,
            count: 3,
            conv_id: [1; 32],
            author_cert: [2; 32],
            ..AgEvent::default()
        };
        assert_eq!(
            event_row(&view, &[]).unwrap(),
            Some(json!({
                "event": "k-band",
                "conv_id": hex(&[1; 32]),
                "author_cert": hex(&[2; 32]),
                "local_depth": 1,
                "peer_depth": 3,
            }))
        );
    }

    #[test]
    fn poll_warning_is_an_ordinary_ordered_json_row() {
        let view = AgEvent {
            kind: AG_POLL_WARNING,
            ..AgEvent::default()
        };
        let mut output = Rows::new(Vec::new());
        output
            .emit(json!({"event":"started", "trace":false}))
            .unwrap();
        output
            .emit(
                event_row(&view, b"UDP recv_from: ConnectionReset")
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
        output.emit(json!({"event":"stopped"})).unwrap();
        let rows = String::from_utf8(output.writer).unwrap();
        let rows: Vec<Value> = rows
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(rows[1]["event"], "poll_warning");
        assert_eq!(rows[1]["detail"], "UDP recv_from: ConnectionReset");
        assert_eq!(rows[1]["seq"], 2);
        assert_eq!(rows[0]["process"], rows[1]["process"]);
        assert_eq!(rows[2]["event"], "stopped");
    }

    #[test]
    fn transfer_admission_reports_both_enqueuers_in_consumer_order_without_trace() {
        let mut output = Rows::new(Vec::new());
        output
            .emit(json!({"event":"started", "trace":false}))
            .unwrap();
        let detail = "original {input=Network step=8 effect_index=0}; competing {input=Durable step=9 effect_index=1}";
        for count in [0, 1] {
            let view = AgEvent {
                kind: AG_TRANSFER_ADMISSION,
                request: [0x29; 32],
                index: 17,
                count,
                ..AgEvent::default()
            };
            output
                .emit(event_row(&view, detail.as_bytes()).unwrap().unwrap())
                .unwrap();
        }
        output.emit(json!({"event":"stopped"})).unwrap();
        let rows: Vec<Value> = std::str::from_utf8(&output.writer)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(rows.len(), 4);
        for (offset, outcome) in ["duplicate", "conflict"].into_iter().enumerate() {
            let row = &rows[offset + 1];
            assert_eq!(row["event"], "transfer_admission");
            assert_eq!(row["outcome"], outcome);
            assert_eq!(row["token"], "29".repeat(32));
            assert_eq!(row["round"], 17);
            assert_eq!(row["detail"], detail);
            assert_eq!(row["seq"], offset + 2);
            assert_eq!(row["process"], rows[0]["process"]);
            assert!(row.get("text").is_none() && row.get("payload_hex").is_none());
        }
        assert_eq!(rows[3]["event"], "stopped");
    }

    #[test]
    fn checked_copies_handle_diagnostic_and_empty_poll_is_not_fatal() {
        let root = tempfile::tempdir().unwrap();
        let recipe = load_recipe("relaxed").unwrap();
        let mut node = Node::open(
            &root.path().join("node"),
            AgAddress::default(),
            &[],
            &recipe,
        )
        .unwrap();
        let failure = node
            .checked("status", unsafe { ag_node_status(node.0, ptr::null_mut()) })
            .unwrap_err();
        assert!(node.poll(0).unwrap().is_none());
        drop(node);
        let failure = failure.to_string();
        assert!(failure.contains("status: C ABI result 2: ag_node_status:"));
        assert!(failure.contains("out pointer"));
    }
}
