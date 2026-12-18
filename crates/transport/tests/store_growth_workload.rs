//! Addendum 3 (b), (c), and workload restart in (e). Only guest-local UDP;
//! the node, mover, signing, reader and FileStore durability are production.
#![cfg(target_os = "linux")]

#[path = "support/node_owner.rs"]
mod node_owner;

use airgraph_core::author::{Author, LocalIdentity, WriterIdentity};
use airgraph_core::clock::{FamilyClock, TENANT_TTL};
use airgraph_core::contract::{AddressFamily, ByteLimit, ConnectionId, RingKey, WallTime};
use airgraph_core::identity::{Knowledge, WriterRow, cert_digest, mint_device_cert};
use airgraph_core::recovery::Snapshot;
use airgraph_core::stream::{Position, Tip};
use airgraph_core::tenant::{Shelf, VerifiedBox};
use airgraph_crypto::{Secret, kem::derive_pq_companion, sign::public_key};
use airgraph_store::{
    BoxRole, DurableBytes, ErrorKind, FileStore, OpenMode, StoreLimits, StoreUsage,
};
use airgraph_transport::driver::{
    Node, NodeConfig, NodeEvent, OpenOptions, Output, ReaderLevers, RingConfig,
};
use airgraph_wire::schema::decode_placement;
use node_owner::{Delivery, Owner, Report};
use std::fs::{self, File, OpenOptions as FsOpenOptions};
use std::future::{Future, pending};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::net::{SocketAddr, UdpSocket};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

const LIMIT: ByteLimit = ByteLimit(64 * 1024 * 1024);
const MEASURING_LINE: u64 = 64 * 1024 * 1024 * 1024;
// Both shipped profiles use k_min = 4. Exercise separate family/epoch shelves.
const PROFILE_DEPTH: u16 = 4;
const WINDOW: u64 = 128 * 3600;
const WINDOWS: usize = 2;
const BUCKETS: usize = 8;
const FAMILY_HOURS: u64 = WINDOW / (BUCKETS as u64 * 3600);
// Start just after a family and network epoch boundary, not at a special epoch.
const START: u64 = WINDOW * 4000 + 60;
const WAIT: Duration = Duration::from_secs(90);
type Digest = [u8; 32];

fn root(case: &str) -> PathBuf {
    let parent = PathBuf::from(
        std::env::var_os("AIRGRAPH_WORKLOAD_OUTPUT")
            .expect("set AIRGRAPH_WORKLOAD_OUTPUT to a fresh disk-backed evidence directory"),
    );
    let root = parent.join(case);
    fs::create_dir(&root).expect("workload case requires a fresh output root");
    root
}

fn count(key: &str, full: usize, minimum: usize) -> usize {
    let n = std::env::var(key).map_or(full, |text| text.parse().unwrap());
    assert!(n >= minimum, "{key} must be at least {minimum}");
    n
}

fn identity(n: u8) -> Arc<LocalIdentity> {
    let persona_seed = Secret::new([n; 32]);
    let device_seed = Secret::new([n + 1; 32]);
    let cert = mint_device_cert(&persona_seed, public_key(&device_seed)).unwrap();
    Arc::new(LocalIdentity {
        persona_seed,
        device_seed,
        cert,
    })
}

fn pair(number: u8, a: &Arc<LocalIdentity>, b: &Arc<LocalIdentity>) -> (Snapshot, Snapshot) {
    let clock = FamilyClock::new(
        FAMILY_HOURS,
        airgraph_wire::v0::MIN_EPOCH_HOURS,
        airgraph_wire::v0::MAX_EPOCH_HOURS,
    )
    .unwrap();
    let epoch = clock.epoch(WallTime(Duration::from_secs(START)));
    let tip = |side: u8| Tip {
        epoch,
        chain: Secret::new([number + 3 + side; 32]),
    };
    let row = |side, identity: &LocalIdentity| WriterRow {
        card: airgraph_wire::schema::Card {
            persona_pub: identity.cert.persona_pub,
            h_next: [number + 5 + side; 32],
            pq_fp: derive_pq_companion(&identity.persona_seed)
                .unwrap()
                .fingerprint()
                .unwrap(),
        },
        generation: 1,
        cert: identity.cert,
        stream_index: [number + 1 + side; 16],
        status: 0,
        tip: Some(tip(side)),
    };
    let snapshot = |side, identity: &Arc<LocalIdentity>| {
        let knowledge = Knowledge::established(
            [number; 32],
            Secret::new([number; 32]),
            clock,
            [row(0, a), row(1, b)],
        )
        .unwrap();
        let writer = WriterIdentity {
            local: Arc::clone(identity),
            stream_index: [number + 1 + side; 16],
        };
        writer.validate(&knowledge).unwrap();
        Snapshot::with_conversation(
            knowledge,
            Some(Author::new(writer, tip(side), None, Vec::new())),
        )
    };
    (snapshot(0, a), snapshot(1, b))
}

fn fixture(path: &Path, state: &Snapshot) {
    let state = state.encode_reference_state(LIMIT).unwrap();
    drop(
        FileStore::open(
            path,
            OpenMode::CreateWithOrdinalProof(DurableBytes::new(
                state.version.0,
                state.bytes.into_vec(),
            )),
        )
        .unwrap(),
    );
}

#[derive(Clone)]
struct Endpoint {
    path: PathBuf,
    pointer: SocketAddr,
    seeds: Vec<SocketAddr>,
}

impl Endpoint {
    fn open(&self, wall: &Arc<AtomicU64>) -> Node {
        Node::open_with_wall_clock(
            OpenOptions {
                path: self.path.clone(),
                create: false,
                core: NodeConfig {
                    rings: vec![RingConfig {
                        key: RingKey {
                            connection: ConnectionId(1),
                            family: AddressFamily::Ipv4,
                        },
                        pointer: self.pointer,
                        seeds: self.seeds.clone(),
                    }],
                    levers: ReaderLevers {
                        ask_while_discovering: true,
                        withhold: false,
                    },
                    read_depth: PROFILE_DEPTH,
                    minimum_depth: PROFILE_DEPTH,
                    distribution_centre: false,
                    tenant_capacity: usize::MAX,
                    deposit_capacity: usize::MAX,
                    registration_capacity: 1024,
                    state_limit: LIMIT,
                    max_derive_ahead_epochs: 128,
                    max_counter_trials: 1024,
                    prekey_policy: None,
                },
                store_limits: StoreLimits {
                    max_state_bytes: LIMIT.0,
                },
            },
            MEASURING_LINE,
            Arc::clone(wall),
        )
        .unwrap()
    }
}

fn sockets<const N: usize>() -> [UdpSocket; N] {
    std::array::from_fn(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
}

fn hex(bytes: Digest) -> String {
    bytes.into_iter().map(|n| format!("{n:02x}")).collect()
}

fn usage(node: &Node) -> StoreUsage {
    node.store_status().unwrap().usage
}

fn sample(label: &str, n: usize, from_start: u64, node: usize, value: StoreUsage, start: Instant) {
    let proc = fs::read_to_string("/proc/self/status").unwrap();
    let memory = |key: &str| {
        let line = proc
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .unwrap();
        line.split_whitespace()
            .next()
            .unwrap()
            .parse::<u64>()
            .unwrap()
    };
    assert_eq!(
        value.total_bytes,
        value.image_bytes + value.body_bytes + value.reference_bytes + value.journal_bytes
    );
    assert_eq!(
        value.journal_bytes, 0,
        "quiescent sample must have no journal records"
    );
    println!(
        "sample phase={label} node={node} receipts={n} simulated_s={from_start} elapsed_ms={} pid={} image_count=1 journal_records=0 total_bytes={} image_bytes={} journal_bytes={} body_bytes={} body_count={} ref_bytes={} ref_count={} rss_kib={} hwm_kib={}",
        start.elapsed().as_millis(),
        std::process::id(),
        value.total_bytes,
        value.image_bytes,
        value.journal_bytes,
        value.body_bytes,
        value.body_count,
        value.reference_bytes,
        value.reference_count,
        memory("VmRSS:"),
        memory("VmHWM:")
    );
}

fn placed_journal_empty(node: &Node) {
    assert_eq!(
        usage(node).journal_bytes,
        0,
        "live journal record at placement receipt"
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    id: Digest,
    position: Position,
}

struct Turn {
    from: usize,
    to: Option<usize>,
    conv: Digest,
    cert: Digest,
    payload: Vec<u8>,
    placed: Option<(Entry, Digest)>,
    received: Option<Entry>,
}

// Restore scans bodies in archive order, not author order. Position-addressed
// disk slots distinguish late first self deliveries from repeats without a
// history-sized resident allocation. Partner receipts are checked separately.
struct OwnOracle {
    file: File,
    stride: u64,
}

impl OwnOracle {
    fn new(root: &Path, max_per_epoch: usize) -> Self {
        let file = FsOpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(root.join("self-delivery-bitmap"))
            .unwrap();
        let stride = u64::try_from(max_per_epoch).unwrap();
        file.set_len(4 * 3 * (WINDOWS * BUCKETS + 1) as u64 * stride)
            .unwrap();
        Self { file, stride }
    }

    fn record(&self, node: usize, pair: usize, entry: Entry) {
        let epoch = entry
            .position
            .epoch
            .checked_sub(START / (FAMILY_HOURS * 3600))
            .unwrap();
        let epochs = (WINDOWS * BUCKETS + 1) as u64;
        assert!(epoch < epochs && entry.position.counter < self.stride);
        let offset =
            (((node * 3 + pair) as u64) * epochs + epoch) * self.stride + entry.position.counter;
        let mut seen = [0];
        self.file.read_exact_at(&mut seen, offset).unwrap();
        assert_eq!(
            seen,
            [0],
            "duplicate self delivery: node={node} pair={pair} {entry:?}"
        );
        self.file.write_all_at(&[1], offset).unwrap();
    }
}

enum Action {
    Resume,
    CheckPlacement,
    Acknowledge { entry_id: Digest, partner: bool },
}

fn verify_output(
    index: usize,
    output: Output,
    local_certs: &[Digest],
    own: &OwnOracle,
    turn: Option<&mut Turn>,
) -> Action {
    let event = match output {
        Output::Event(event) => event.event,
        // Admissions are an optional mover diagnostic, not an app receipt.
        Output::TransferAdmission(_) => return Action::Resume,
        other => panic!("unexpected driver output from node {index}: {other:?}"),
    };
    match event {
        NodeEvent::ContentPlaced {
            conv_id,
            entry_id,
            blob_id,
            position,
        } => {
            let turn = turn.expect("unsolicited or duplicate placement receipt");
            assert_eq!((index, conv_id), (turn.from, turn.conv));
            assert!(
                turn.placed
                    .replace((
                        Entry {
                            id: entry_id,
                            position
                        },
                        blob_id
                    ))
                    .is_none(),
                "duplicate placement receipt"
            );
            Action::CheckPlacement
        }
        NodeEvent::Message {
            conv_id,
            author_cert,
            entry_id,
            position,
            payload,
        } => {
            let partner = author_cert != local_certs[index];
            if !partner {
                let pair = pair_index(conv_id);
                assert!(
                    index == 0 || index == pair + 1,
                    "self copy in unrelated conversation"
                );
                own.record(
                    index,
                    pair,
                    Entry {
                        id: entry_id,
                        position,
                    },
                );
            } else {
                let turn = turn.expect("unsolicited or duplicate partner delivery");
                assert_eq!(
                    (Some(index), conv_id, author_cert),
                    (turn.to, turn.conv, turn.cert)
                );
                assert_eq!(
                    payload, turn.payload,
                    "wrong or replayed application payload"
                );
                assert!(
                    turn.received
                        .replace(Entry {
                            id: entry_id,
                            position
                        })
                        .is_none(),
                    "duplicate partner delivery"
                );
            }
            Action::Acknowledge { entry_id, partner }
        }
        NodeEvent::PublishFull { .. } | NodeEvent::ContentFlagged { .. } => {
            panic!("node {index}: {event:?}")
        }
        _ => Action::Resume,
    }
}

async fn poll(
    nodes: &mut [Node],
    local_certs: &[Digest],
    own: &OwnOracle,
    mut turn: Option<&mut Turn>,
) {
    for (index, node) in nodes.iter_mut().enumerate() {
        let Some(output) = node.poll_output(Duration::ZERO).await.unwrap() else {
            continue;
        };
        match verify_output(index, output, local_certs, own, turn.as_deref_mut()) {
            Action::Resume => (),
            Action::CheckPlacement => placed_journal_empty(node),
            Action::Acknowledge { entry_id, .. } => {
                node.acknowledge(entry_id).await.unwrap();
            }
        }
    }
    tokio::task::yield_now().await;
}

fn pair_index(conv: Digest) -> usize {
    let index = usize::from(conv[0] / 16).checked_sub(1).unwrap();
    assert!(index < 3 && conv == conversation(index));
    index
}

fn conversation(index: usize) -> Digest {
    [u8::try_from(index + 1).unwrap() * 16; 32]
}

struct Network {
    nodes: Vec<Node>,
    certs: Vec<Digest>,
    own: OwnOracle,
    wall: Arc<AtomicU64>,
}

impl Network {
    async fn idle(&mut self, duration: Duration) {
        let until = Instant::now() + duration;
        while Instant::now() < until {
            poll(&mut self.nodes, &self.certs, &self.own, None).await;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    async fn exchange(&mut self, mut turn: Turn) -> (Entry, Digest) {
        self.nodes[turn.from]
            .publish(turn.conv, turn.payload.clone())
            .await
            .unwrap();
        let start = Instant::now();
        let mut pulse = Instant::now();
        loop {
            poll(&mut self.nodes, &self.certs, &self.own, Some(&mut turn)).await;
            if let Some((entry, blob)) = turn.placed
                && (turn.to.is_none() || turn.received.is_some())
            {
                if turn.to.is_some() {
                    assert_eq!(
                        turn.received,
                        Some(entry),
                        "delivery did not match authenticated placement"
                    );
                }
                return (entry, blob);
            }
            assert!(
                start.elapsed() < WAIT,
                "no complete exchange: from={} to={:?} conversation={} placed={:?} received={:?}",
                turn.from,
                turn.to,
                turn.conv[0],
                turn.placed,
                turn.received
            );
            if turn.to.is_some() && pulse.elapsed() >= Duration::from_millis(10) {
                self.wall.fetch_add(1, Ordering::Relaxed);
                pulse = Instant::now();
            }
        }
    }
}

#[derive(Default)]
struct TurnChecks {
    placement: Option<oneshot::Receiver<()>>,
    partner: Option<oneshot::Receiver<()>>,
    placement_pop: Option<Duration>,
    partner_pop: Option<Duration>,
}

impl TurnChecks {
    fn within_wait(&self, deadline: Duration, now: Duration) -> bool {
        now < deadline
            && self.placement_pop.is_none_or(|at| at < deadline)
            && self.partner_pop.is_none_or(|at| at < deadline)
    }
}

async fn checked(reply: &mut Option<oneshot::Receiver<()>>) {
    match reply {
        Some(reply) => reply
            .await
            .expect("owner did not complete the output action"),
        None => pending().await,
    }
}

type NodeReport = Report<Node, Output>;

struct ThreadedNetwork {
    nodes: Vec<Option<Owner<Node>>>,
    reports: mpsc::UnboundedReceiver<NodeReport>,
    sender: mpsc::UnboundedSender<NodeReport>,
    certs: Vec<Digest>,
    own: OwnOracle,
    wall: Arc<AtomicU64>,
    origin: Instant,
}

impl ThreadedNetwork {
    fn open(&mut self, index: usize, endpoint: &Endpoint) {
        let endpoint = endpoint.clone();
        let wall = Arc::clone(&self.wall);
        assert!(self.nodes[index].is_none());
        self.nodes[index] = Some(Owner::spawn(
            index,
            format!("workload-node-{index}"),
            self.origin,
            self.sender.clone(),
            move |runtime| runtime.block_on(async { endpoint.open(&wall) }),
            |runtime, node| runtime.block_on(node.poll_output(Duration::ZERO)).unwrap(),
        ));
    }

    fn node(&self, index: usize) -> &Owner<Node> {
        self.nodes[index].as_ref().unwrap()
    }

    fn handle(&mut self, report: NodeReport, turn: Option<(&mut Turn, &mut TurnChecks)>) {
        let Delivery {
            owner,
            at,
            output,
            next,
            ..
        } = match report {
            Report::Output(output) => output,
            Report::Closed(index) => {
                self.nodes[index].take().unwrap().join();
                return;
            }
            Report::Failed(index) => panic!("workload node owner {index} failed"),
        };
        let (turn, checks) = match turn {
            Some((turn, checks)) => (Some(turn), Some(checks)),
            None => (None, None),
        };
        match verify_output(owner, output, &self.certs, &self.own, turn) {
            Action::Resume => next.resume(),
            Action::CheckPlacement => {
                let checks = checks.unwrap();
                checks.placement_pop = Some(at);
                checks.placement = Some(next.call(|_, node| placed_journal_empty(node)));
            }
            Action::Acknowledge { entry_id, partner } => {
                let ack = move |runtime: &tokio::runtime::Runtime, node: &mut Node| {
                    runtime.block_on(node.acknowledge(entry_id)).unwrap();
                };
                if partner {
                    let checks = checks.unwrap();
                    checks.partner_pop = Some(at);
                    checks.partner = Some(next.call(ack));
                } else {
                    next.then(ack);
                }
            }
        }
    }

    // RPCs never block report dispatch. A report from a different owner can
    // require its own ACK while this RPC is in flight.
    async fn wait<R>(&mut self, done: impl Future<Output = R>) -> R {
        tokio::pin!(done);
        loop {
            tokio::select! {
                value = &mut done => return value,
                report = self.reports.recv() => self.handle(report.unwrap(), None),
            }
        }
    }

    async fn usage(&mut self, index: usize) -> StoreUsage {
        let reply = self.node(index).call(|_, node| usage(node));
        self.wait(reply).await.unwrap()
    }

    async fn start(&mut self, index: usize) {
        let reply = self
            .node(index)
            .call(|runtime, node| runtime.block_on(node.start()));
        self.wait(reply).await.unwrap().unwrap();
    }

    async fn idle(&mut self, duration: Duration) {
        self.wait(tokio::time::sleep(duration)).await;
    }

    async fn wait_closed(&mut self, owner: Option<usize>) {
        while match owner {
            Some(index) => self.nodes[index].is_some(),
            None => self.nodes.iter().any(Option::is_some),
        } {
            let report = self.reports.recv().await.unwrap();
            self.handle(report, None);
        }
    }

    async fn exchange(&mut self, mut turn: Turn) -> (Entry, Digest) {
        let conv = turn.conv;
        let payload = turn.payload.clone();
        let mut publish = self.node(turn.from).call(move |runtime, node| {
            runtime.block_on(node.publish(conv, payload)).unwrap();
            Instant::now()
        });
        let mut checks = TurnChecks::default();
        let start = loop {
            tokio::select! {
                biased;
                result = &mut publish => break result.unwrap(),
                report = self.reports.recv() => self.handle(report.unwrap(), Some((&mut turn, &mut checks))),
            }
        };
        let deadline = start + WAIT;
        let deadline_stamp = deadline.duration_since(self.origin);
        let mut pulse = start;
        loop {
            // The publish owner starts WAIT, and the recipient owner stamps
            // the exact pop. Neither an already-ready ACK nor select branch
            // ordering can grant completion after the wait has expired.
            assert!(
                checks.within_wait(deadline_stamp, self.origin.elapsed()),
                "no complete exchange: from={} to={:?} conversation={} placed={:?} received={:?}",
                turn.from,
                turn.to,
                turn.conv[0],
                turn.placed,
                turn.received
            );
            if let Some((entry, blob)) = turn.placed
                && (turn.to.is_none() || turn.received.is_some())
                && checks.placement.is_none()
                && checks.partner.is_none()
            {
                if turn.to.is_some() {
                    assert_eq!(
                        turn.received,
                        Some(entry),
                        "delivery did not match authenticated placement"
                    );
                }
                return (entry, blob);
            }
            if turn.to.is_some() && pulse.elapsed() >= Duration::from_millis(10) {
                self.wall.fetch_add(1, Ordering::Relaxed);
                pulse = Instant::now();
            }
            let wake = if turn.to.is_some() {
                (pulse + Duration::from_millis(10)).min(deadline)
            } else {
                deadline
            };
            tokio::select! {
                report = self.reports.recv() => self.handle(report.unwrap(), Some((&mut turn, &mut checks))),
                () = checked(&mut checks.placement) => { checks.placement = None; }
                () = checked(&mut checks.partner) => { checks.partner = None; }
                () = tokio::time::sleep_until(wake.into()) => (),
            }
        }
    }
}

fn turn(from: usize, to: Option<usize>, cert: Digest, conv: Digest, seq: usize) -> Turn {
    Turn { from, to, cert, conv, placed: None, received: None,
        payload: format!("Authenticated store growth workload: author {from}, conversation {}, message {seq:06}. This payload is sealed and signed before durable placement.", conv[0]).into_bytes() }
}

fn check_position(last: &mut Option<Position>, position: Position) {
    if let Some(last) = *last {
        let expected = if last.epoch == position.epoch {
            last.counter + 1
        } else {
            assert!(position.epoch > last.epoch);
            0
        };
        assert_eq!(
            position.counter, expected,
            "duplicate, missing or wrong stream position"
        );
    } else {
        assert_eq!(position.counter, 0);
    }
    *last = Some(position);
}

fn sorted_ledger(source: &Path, output: &Path, key: &str) {
    assert!(
        Command::new("sort")
            .env("LC_ALL", "C")
            .arg(key)
            .arg(source)
            .arg("-o")
            .arg(output)
            .status()
            .unwrap()
            .success()
    );
}

fn audit_placements(path: &Path, root: &Path, n: usize) {
    let geometry = airgraph_wire::derive_box_geometry().unwrap();
    // Independently count the raw archive before opening, since recovery is
    // allowed to remove orphans and could otherwise hide one from this gate.
    let bodies = fs::read_dir(path.join("boxes/bodies"))
        .unwrap()
        .flat_map(|bucket| fs::read_dir(bucket.unwrap().path()).unwrap())
        .map(|file| {
            let file = file.unwrap();
            let metadata = file.metadata().unwrap();
            assert!(file.file_type().unwrap().is_file());
            assert_eq!(metadata.len(), geometry.box_bytes as u64);
            1
        })
        .sum::<usize>();
    assert_eq!(bodies, n, "extra or missing raw body files before recovery");
    let mut store = FileStore::open(path, OpenMode::Existing).unwrap();
    assert!(store.recover_boxes(START).unwrap().is_empty());
    assert!(store.recover_metadata().unwrap().outbox.is_empty());
    assert_eq!(store.usage().unwrap().body_count, n as u64);
    let inventory = root.join("body-inventory.txt");
    let mut ledger = BufWriter::new(File::create(&inventory).unwrap());
    for file in store
        .box_files()
        .unwrap()
        .filter(|file| file.header.role == BoxRole::Own)
    {
        assert_eq!(file.header.conversation, Some(conversation(0)));
        let bytes = store.read_box(file.key).unwrap();
        assert_eq!(bytes.len(), geometry.box_bytes);
        let shelf = Shelf::from_placement(decode_placement(&file.header.shelf).unwrap());
        let frame = VerifiedBox::verify(bytes, shelf).unwrap();
        assert_eq!(frame.id(), file.header.protocol_id);
        assert_eq!(frame.body_hash(), file.body);
        writeln!(ledger, "{} {}", hex(frame.id()), hex(file.body)).unwrap();
    }
    ledger.flush().unwrap();
    drop(store);
    let by_blob = root.join("inventory-by-blob.txt");
    let by_body = root.join("inventory-by-body.txt");
    let receipts = root.join("receipts-by-blob.txt");
    sorted_ledger(&inventory, &by_blob, "-k1,1");
    sorted_ledger(&inventory, &by_body, "-k2,2");
    sorted_ledger(&root.join("placement-ids.txt"), &receipts, "-k1,1");
    let lines = |path| {
        BufReader::new(File::open(path).unwrap())
            .lines()
            .map(Result::unwrap)
    };
    let mut bodies = lines(by_body);
    let mut refs = lines(by_blob);
    let mut receipts = lines(receipts);
    let mut previous_body = String::new();
    for _ in 0..n {
        let receipt = receipts.next().expect("missing placement receipt");
        let own_ref = refs.next().expect("missing own reference");
        assert_eq!(
            receipt.split_whitespace().next(),
            own_ref.split_whitespace().next(),
            "missing or extra held box"
        );
        let line = bodies.next().unwrap();
        let hash = line.split_whitespace().nth(1).unwrap();
        assert_ne!(previous_body, hash, "reused exact body from distinct boxes");
        previous_body = hash.to_owned();
    }
    assert!(receipts.next().is_none() && bodies.next().is_none() && refs.next().is_none());
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "Linux guest Addendum 3 workload; explicitly run with disk-backed output"]
async fn sequential_placements() {
    let root = root("placements");
    let n = count("AIRGRAPH_WORKLOAD_PLACEMENTS", 10_000, 1);
    let wall = Arc::new(AtomicU64::new(
        START - airgraph_wire::v0::REJOIN_JITTER_SECS - 1,
    ));
    let [socket] = sockets();
    let endpoint = Endpoint {
        path: root.join("author"),
        pointer: socket.local_addr().unwrap(),
        seeds: vec![],
    };
    drop(socket);
    let writer = identity(1);
    let (state, _) = pair(16, &writer, &identity(3));
    fixture(&endpoint.path, &state);
    let mut network = Network {
        nodes: vec![endpoint.open(&wall)],
        certs: vec![cert_digest(&writer.cert).unwrap()],
        own: OwnOracle::new(&root, n),
        wall: Arc::clone(&wall),
    };
    network.nodes[0].start().await.unwrap();
    wall.store(START, Ordering::Relaxed);
    network.idle(Duration::from_millis(50)).await;
    let mut ledger = BufWriter::new(File::create(root.join("placement-ids.txt")).unwrap());
    let start = Instant::now();
    let mut last = None;
    for i in 1..=n {
        let (entry, blob) = network
            .exchange(turn(0, None, network.certs[0], conversation(0), i))
            .await;
        check_position(&mut last, entry.position);
        writeln!(
            ledger,
            "{} {} {} {}",
            hex(blob),
            hex(entry.id),
            entry.position.epoch,
            entry.position.counter
        )
        .unwrap();
        let value = usage(&network.nodes[0]);
        assert_eq!(
            value.body_count, i as u64,
            "one exact body per sequential placement"
        );
        if [1, 100, 250, n].contains(&i) || i % (n / 10).max(1) == 0 {
            ledger.flush().unwrap();
            sample("placements", i, 0, 0, value, start);
        }
    }
    ledger.flush().unwrap();
    network.idle(Duration::from_millis(200)).await;
    drop(network);
    audit_placements(&endpoint.path, &root, n);
    println!("PASS placements={n} unique_exact_bodies={n} live_journal_records=0");
}

fn audit_evidence(path: &Path, expected_conversations: usize) -> usize {
    let store = FileStore::open(path, OpenMode::Existing).unwrap();
    let recovered = store.recover_metadata().unwrap();
    assert!(recovered.outbox.is_empty());
    assert_eq!(store.usage().unwrap().journal_bytes, 0);
    let state = airgraph_transport::driver::recover_reference_snapshot(&store, LIMIT).unwrap();
    assert_eq!(state.conversations.len(), expected_conversations);
    assert!(state.outbox.is_empty() && state.held.is_empty());
    assert!(state.fork_body_references().is_empty());
    let mut evidence = 0;
    for conv in state.conversations.values() {
        evidence += conv
            .reader
            .audit_reference_only_evidence()
            .expect("fixture reader evidence must be nonempty, unforked and reference-only");
    }
    evidence
}

fn bucket_rounds(rounds_per_window: usize, bucket: usize) -> usize {
    rounds_per_window * (bucket + 1) / BUCKETS - rounds_per_window * bucket / BUCKETS
}

#[test]
fn cadence_repeats_the_same_load_in_both_windows() {
    let rounds = 750;
    let counts: Vec<_> = (0..BUCKETS).map(|i| bucket_rounds(rounds, i)).collect();
    assert_eq!(counts.iter().sum::<usize>(), rounds);
    assert!(counts.iter().all(|&n| n == 93 || n == 94));
    assert_eq!(WINDOW, TENANT_TTL.as_secs());
}

fn isolation_fixtures(root: &Path) -> [Endpoint; 2] {
    sockets().map(|socket| {
        let pointer = socket.local_addr().unwrap();
        let endpoint = Endpoint {
            path: root.join(pointer.port().to_string()),
            pointer,
            seeds: vec![],
        };
        fixture(&endpoint.path, &Snapshot::default());
        endpoint
    })
}

fn verify_isolated_output(output: Option<(usize, Output)>) {
    let (id, output) = output.expect("recipient did not return output while another poll was held");
    assert_eq!(id, 1);
    assert!(matches!(output, Output::Event(_)), "{output:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn isolated_node_owner() {
    let dir = tempfile::tempdir().unwrap();
    let wall = Arc::new(AtomicU64::new(START));
    let [held, recipient] = isolation_fixtures(dir.path());
    let (entered, observed) = oneshot::channel();
    let (release, gate) = oneshot::channel();
    let mut hold = Some((entered, gate));
    let (reports, mut events) = mpsc::unbounded_channel();
    let origin = Instant::now();
    let held_wall = Arc::clone(&wall);
    let held = Owner::spawn(
        0,
        "isolated-held".into(),
        origin,
        reports.clone(),
        move |rt| rt.block_on(async { held.open(&held_wall) }),
        move |rt, node| {
            rt.block_on(async {
                if let Some((entered, gate)) = hold.take() {
                    entered.send(()).unwrap();
                    gate.await.unwrap();
                }
                node.poll_output(Duration::ZERO).await.unwrap()
            })
        },
    );
    let recipient = Owner::spawn(
        1,
        "isolated-recipient".into(),
        origin,
        reports,
        move |rt| rt.block_on(async { recipient.open(&wall) }),
        |rt, node| rt.block_on(node.poll_output(Duration::ZERO)).unwrap(),
    );
    // Drop the release sender before either owner if an assertion panics.
    let release = release;
    held.call(|rt, node| rt.block_on(node.start()))
        .await
        .unwrap()
        .unwrap();
    recipient
        .call(|rt, node| {
            rt.block_on(async {
                node.start().await.unwrap();
                node.set_airplane(true).await.unwrap();
            })
        })
        .await
        .unwrap();
    held.enable_polling();
    observed.await.unwrap();
    recipient.enable_polling();
    let Report::Output(Delivery {
        owner,
        ordinal,
        at,
        output,
        next,
    }) = events.recv().await.unwrap()
    else {
        panic!("recipient did not return output while another poll was held");
    };
    verify_isolated_output(Some((owner, output)));
    assert_eq!(ordinal, 0);
    eprintln!("recipient owner {owner} polled output {ordinal} at {at:?} before release");
    release.send(()).unwrap();
    held.drain();
    recipient.drain();
    next.resume();
    let mut owners = [Some(held), Some(recipient)];
    let mut ordinals = [0, 1];
    while owners.iter().any(Option::is_some) {
        match events.recv().await.unwrap() {
            Report::Output(Delivery {
                owner,
                ordinal,
                at: _,
                next,
                ..
            }) => {
                assert!(owners[owner].is_some());
                assert_eq!(ordinal, ordinals[owner]);
                ordinals[owner] += 1;
                next.resume();
            }
            Report::Closed(owner) => owners[owner].take().unwrap().join(),
            Report::Failed(owner) => panic!("isolation owner {owner} failed"),
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn node_owner_drains_queued_outputs_and_actions_in_order() {
    use std::collections::VecDeque;

    let (reports, mut events) = mpsc::unbounded_channel();
    let owner = Owner::spawn(
        4,
        "drain-probe".into(),
        Instant::now(),
        reports,
        |_| (VecDeque::from([11, 22]), Vec::new()),
        |_, (queue, actions)| {
            assert_eq!(
                queue.len() + actions.len(),
                2,
                "polled ahead of output action"
            );
            queue.pop_front()
        },
    );
    owner.enable_polling();
    // Close can cross an already queued output but not overtake its action.
    let before_drop = owner.drain_with(|_, (_, actions)| actions.clone());
    for (ordinal, id) in [11, 22].into_iter().enumerate() {
        let Report::Output(delivery) = events.recv().await.unwrap() else {
            panic!("owner closed before forwarding a queued output");
        };
        assert_eq!(
            (delivery.owner, delivery.ordinal, delivery.output),
            (4, ordinal as u64, id)
        );
        delivery.next.then(move |_, (_, actions)| actions.push(id));
    }
    assert_eq!(before_drop.await.unwrap(), [11, 22]);
    assert!(matches!(events.recv().await, Some(Report::Closed(4))));
    owner.join();
}

#[test]
fn node_owner_waiter_rejects_late_pop_even_with_ack_ready() {
    // Synthetic stamp order, not an elapsed-time test. No pending reply
    // remains to mask a late pop, including one exactly at the boundary.
    let published_at = Duration::from_secs(20);
    let deadline = published_at + WAIT;
    let before = deadline - Duration::from_nanos(1);
    let after = deadline + Duration::from_nanos(1);
    let mut settled = TurnChecks {
        placement_pop: Some(before),
        partner_pop: Some(before),
        ..TurnChecks::default()
    };
    assert!(settled.within_wait(deadline, before));
    assert!(!settled.within_wait(deadline, deadline));
    settled.partner_pop = Some(deadline);
    assert!(!settled.within_wait(deadline, before));
    settled.partner_pop = Some(after);
    assert!(!settled.within_wait(deadline, before));
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "Linux guest Addendum 3 workload; explicitly run with disk-backed output"]
async fn three_pairs_across_two_windows() {
    let root = root("three-pairs");
    let rounds = count("AIRGRAPH_WORKLOAD_ROUNDS_PER_WINDOW", 750, BUCKETS);
    let wall = Arc::new(AtomicU64::new(
        START - airgraph_wire::v0::REJOIN_JITTER_SECS - 1,
    ));
    let identities = [identity(1), identity(3), identity(5), identity(7)];
    let certs = identities
        .iter()
        .map(|id| cert_digest(&id.cert).unwrap())
        .collect();
    let leased: [UdpSocket; 4] = sockets();
    let pointers = leased.each_ref().map(|socket| socket.local_addr().unwrap());
    let endpoints: Vec<_> = pointers
        .into_iter()
        .enumerate()
        .map(|(i, pointer)| Endpoint {
            path: root.join(format!("peer-{i}")),
            pointer,
            seeds: if i == 0 { vec![] } else { vec![pointers[0]] },
        })
        .collect();
    let mut hub = Snapshot::default();
    for (pair_index, peer) in identities[1..].iter().enumerate() {
        let (mut left, right) = pair(conversation(pair_index)[0], &identities[0], peer);
        hub.conversations.append(&mut left.conversations);
        fixture(&endpoints[pair_index + 1].path, &right);
    }
    fixture(&endpoints[0].path, &hub);
    drop(leased);
    let (sender, reports) = mpsc::unbounded_channel();
    let mut network = ThreadedNetwork {
        nodes: (0..endpoints.len()).map(|_| None).collect(),
        reports,
        sender,
        certs,
        own: OwnOracle::new(&root, rounds),
        wall: Arc::clone(&wall),
        origin: Instant::now(),
    };
    for (index, endpoint) in endpoints.iter().enumerate() {
        network.open(index, endpoint);
    }
    for index in 0..endpoints.len() {
        network.start(index).await;
    }
    wall.store(START, Ordering::Relaxed);
    for index in 0..endpoints.len() {
        network.node(index).enable_polling();
    }
    network.idle(Duration::from_millis(250)).await;
    let mut ledger = BufWriter::new(File::create(root.join("paired-deliveries.txt")).unwrap());
    let start = Instant::now();
    let mut position = [[None; 2]; 3];
    let mut completed = 0;
    let mut before_restart_evidence = 0;
    for window in 0..WINDOWS {
        for bucket in 0..BUCKETS {
            let shift = window as u64 * WINDOW + bucket as u64 * WINDOW / BUCKETS as u64;
            wall.store(START + shift, Ordering::Relaxed);
            for _ in 0..bucket_rounds(rounds, bucket) {
                for (pair, two_writers) in position.iter_mut().enumerate() {
                    let conv = conversation(pair);
                    let partner = pair + 1;
                    for (side, (from, to)) in [(0, partner), (partner, 0)].into_iter().enumerate() {
                        let cert = network.certs[from];
                        let (entry, blob) = network
                            .exchange(turn(from, Some(to), cert, conv, completed))
                            .await;
                        assert!(
                            wall.load(Ordering::Relaxed) < START + shift + WINDOW / BUCKETS as u64,
                            "exchange crossed its simulated wall bucket"
                        );
                        check_position(&mut two_writers[side], entry.position);
                        completed += 1;
                        writeln!(
                            ledger,
                            "{completed} {shift} {from} {to} {} {} {} {} {} {}",
                            hex(conv),
                            hex(cert),
                            entry.position.epoch,
                            entry.position.counter,
                            hex(entry.id),
                            hex(blob)
                        )
                        .unwrap();
                    }
                }
            }
            ledger.flush().unwrap();
            for i in 0..endpoints.len() {
                let value = network.usage(i).await;
                sample(
                    "window-bucket",
                    completed,
                    wall.load(Ordering::Relaxed) - START,
                    i,
                    value,
                    start,
                );
            }
        }
        // Sample the exact end of each complete 128h horizon (START was +60s).
        let shift = (window as u64 + 1) * WINDOW;
        wall.store(START + shift, Ordering::Relaxed);
        network.idle(Duration::from_millis(250)).await;
        for i in 0..endpoints.len() {
            sample(
                "window-end",
                completed,
                shift,
                i,
                network.usage(i).await,
                start,
            );
        }
        if window == 0 {
            let locked = FileStore::open(&endpoints[0].path, OpenMode::Existing)
                .err()
                .expect("live node must own exclusive lock");
            assert_eq!(locked.kind(), ErrorKind::Locked);
            // Sample at the drained cut, then release this owner's lock. No
            // in-memory snapshot or copied store; keep dispatching live peers.
            let before = network.node(0).drain_with(|_, node| usage(node));
            let before = network.wait(before).await.unwrap();
            network.wait_closed(Some(0)).await;
            let path = endpoints[0].path.clone();
            before_restart_evidence = network
                .wait(tokio::task::spawn_blocking(move || {
                    audit_evidence(&path, 3)
                }))
                .await
                .unwrap();
            network.open(0, &endpoints[0]);
            let reopened = network.usage(0).await;
            assert_eq!(
                reopened, before,
                "reopen at the same clock changed durable usage"
            );
            sample("restart-cut", completed, shift, 0, before, start);
            sample("reopened", completed, shift, 0, reopened, start);
            network.start(0).await;
            network.node(0).enable_polling();
            network.idle(Duration::from_millis(250)).await;
        }
    }
    let total = WINDOWS * rounds * 6;
    assert_eq!(completed, total);
    ledger.flush().unwrap();
    for index in 0..endpoints.len() {
        let reply = network
            .node(index)
            .call(|_, node| placed_journal_empty(node));
        network.wait(reply).await.unwrap();
    }
    for index in 0..endpoints.len() {
        network.node(index).drain();
    }
    network.wait_closed(None).await;
    let final_evidence = audit_evidence(&endpoints[0].path, 3);
    println!(
        "PASS workload_receipts={completed} partner_deliveries={completed} duplicates=0 lost=0 completed_windows={WINDOWS} hub_restart=1 before_evidence={before_restart_evidence} final_evidence={final_evidence}"
    );
}
