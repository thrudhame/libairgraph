//! Synchronous, caller-driven access to the same async node.

use crate::driver::{
    DriverError, Node, NodeConfig, NodeStatus, OpenOptions, Output, OwnedEvent, RingConfig,
};
use crate::udp::SessionSlotsSnapshot;
use airgraph_core::contract::{
    AddressFamily, ByteLimit, CommandId, CommandRejection, ConnectionId, RingKey, StepError,
};
use airgraph_store::StoreLimits;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tokio::runtime::{Builder, Runtime};

pub use crate::driver::ReaderLevers;
pub use crate::driver::{EmissionPolicy, PublishOutcome, ShelfLimit};

#[derive(Debug)]
pub struct BlockingRing {
    pub bind: SocketAddr,
    pub seeds: Vec<SocketAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveredNetwork {
    pub airplane: bool,
    pub saved_ipv4_seeds: bool,
    pub saved_ipv6_seeds: bool,
}

#[derive(Debug)]
pub struct BlockingOptions {
    pub path: PathBuf,
    pub create: bool,
    /// None opens local state for operations such as import, without a ring.
    pub ring: Option<BlockingRing>,
    pub levers: ReaderLevers,
    pub read_depth: u16,
    pub minimum_depth: u16,
    pub prekey_policy: Option<airgraph_core::opening::PrekeyPolicy>,
}

#[derive(Debug)]
pub enum BlockingError {
    InvalidInput,
    CommandRejected(CommandRejection),
    InvalidOptions(&'static str),
    WorkerIo(io::Error),
    WorkerStopped,
    Node(DriverError),
}

impl From<DriverError> for BlockingError {
    fn from(error: DriverError) -> Self {
        match error {
            DriverError::Core(StepError::InvalidInput) => Self::InvalidInput,
            DriverError::Core(StepError::CommandRejected(rejection)) => {
                Self::CommandRejected(rejection)
            }
            error => Self::Node(error),
        }
    }
}

impl std::fmt::Display for BlockingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidInput => f.write_str("invalid core input"),
            Self::CommandRejected(rejection) => write!(f, "{rejection}"),
            Self::InvalidOptions(detail) => f.write_str(detail),
            Self::WorkerIo(error) => write!(f, "node worker: {}", crate::IoDetail(error)),
            Self::WorkerStopped => f.write_str("node worker stopped before replying"),
            Self::Node(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for BlockingError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::WorkerIo(error) => Some(error),
            Self::CommandRejected(rejection) => Some(rejection),
            Self::Node(error) => Some(error),
            _ => None,
        }
    }
}

fn ring_config(ring: Option<BlockingRing>) -> Result<Vec<RingConfig>, &'static str> {
    let Some(BlockingRing { bind, seeds }) = ring else {
        return Ok(Vec::new());
    };
    let ipv4 = bind.is_ipv4();
    if bind.port() == 0
        || seeds
            .iter()
            .any(|seed| seed.is_ipv4() != ipv4 || seed.port() == 0)
    {
        return Err("bind and seeds must have nonzero ports and the same address family");
    }
    Ok(vec![RingConfig {
        key: RingKey {
            connection: ConnectionId(1),
            family: if ipv4 {
                AddressFamily::Ipv4
            } else {
                AddressFamily::Ipv6
            },
        },
        pointer: if bind.ip().is_unspecified() {
            SocketAddr::new(
                if ipv4 {
                    std::net::Ipv4Addr::LOCALHOST.into()
                } else {
                    std::net::Ipv6Addr::LOCALHOST.into()
                },
                bind.port(),
            )
        } else {
            bind
        },
        seeds,
    }])
}

fn node_options(options: BlockingOptions) -> Result<OpenOptions, BlockingError> {
    if options.minimum_depth > options.read_depth || options.read_depth >= 256 {
        return Err(BlockingError::InvalidOptions(
            "read depths require minimum_depth <= read_depth < 256",
        ));
    }
    let rings = ring_config(options.ring).map_err(BlockingError::InvalidOptions)?;
    Ok(OpenOptions {
        path: options.path,
        create: options.create,
        core: NodeConfig {
            rings,
            levers: options.levers,
            read_depth: options.read_depth,
            minimum_depth: options.minimum_depth,
            distribution_centre: false,
            tenant_capacity: usize::MAX,
            deposit_capacity: usize::MAX,
            registration_capacity: 1024,
            state_limit: ByteLimit(usize::MAX),
            max_derive_ahead_epochs: 128,
            max_counter_trials: 1024,
            prekey_policy: options.prekey_policy,
        },
        store_limits: StoreLimits {
            max_state_bytes: usize::MAX,
        },
    })
}

fn provided_ring(
    socket: BlockingRing,
    pointer: SocketAddr,
) -> io::Result<(RingConfig, SocketAddr)> {
    let bind = socket.bind;
    if pointer.ip().to_canonical().is_unspecified()
        || pointer.is_ipv4() != bind.is_ipv4()
        || pointer.port() != bind.port()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "initial pointer must be concrete and match the socket family and port",
        ));
    }
    let mut rings = ring_config(Some(socket)).map_err(io::Error::other)?;
    let mut ring = rings.pop().expect("one provided ring");
    ring.pointer = pointer;
    Ok((ring, bind))
}

type Job = Box<dyn FnOnce(&Runtime, &mut Node) + Send>;

fn run_worker(
    open_node: impl FnOnce() -> Result<Node, DriverError>,
    ready: SyncSender<Result<(), BlockingError>>,
    jobs: Receiver<Job>,
) {
    let open = || {
        let runtime = Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(BlockingError::WorkerIo)?;
        let node = runtime.block_on(async { open_node() })?;
        Ok((runtime, node))
    };
    let (runtime, mut node) = match open() {
        Ok(worker) => worker,
        Err(error) => {
            let _ = ready.send(Err(error));
            return;
        }
    };
    if ready.send(Ok(())).is_err() {
        return;
    }
    while let Ok(job) = jobs.recv() {
        job(&runtime, &mut node);
    }
}

/// One worker owns the runtime, sockets and exclusive state. Calls are serial.
/// On each `poll_event`, a one-slot mailbox transfers exactly one owned result
/// from that worker to the caller; there is no extra prefetch or background
/// queue growth. Polling drives timers and UDP, as on the async facade.
pub struct BlockingNode {
    jobs: Option<SyncSender<Job>>,
    worker: Option<JoinHandle<()>>,
}

impl BlockingNode {
    pub fn publish_with_capacity(
        &mut self,
        conv_id: [u8; 32],
        bytes: Vec<u8>,
    ) -> Result<bool, BlockingError> {
        self.call(move |runtime, node| {
            let receipt = runtime.block_on(node.publish(conv_id, bytes))?;
            Ok(!node.publish_was_rejected(receipt))
        })
    }

    pub fn open(options: BlockingOptions) -> Result<Self, BlockingError> {
        Self::open_with_shelf_limit(options, ShelfLimit::default())
    }

    pub fn open_with_shelf_limit(
        options: BlockingOptions,
        shelf_limit: ShelfLimit,
    ) -> Result<Self, BlockingError> {
        Self::open_with_tenancy(options, shelf_limit, false)
    }

    /// Open a node that tenants every shelf at its configured floor.
    pub fn open_distribution_centre(
        options: BlockingOptions,
        shelf_limit: ShelfLimit,
    ) -> Result<Self, BlockingError> {
        Self::open_with_tenancy(options, shelf_limit, true)
    }

    fn open_with_tenancy(
        options: BlockingOptions,
        shelf_limit: ShelfLimit,
        distribution_centre: bool,
    ) -> Result<Self, BlockingError> {
        let bind = options.ring.as_ref().map(|ring| ring.bind);
        let mut options = node_options(options)?;
        options.core.distribution_centre = distribution_centre;
        Self::open_worker(move || Node::open_with_bound_ring(options, shelf_limit, None, bind))
    }

    /// Configure the ring once from recovered state, while the node still owns
    /// the same exclusive store and before Start can bind or send. The provider
    /// returns the socket configuration and the concrete initial peer pointer.
    pub fn open_with_ring_provider(
        mut options: BlockingOptions,
        shelf_limit: ShelfLimit,
        distribution_centre: bool,
        provider: impl FnOnce(RecoveredNetwork) -> io::Result<Option<(BlockingRing, SocketAddr)>>
        + Send
        + 'static,
    ) -> Result<Self, BlockingError> {
        options.ring = None;
        let mut options = node_options(options)?;
        options.core.distribution_centre = distribution_centre;
        Self::open_worker(move || {
            Node::open_with_ring_provider(options, shelf_limit, move |snapshot| {
                let has_seeds = |family| {
                    snapshot.rings.iter().any(|ring| {
                        ring.context.ring
                            == RingKey {
                                connection: ConnectionId(1),
                                family,
                            }
                            && ring.seeds.iter().any(|pointer| {
                                *pointer != ring.peer.pointer
                                    && !pointer.ip().to_canonical().is_unspecified()
                            })
                    })
                };
                let state = RecoveredNetwork {
                    airplane: snapshot.airplane,
                    saved_ipv4_seeds: has_seeds(AddressFamily::Ipv4),
                    saved_ipv6_seeds: has_seeds(AddressFamily::Ipv6),
                };
                let Some((socket, pointer)) = provider(state)? else {
                    return Ok(None);
                };
                provided_ring(socket, pointer).map(Some)
            })
        })
    }

    /// Override calendar time for verification harnesses. The worker still
    /// drives real UDP and monotonic deadlines.
    #[doc(hidden)]
    pub fn open_with_wall_clock(
        options: BlockingOptions,
        line: u64,
        wall: std::sync::Arc<std::sync::atomic::AtomicU64>,
    ) -> Result<Self, BlockingError> {
        let bind = options.ring.as_ref().map(|ring| ring.bind);
        let options = node_options(options)?;
        Self::open_worker(move || {
            Node::open_with_bound_ring(options, ShelfLimit::Fixed(line), Some(wall), bind)
        })
    }

    fn open_worker(
        open_node: impl FnOnce() -> Result<Node, DriverError> + Send + 'static,
    ) -> Result<Self, BlockingError> {
        let (send, receive) = sync_channel(0);
        let (ready, opened) = sync_channel(1);
        let worker = thread::Builder::new()
            .name("airgraph-node".into())
            .spawn(move || run_worker(open_node, ready, receive))
            .map_err(BlockingError::WorkerIo)?;
        let node = Self {
            jobs: Some(send),
            worker: Some(worker),
        };
        opened.recv().map_err(|_| BlockingError::WorkerStopped)??;
        Ok(node)
    }

    fn call<T: Send + 'static>(
        &mut self,
        run: impl FnOnce(&Runtime, &mut Node) -> Result<T, DriverError> + Send + 'static,
    ) -> Result<T, BlockingError> {
        let (reply, result) = sync_channel(1);
        self.jobs
            .as_ref()
            .ok_or(BlockingError::WorkerStopped)?
            .send(Box::new(move |runtime, node| {
                let _ = reply.send(run(runtime, node));
            }))
            .map_err(|_| BlockingError::WorkerStopped)?;
        result
            .recv()
            .map_err(|_| BlockingError::WorkerStopped)?
            .map_err(Into::into)
    }

    pub fn start(&mut self) -> Result<u64, BlockingError> {
        self.call(|rt, node| rt.block_on(node.start()).map(|id| id.0))
    }

    /// Install the first ring on this same recovered owner, before Start.
    /// A non-airplane node reserves its actual socket before configuration.
    pub fn configure_initial_ring(
        &mut self,
        socket: BlockingRing,
        pointer: SocketAddr,
    ) -> Result<(), BlockingError> {
        let (ring, bind) = provided_ring(socket, pointer).map_err(BlockingError::WorkerIo)?;
        self.call(move |rt, node| rt.block_on(node.configure_initial_ring(ring, bind)))
    }

    pub fn stop(&mut self) -> Result<u64, BlockingError> {
        self.call(|rt, node| rt.block_on(node.stop()).map(|id| id.0))
    }

    pub fn status(&mut self) -> Result<NodeStatus, BlockingError> {
        self.call(|rt, node| rt.block_on(node.status()))
    }

    pub fn store_status(&mut self) -> Result<crate::driver::StoreStatus, BlockingError> {
        self.call(|_, node| node.store_status())
    }

    /// Count queued and active outbound transfers, without polling.
    pub fn outbound_transfers(&mut self) -> Result<usize, BlockingError> {
        self.call(|_, node| Ok(node.outbound_transfers()))
    }

    /// Read the owner's current mover slots without polling.
    pub fn session_slots(&mut self) -> Result<Vec<(RingKey, SessionSlotsSnapshot)>, BlockingError> {
        self.call(|_, node| Ok(node.session_slots()))
    }

    pub fn set_airplane(&mut self, on: bool) -> Result<u64, BlockingError> {
        self.call(move |rt, node| rt.block_on(node.set_airplane(on)).map(|id| id.0))
    }

    pub fn add_seeds(&mut self, pointers: Vec<SocketAddr>) -> Result<u64, BlockingError> {
        self.call(move |rt, node| rt.block_on(node.add_seeds(pointers)).map(|id| id.0))
    }

    pub fn import_bundle(
        &mut self,
        bytes: Vec<u8>,
        fingerprint: [u8; 32],
    ) -> Result<u64, BlockingError> {
        self.call(move |rt, node| {
            rt.block_on(node.import_bundle(bytes, fingerprint))
                .map(|id| id.0)
        })
    }

    pub fn publish(&mut self, conv_id: [u8; 32], bytes: Vec<u8>) -> Result<u64, BlockingError> {
        self.call(move |rt, node| rt.block_on(node.publish(conv_id, bytes)).map(|id| id.0))
    }

    pub fn set_emission_policy(
        &mut self,
        conv_id: [u8; 32],
        policy: EmissionPolicy,
    ) -> Result<u64, BlockingError> {
        self.call(move |rt, node| {
            rt.block_on(node.set_emission_policy(conv_id, policy))
                .map(|id| id.0)
        })
    }

    pub fn flush_emission_queue(&mut self, conv_id: [u8; 32]) -> Result<u64, BlockingError> {
        self.call(move |rt, node| {
            rt.block_on(node.flush_emission_queue(conv_id))
                .map(|id| id.0)
        })
    }

    /// Submit a keyed publication without waiting for its final receipt.
    /// The caller receives the correlated outcome through ordinary polling.
    pub fn submit_keyed_publish(
        &mut self,
        conv_id: [u8; 32],
        key: u64,
        bytes: Vec<u8>,
    ) -> Result<CommandId, BlockingError> {
        self.call(move |rt, node| rt.block_on(node.publish_keyed(conv_id, key, bytes)))
    }

    /// Wait for this command's exact durable result, not network placement.
    /// The worker services the existing timers and mover while waiting.
    pub fn publish_keyed(
        &mut self,
        conv_id: [u8; 32],
        key: u64,
        bytes: Vec<u8>,
    ) -> Result<PublishOutcome, BlockingError> {
        self.call(move |rt, node| {
            rt.block_on(async {
                let command = node.publish_keyed(conv_id, key, bytes).await?;
                node.wait_for_publish(command, conv_id, key).await
            })
        })
    }

    /// Export the node's public contact card, if a self identity was provisioned.
    pub fn export_card(&mut self) -> Result<Option<String>, BlockingError> {
        self.call(|_, node| node.export_card())
    }

    /// Export the checked public card without its companion key.
    pub fn export_compact_card(&mut self) -> Result<Option<String>, BlockingError> {
        self.call(|_, node| node.export_compact_card())
    }

    /// Return the command ID after the request is durable. Placement is asynchronous.
    pub fn send_knock(
        &mut self,
        card: String,
        terms: crate::KnockTerms,
    ) -> Result<u64, BlockingError> {
        self.call(move |rt, node| rt.block_on(node.send_knock(card, terms)).map(|id| id.0))
    }

    /// Return the stable request ID for cancellation and local conversation binding.
    pub fn request_knock(
        &mut self,
        card: String,
        terms: crate::KnockTerms,
    ) -> Result<[u8; 32], BlockingError> {
        self.call(move |rt, node| {
            rt.block_on(node.request_knock(card, terms))
                .map(|(_, id)| id)
        })
    }

    pub fn cancel_knock(&mut self, request_id: [u8; 32]) -> Result<u64, BlockingError> {
        self.call(move |rt, node| rt.block_on(node.cancel_knock(request_id)).map(|id| id.0))
    }

    pub fn list_knocks(&mut self) -> Result<crate::Knocks, BlockingError> {
        self.call(|rt, node| rt.block_on(node.list_knocks()))
    }

    pub fn accept_knock(&mut self, thread_id: [u8; 32]) -> Result<u64, BlockingError> {
        self.call(move |rt, node| rt.block_on(node.accept_knock(thread_id)).map(|id| id.0))
    }

    pub fn list_conversations(&mut self) -> Result<Vec<crate::ConversationInfo>, BlockingError> {
        self.call(|rt, node| rt.block_on(node.list_conversations()))
    }

    pub fn list_conversation_states(
        &mut self,
    ) -> Result<Vec<crate::ConversationState>, BlockingError> {
        self.call(|rt, node| rt.block_on(node.list_conversation_states()))
    }

    pub fn acknowledge(&mut self, entry_id: [u8; 32]) -> Result<u64, BlockingError> {
        self.call(move |rt, node| rt.block_on(node.acknowledge(entry_id)).map(|id| id.0))
    }

    pub fn forget_conversation(&mut self, conv_id: [u8; 32]) -> Result<u64, BlockingError> {
        self.call(move |rt, node| {
            rt.block_on(node.forget_conversation(conv_id))
                .map(|id| id.0)
        })
    }

    pub fn poll_event(&mut self, wait: Duration) -> Result<Option<OwnedEvent>, BlockingError> {
        self.call(move |rt, node| rt.block_on(node.poll_event(wait)))
    }

    pub fn enable_activity(&mut self) -> Result<(), BlockingError> {
        self.call(|_, node| {
            node.enable_activity();
            Ok(())
        })
    }

    pub fn activity(&mut self) -> Result<Option<crate::activity::Snapshot>, BlockingError> {
        self.call(|rt, node| rt.block_on(node.activity()))
    }

    pub fn enable_observations(&mut self) -> Result<(), BlockingError> {
        self.call(|_, node| {
            node.enable_observations();
            Ok(())
        })
    }

    pub fn poll_output(&mut self, wait: Duration) -> Result<Option<Output>, BlockingError> {
        self.call(move |rt, node| rt.block_on(node.poll_output(wait)))
    }
}

impl Drop for BlockingNode {
    fn drop(&mut self) {
        // Disconnect before joining. Node drop is not an implicit Stop command;
        // callers use explicit Stop when they need a durably stopped state.
        drop(self.jobs.take());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NodeEvent;
    use crate::trace::Trace;

    fn options(path: PathBuf, create: bool) -> BlockingOptions {
        let bind = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        BlockingOptions {
            path,
            create,
            ring: Some(BlockingRing {
                bind,
                seeds: vec![],
            }),
            levers: ReaderLevers {
                ask_while_discovering: true,
                withhold: false,
            },
            read_depth: 4,
            minimum_depth: 4,
            prekey_policy: None,
        }
    }

    #[test]
    fn ring_config_normalizes_wildcards_in_both_families_only() {
        for (bind, pointer) in [
            ("0.0.0.0:1702", "127.0.0.1:1702"),
            ("[::]:1702", "[::1]:1702"),
            ("127.0.0.2:1702", "127.0.0.2:1702"),
        ] {
            let rings = ring_config(Some(BlockingRing {
                bind: bind.parse().unwrap(),
                seeds: Vec::new(),
            }))
            .unwrap();
            assert_eq!(rings[0].pointer, pointer.parse::<SocketAddr>().unwrap());
        }
    }

    #[test]
    fn wildcard_bind_keeps_a_concrete_initial_pointer() {
        let root = tempfile::tempdir().unwrap();
        let mut open = options(root.path().join("state"), true);
        let bind = std::net::UdpSocket::bind("0.0.0.0:0")
            .unwrap()
            .local_addr()
            .unwrap();
        open.ring.as_mut().unwrap().bind = bind;
        let mut node = BlockingNode::open(open).unwrap();
        node.start().unwrap();
        let status = node.status().unwrap();
        assert_eq!(status.bound[0].1, bind);
        assert_eq!(
            status.peers[0].1.pointer,
            SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), bind.port())
        );
        node.stop().unwrap();
    }

    #[test]
    fn ring_provider_sees_recovered_airplane_and_seeds_before_any_bind() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state");
        let mut first = options(path.clone(), true);
        let bind = first.ring.as_ref().unwrap().bind;
        let seed_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        first
            .ring
            .as_mut()
            .unwrap()
            .seeds
            .push(seed_socket.local_addr().unwrap());
        let mut node = BlockingNode::open(first).unwrap();
        node.start().unwrap();
        node.set_airplane(true).unwrap();
        drop(node);

        let calls = Arc::new(AtomicUsize::new(0));
        let provider_calls = calls.clone();
        let mut reopened = BlockingNode::open_with_ring_provider(
            options(path, false),
            ShelfLimit::default(),
            false,
            move |recovered| {
                provider_calls.fetch_add(1, Ordering::Relaxed);
                assert_eq!(
                    recovered,
                    RecoveredNetwork {
                        airplane: true,
                        saved_ipv4_seeds: true,
                        saved_ipv6_seeds: false,
                    }
                );
                drop(std::net::UdpSocket::bind(bind)?);
                Ok(Some((
                    BlockingRing {
                        bind,
                        seeds: vec![],
                    },
                    bind,
                )))
            },
        )
        .unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert!(reopened.status().unwrap().bound.is_empty());
        reopened.start().unwrap();
        let status = reopened.status().unwrap();
        assert!(status.airplane && status.bound.is_empty());
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn distribution_centre_status_follows_open_options() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state");
        let mut first = options(path.clone(), true);
        first.minimum_depth = 2;
        let mut centre = BlockingNode::open_distribution_centre(first, ShelfLimit::Disk).unwrap();
        let status = centre.status().unwrap();
        assert!(status.distribution_centre);
        assert_eq!(status.distribution_centre_shelves, 4);
        centre.start().unwrap();
        centre.stop().unwrap();
        drop(centre);

        let mut reopened = BlockingNode::open(options(path, false)).unwrap();
        let status = reopened.status().unwrap();
        assert!(!status.distribution_centre);
        assert_eq!(status.distribution_centre_shelves, 0);
    }

    #[test]
    fn late_ring_collision_keeps_the_same_locked_owner_and_reserves_until_start() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state");
        let mut open = options(path.clone(), true);
        open.ring = None;
        let mut node = BlockingNode::open(open).unwrap();
        node.enable_activity().unwrap();
        node.enable_observations().unwrap();
        let occupied = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let bind = occupied.local_addr().unwrap();
        assert!(matches!(
            node.configure_initial_ring(
                BlockingRing {
                    bind,
                    seeds: vec![]
                },
                bind
            ),
            Err(BlockingError::Node(DriverError::Mover(
                crate::MoverError::Socket(_)
            )))
        ));
        assert!(node.status().unwrap().peers.is_empty());
        assert!(
            BlockingNode::open(options(path, false)).is_err(),
            "same owner keeps the lock"
        );
        drop(occupied);
        node.configure_initial_ring(
            BlockingRing {
                bind,
                seeds: vec![],
            },
            bind,
        )
        .unwrap();
        assert!(
            node.status().unwrap().bound.is_empty(),
            "reservation is not activation"
        );
        assert_eq!(
            std::net::UdpSocket::bind(bind).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        for _ in 0..3 {
            node.poll_output(Duration::ZERO).unwrap();
            assert!(node.status().unwrap().bound.is_empty());
        }
        node.start().unwrap();
        assert_eq!(node.status().unwrap().bound[0].1, bind);
        assert!(node.activity().unwrap().is_some());
        node.stop().unwrap();
        drop(std::net::UdpSocket::bind(bind).unwrap());
    }

    #[test]
    fn late_ring_in_airplane_never_reserves_and_stop_before_start_releases() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state");
        let mut open = options(path.clone(), true);
        open.ring = None;
        let mut first = BlockingNode::open(open).unwrap();
        first.set_airplane(true).unwrap();
        drop(first);
        let mut node = BlockingNode::open_with_ring_provider(
            options(path, false),
            ShelfLimit::default(),
            false,
            |_| Ok(None),
        )
        .unwrap();
        let occupied = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let bind = occupied.local_addr().unwrap();
        node.configure_initial_ring(
            BlockingRing {
                bind,
                seeds: vec![],
            },
            bind,
        )
        .unwrap();
        node.start().unwrap();
        assert!(node.status().unwrap().bound.is_empty());
        assert!(
            node.configure_initial_ring(
                BlockingRing {
                    bind,
                    seeds: vec![]
                },
                bind
            )
            .is_err()
        );
        node.stop().unwrap();

        let mut open = options(root.path().join("unstarted"), true);
        open.ring = None;
        let mut unstarted = BlockingNode::open(open).unwrap();
        let bind = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        unstarted
            .configure_initial_ring(
                BlockingRing {
                    bind,
                    seeds: vec![],
                },
                bind,
            )
            .unwrap();
        unstarted.stop().unwrap();
        drop(std::net::UdpSocket::bind(bind).unwrap());
    }

    #[test]
    fn activity_is_opt_in_and_queries_produce_no_traffic_or_trace() {
        let root = tempfile::tempdir().unwrap();
        let mut node = BlockingNode::open(options(root.path().join("participant"), true)).unwrap();
        assert_eq!(node.activity().unwrap(), None);
        node.enable_activity().unwrap();
        for _ in 0..2 {
            assert!(node.activity().unwrap().unwrap().rows.is_empty());
            assert!(node.poll_output(Duration::ZERO).unwrap().is_none());
            assert!(node.status().unwrap().bound.is_empty());
        }
    }

    #[test]
    fn trace_observes_durable_state_in_event_order_without_changing_status() {
        let root = tempfile::tempdir().unwrap();
        for (name, trace) in [("plain", false), ("observed", true)] {
            let mut open = options(root.path().join(name), true);
            open.ring = None;
            let mut node = BlockingNode::open(open).unwrap();
            if trace {
                node.enable_observations().unwrap();
            }
            node.start().unwrap();
            node.set_airplane(true).unwrap();
            let status = node.status().unwrap();
            assert!(status.airplane && !status.online && status.bound.is_empty());
            assert!(matches!(
                node.poll_output(Duration::ZERO).unwrap(),
                Some(Output::Event(OwnedEvent {
                    event: NodeEvent::Offline { airplane: true },
                    ..
                }))
            ));
            let after = node.poll_output(Duration::ZERO).unwrap();
            if trace {
                assert!(matches!(
                    after,
                    Some(Output::Observation(Trace::State {
                        airplane: true,
                        conversation: None,
                        author: None
                    }))
                ));
                assert!(node.poll_output(Duration::ZERO).unwrap().is_none());
            } else {
                assert!(after.is_none());
            }
        }
    }

    #[test]
    fn contact_request_replies_are_consumed_and_cancellation_survives_reopen() {
        use airgraph_core::identity::{decode_contact_card, provision_fresh_identity};
        use airgraph_crypto::Secret;
        let dir = tempfile::tempdir().unwrap();
        crate::provision::provision_fresh_kit(
            dir.path(),
            airgraph_core::contract::WallTime(Duration::ZERO),
        )
        .unwrap();
        let open = || BlockingNode::open(options(dir.path().join("state"), false)).unwrap();
        let mut node = open();
        let compact = node.export_compact_card().unwrap().unwrap();
        let bundled = node.export_card().unwrap().unwrap();
        let (own, key) = decode_contact_card(&bundled).unwrap();
        assert!(key.is_some());
        assert_eq!(decode_contact_card(&compact).unwrap(), (own, None));
        let peer = provision_fresh_identity(&Secret::new([1; 32]), Secret::new([2; 32])).unwrap();
        let terms = crate::KnockTerms {
            epoch_hours: 2,
            window_hours: 64,
            intro: None,
        };
        let id = node
            .request_knock(
                airgraph_core::identity::encode_compact_card(&peer.card()).unwrap(),
                terms.clone(),
            )
            .unwrap();
        node.send_knock(peer.export_card().unwrap(), terms).unwrap();
        let rows = node.list_knocks().unwrap();
        assert_eq!(rows.waiting.len(), 2);
        assert_eq!(rows.waiting[0].request_id, id);
        assert!(rows.links.is_empty());
        assert!(node.poll_event(Duration::ZERO).unwrap().is_none());
        drop(node);
        let mut node = open();
        assert_eq!(node.list_knocks().unwrap(), rows);
        node.cancel_knock(id).unwrap();
        assert!(matches!(
            node.cancel_knock(id),
            Err(BlockingError::CommandRejected(_))
        ));
        drop(node);
        let mut node = open();
        assert_eq!(node.list_knocks().unwrap().waiting, rows.waiting[1..]);
        assert!(node.poll_event(Duration::ZERO).unwrap().is_none());
    }

    #[test]
    fn blocking_facade_keeps_socket_and_event_order() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node");
        let open = options(path.clone(), true);
        let pointer = open.ring.as_ref().unwrap().bind;
        let mut node = BlockingNode::open(open).unwrap();
        assert!(node.status().unwrap().bound.is_empty());
        node.start().unwrap();
        let bound = node.status().unwrap().bound[0].1;
        assert_eq!(bound, pointer);
        assert!(std::net::UdpSocket::bind(bound).is_err());
        let first = node
            .poll_event(Duration::from_secs(60))
            .unwrap()
            .expect("diagnostic wait for the ordinary seedless join expired");
        assert!(matches!(first.event, NodeEvent::LocalReady { .. }));
        let settled = node.poll_event(Duration::ZERO).unwrap().unwrap();
        assert_eq!(settled.event, NodeEvent::NoContact);
        node.set_airplane(true).unwrap();
        drop(std::net::UdpSocket::bind(bound).unwrap());
        node.stop().unwrap();
        let second = node.poll_event(Duration::ZERO).unwrap().unwrap();
        assert_eq!(second.event, NodeEvent::Offline { airplane: true });
        let third = node.poll_event(Duration::ZERO).unwrap().unwrap();
        assert_eq!(third.event, NodeEvent::Offline { airplane: true });
        assert!(node.poll_event(Duration::ZERO).unwrap().is_none());
        drop(node);
        let mut open = options(path, false);
        open.ring.as_mut().unwrap().bind = pointer;
        let mut node = BlockingNode::open(open).unwrap();
        node.start().unwrap();
        let status = node.status().unwrap();
        assert!(status.airplane);
        assert!(status.bound.is_empty());
    }

    #[test]
    fn blocking_facade_rejects_bad_options_and_command_without_losing_owner() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node");
        let mut invalid = options(path.clone(), true);
        invalid
            .ring
            .as_mut()
            .unwrap()
            .seeds
            .push("[::1]:1700".parse().unwrap());
        assert!(matches!(
            BlockingNode::open(invalid),
            Err(BlockingError::InvalidOptions(detail)) if detail.contains("same address family")
        ));
        assert!(!path.exists());
        let mut invalid = options(path.clone(), true);
        invalid.ring.as_mut().unwrap().bind.set_port(0);
        assert!(matches!(
            BlockingNode::open(invalid),
            Err(BlockingError::InvalidOptions(detail)) if detail.contains("nonzero ports")
        ));
        assert!(!path.exists());
        let mut node = BlockingNode::open(options(path.clone(), true)).unwrap();
        assert!(BlockingNode::open(options(path, false)).is_err());
        assert!(matches!(
            node.import_bundle(vec![0], [0; 32]),
            Err(BlockingError::CommandRejected(CommandRejection::Import(_)))
        ));
        assert!(matches!(
            node.publish([0; 32], b"no writer".to_vec()),
            Err(BlockingError::CommandRejected(
                CommandRejection::MissingKnowledge
            ))
        ));
        assert!(node.acknowledge([1; 32]).is_ok());
        assert!(node.poll_event(Duration::ZERO).unwrap().is_none());
    }
}
