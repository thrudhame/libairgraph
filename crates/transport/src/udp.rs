//! Family-specific sockets and one owned bounded mover. No routing/tenancy policy.
//!
//! Provider reference: socket2 0.6.1 Socket::new/set_only_v6/bind/nonblocking and
//! Tokio 1 UdpSocket::from_std/send_to/recv_from (including its UDP echo example).
//! Source pass only: real socket tests are written, not run.

use self::ingress::Ingress;
use crate::parts::{
    Admission, Assembly, MessageKey, Reassembler, SendWindow, part_round, retransmission_timeout,
};
use crate::path_health::{FaultClass, path_unavailable};
use crate::provenance::{AdmissionOutcome, Enqueuer, Producer, TransferAdmission};
use crate::session::{
    AuthenticatedFrame, CookieJar, Initiator, OriginProbe, ResultContext, ReversePath, Session,
    ValidatedPath, accept_confirm, classify_delivery, validate_reverse_path,
};
use crate::trace::RequestObservation;
use crate::{IoDetail, MoverError};
use airgraph_core::contract::*;
use airgraph_core::events::{BoxReference, ForwardRound};
use airgraph_core::tenant::Shelf;
use airgraph_crypto::digest::body_hash;
use airgraph_crypto::digest::{LocalHashPurpose, hash_carried_result, hash_local};
use airgraph_wire::codec::{Value, decode_strict, encode_canonical};
use airgraph_wire::mover_frame::{
    CarriedResultProof, Frame, FrameKind, MessageOpen, SelectiveAck, decode_frame,
};
use airgraph_wire::schema::{Digest, Placement, Response, Verb, b, decode_verb, tuple};
use airgraph_wire::v0::*;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr, UdpSocket as StdUdpSocket};
use std::task::{Context, Poll};
use std::time::Duration;
use std::{fmt, io};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketOperation {
    Create,
    SetOnlyV6,
    SetNonblocking,
    Bind,
    Register,
    LocalAddr,
    Receive,
    Send,
}

#[derive(Debug)]
pub struct SocketError {
    pub operation: SocketOperation,
    pub error: io::Error,
}

impl fmt::Display for SocketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let operation = match self.operation {
            SocketOperation::Create => "socket",
            SocketOperation::SetOnlyV6 => "set_only_v6",
            SocketOperation::SetNonblocking => "set_nonblocking",
            SocketOperation::Bind => "bind",
            SocketOperation::Register => "register",
            SocketOperation::LocalAddr => "local_addr",
            SocketOperation::Receive => "recv_from",
            SocketOperation::Send => "send_to",
        };
        write!(f, "UDP {operation}: {}", IoDetail(&self.error))
    }
}

impl std::error::Error for SocketError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

fn socket_failure(operation: SocketOperation, error: io::Error) -> MoverError {
    MoverError::Socket(SocketError { operation, error })
}

#[cfg(any(windows, test))]
fn winsock_datagram_advisory(operation: SocketOperation, code: i32) -> bool {
    const WSAEMSGSIZE: i32 = 10040;
    const WSAENETRESET: i32 = 10052;
    match (operation, code) {
        // recvfrom writes a prefix but returns an error; UDP discards the rest.
        // sendto sends nothing. Neither consumable payload nor send receipt.
        (SocketOperation::Receive | SocketOperation::Send, WSAEMSGSIZE) => true,
        // recvfrom documents UDP TTL expiry, not sendto's keepalive failure.
        (SocketOperation::Receive, WSAENETRESET) => true,
        (
            SocketOperation::Receive | SocketOperation::Send,
            10004 | 10050 | 10051 | 10054 | 10061 | 10064 | 10065,
        ) => true,
        _ => false,
    }
}

#[cfg(any(unix, test))]
fn unix_message_size_advisory(operation: SocketOperation, code: i32, emsgsize: i32) -> bool {
    // recvfrom on Unix returns the copied length; the extra byte detects an
    // oversize packet. Only a send rejection is a message-size advisory here.
    operation == SocketOperation::Send && code == emsgsize
}

pub fn classify_socket_fault(operation: SocketOperation, error: &io::Error) -> FaultClass {
    if !matches!(operation, SocketOperation::Send | SocketOperation::Receive) {
        return FaultClass::Fatal;
    }
    if path_unavailable(error) {
        return FaultClass::PathUnavailable;
    }
    use io::ErrorKind::*;
    let recoverable = matches!(
        error.kind(),
        ConnectionReset
            | ConnectionRefused
            | HostUnreachable
            | NetworkUnreachable
            | NetworkDown
            | Interrupted
    );
    // EHOSTDOWN has no portable ErrorKind. Winsock also reports some of
    // these network conditions as uncategorized errors in std.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let recoverable = recoverable
        || error
            .raw_os_error()
            .is_some_and(|code| code == 112 || unix_message_size_advisory(operation, code, 90)); // EHOSTDOWN, EMSGSIZE
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    let recoverable = recoverable
        || error
            .raw_os_error()
            .is_some_and(|code| code == 64 || unix_message_size_advisory(operation, code, 40)); // EHOSTDOWN, EMSGSIZE
    #[cfg(windows)]
    let recoverable = recoverable
        || error
            .raw_os_error()
            .is_some_and(|code| winsock_datagram_advisory(operation, code));

    // A shared socket cannot generally identify which request an ICMP or
    // path error belongs to. Leave retries and expiry to the mover.
    if recoverable {
        FaultClass::PeerAdvisory
    } else {
        FaultClass::Fatal
    }
}

fn datagram_fault(operation: SocketOperation, error: io::Error) -> Result<SocketError, MoverError> {
    if classify_socket_fault(operation, &error) != FaultClass::Fatal {
        Ok(SocketError { operation, error })
    } else {
        Err(socket_failure(operation, error))
    }
}

pub fn bind_family(address: SocketAddr) -> Result<UdpSocket, MoverError> {
    register_socket(bind_std_family(address)?)
}

fn bind_std_family(address: SocketAddr) -> Result<StdUdpSocket, MoverError> {
    let domain = if address.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|error| socket_failure(SocketOperation::Create, error))?;
    if address.is_ipv6() {
        socket
            .set_only_v6(true)
            .map_err(|error| socket_failure(SocketOperation::SetOnlyV6, error))?;
    }
    socket
        .set_nonblocking(true)
        .map_err(|error| socket_failure(SocketOperation::SetNonblocking, error))?;
    socket
        .bind(&address.into())
        .map_err(|error| socket_failure(SocketOperation::Bind, error))?;
    Ok(socket.into())
}

fn register_socket(socket: StdUdpSocket) -> Result<UdpSocket, MoverError> {
    UdpSocket::from_std(socket).map_err(|error| socket_failure(SocketOperation::Register, error))
}

#[derive(Debug)]
pub struct Datagram {
    pub to: SocketAddr,
    pub bytes: Vec<u8>,
}

#[derive(Debug)]
pub(crate) enum DatagramRead {
    Received(Vec<u8>, SocketAddr),
    Warning(SocketError),
}

impl DatagramRead {
    pub(crate) fn from_error(error: io::Error) -> Result<Option<Self>, MoverError> {
        if error.kind() == io::ErrorKind::WouldBlock {
            return Ok(None);
        }
        datagram_fault(SocketOperation::Receive, error).map(|warning| Some(Self::Warning(warning)))
    }
}

pub(crate) enum DatagramSent<'a> {
    Sent(&'a Datagram),
    Warning(&'a Datagram, SocketError),
    Failed(&'a Datagram, &'a SocketError),
}

#[cfg(test)]
mod socket_tests {
    use super::*;
    use std::cell::RefCell;

    #[tokio::test]
    async fn reserved_bind_is_inactive_until_start_and_suspension_releases_it() {
        let mut mover = UdpMover::offline("127.0.0.1:0".parse().unwrap()).unwrap();
        let bind = mover.reserve_bind().unwrap();
        assert!(mover.local_addr().is_none());
        assert!(mover.active_context().is_none());
        assert!(!mover.was_started());
        assert_eq!(mover.outbound_transfers(), 0);
        assert_eq!(
            StdUdpSocket::bind(bind).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        assert_eq!(mover.start().unwrap(), bind);
        assert_eq!(mover.local_addr(), Some(bind));
        mover.suspend_network().unwrap();
        drop(StdUdpSocket::bind(bind).unwrap());

        let mut mover = UdpMover::offline(bind).unwrap();
        mover.reserve_bind().unwrap();
        mover.suspend_network().unwrap();
        drop(StdUdpSocket::bind(bind).unwrap());
    }
    #[test]
    fn address_unavailable_is_recoverable_on_io_but_not_bind() {
        for operation in [SocketOperation::Send, SocketOperation::Receive] {
            assert!(datagram_fault(operation, io::ErrorKind::AddrNotAvailable.into()).is_ok());
        }
        assert!(
            datagram_fault(
                SocketOperation::Bind,
                io::ErrorKind::AddrNotAvailable.into()
            )
            .is_err()
        );
    }

    #[test]
    fn path_faults_peer_advisories_and_configuration_failures_are_distinct() {
        for operation in [SocketOperation::Send, SocketOperation::Receive] {
            for kind in [
                io::ErrorKind::NetworkUnreachable,
                io::ErrorKind::NetworkDown,
                io::ErrorKind::HostUnreachable,
                io::ErrorKind::AddrNotAvailable,
            ] {
                assert_eq!(
                    classify_socket_fault(operation, &kind.into()),
                    FaultClass::PathUnavailable
                );
            }
            for kind in [
                io::ErrorKind::ConnectionRefused,
                io::ErrorKind::ConnectionReset,
                io::ErrorKind::Interrupted,
            ] {
                assert_eq!(
                    classify_socket_fault(operation, &kind.into()),
                    FaultClass::PeerAdvisory
                );
            }
            for code in [10049, 10050, 10051, 10052, 10064, 10065] {
                assert_eq!(
                    classify_socket_fault(operation, &io::Error::from_raw_os_error(code)),
                    FaultClass::PathUnavailable
                );
            }
        }
        for operation in [
            SocketOperation::Create,
            SocketOperation::Bind,
            SocketOperation::Register,
            SocketOperation::LocalAddr,
        ] {
            assert_eq!(
                classify_socket_fault(operation, &io::ErrorKind::AddrNotAvailable.into()),
                FaultClass::Fatal
            );
        }
        #[cfg(target_os = "linux")]
        for code in [112, 100, 101, 113, 99] {
            assert_eq!(
                classify_socket_fault(
                    SocketOperation::Receive,
                    &io::Error::from_raw_os_error(code)
                ),
                FaultClass::PathUnavailable
            );
        }
        #[cfg(target_os = "macos")]
        for code in [64, 50, 51, 65, 49] {
            assert_eq!(
                classify_socket_fault(
                    SocketOperation::Receive,
                    &io::Error::from_raw_os_error(code)
                ),
                FaultClass::PathUnavailable
            );
        }
    }

    #[test]
    fn poll_socket_faults_classify_only_known_advisories() {
        use io::ErrorKind::*;
        for kind in [
            ConnectionReset,
            ConnectionRefused,
            HostUnreachable,
            NetworkUnreachable,
            NetworkDown,
            AddrNotAvailable,
            Interrupted,
        ] {
            for operation in [SocketOperation::Receive, SocketOperation::Send] {
                let warning = datagram_fault(operation, kind.into()).unwrap();
                assert_eq!(warning.operation, operation);
                assert_eq!(warning.error.kind(), kind);
            }
        }
        for kind in [
            Other,
            PermissionDenied,
            InvalidInput,
            NotConnected,
            WriteZero,
        ] {
            let Err(MoverError::Socket(error)) =
                datagram_fault(SocketOperation::Receive, kind.into())
            else {
                panic!("must remain fatal: {kind:?}")
            };
            assert_eq!(error.error.kind(), kind);
        }
        assert!(
            DatagramRead::from_error(WouldBlock.into())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn platform_advisories_are_operation_specific() {
        use SocketOperation::{Bind, Receive, Send};
        assert!(winsock_datagram_advisory(Receive, 10040));
        assert!(winsock_datagram_advisory(Send, 10040));
        assert!(winsock_datagram_advisory(Receive, 10052));
        assert!(!winsock_datagram_advisory(Send, 10052));
        assert!(!winsock_datagram_advisory(Bind, 10040));
        assert!(!winsock_datagram_advisory(Receive, 10038));
        assert!(unix_message_size_advisory(Send, 90, 90));
        assert!(unix_message_size_advisory(Send, 40, 40));
        assert!(!unix_message_size_advisory(Receive, 90, 90));
        assert!(!unix_message_size_advisory(Bind, 40, 40));

        #[cfg(any(target_os = "linux", windows, target_os = "macos"))]
        {
            let code = if cfg!(windows) {
                10040
            } else if cfg!(target_os = "linux") {
                90
            } else {
                40
            };
            let original = io::Error::from_raw_os_error(code);
            let kind = original.kind();
            let warning = datagram_fault(Send, original).unwrap();
            assert_eq!(warning.operation, Send);
            assert_eq!(warning.error.raw_os_error(), Some(code));
            assert_eq!(warning.error.kind(), kind);
            assert!(datagram_fault(Bind, io::Error::from_raw_os_error(code)).is_err());
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn oversized_receive_discards_prefix_and_keeps_same_socket() {
        use std::future::poll_fn;
        let mut mover = UdpMover::offline("127.0.0.1:0".parse().unwrap()).unwrap();
        let pointer = mover.start().unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sender
            .send_to(&vec![42; MAX_DATAGRAM_BYTES + 2], pointer)
            .await
            .unwrap();
        let first = tokio::time::timeout(
            Duration::from_secs(5),
            poll_fn(|cx| mover.poll_datagram(cx)),
        )
        .await
        .unwrap();
        #[cfg(windows)]
        assert!(
            matches!(first, Ok(DatagramRead::Warning(error)) if error.error.raw_os_error() == Some(10040))
        );
        #[cfg(not(windows))]
        assert!(matches!(first, Err(MoverError::Limit)));
        sender.send_to(b"next", pointer).await.unwrap();
        let next = tokio::time::timeout(
            Duration::from_secs(5),
            poll_fn(|cx| mover.poll_datagram(cx)),
        )
        .await
        .unwrap();
        assert!(
            matches!(next, Ok(DatagramRead::Received(bytes, from)) if bytes == b"next" && from == sender.local_addr().unwrap())
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn send_batch_records_real_prefix_and_suffix_before_fatal() {
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = receiver.local_addr().unwrap();
        let datagrams = (0..5)
            .map(|index| Datagram {
                to,
                bytes: vec![index],
            })
            .collect::<Vec<_>>();
        let attempts = RefCell::new(Vec::new());
        let mut reported = Vec::new();
        let result = dispatch_datagrams(
            &datagrams,
            true,
            async |datagram| {
                let index = datagram.bytes[0];
                attempts.borrow_mut().push(index);
                match index {
                    1 => Err(io::ErrorKind::NetworkUnreachable.into()),
                    3 => Err(io::ErrorKind::PermissionDenied.into()),
                    _ => sender.send_to(&datagram.bytes, datagram.to).await,
                }
            },
            |result| match result {
                DatagramSent::Sent(datagram) => reported.push(Ok(datagram.bytes[0])),
                DatagramSent::Warning(_, warning) => reported.push(Err(warning.error.kind())),
                DatagramSent::Failed(_, _) => {}
            },
        )
        .await;
        assert!(
            matches!(result, Err(MoverError::Socket(error)) if error.operation == SocketOperation::Send && error.error.kind() == io::ErrorKind::PermissionDenied)
        );
        assert_eq!(attempts.into_inner(), [0, 1, 2, 3]);
        assert_eq!(
            reported,
            [Ok(0), Err(io::ErrorKind::NetworkUnreachable), Ok(2)]
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut seen = Vec::new();
            for _ in 0..2 {
                let mut bytes = [0; 1];
                let (length, from) = receiver.recv_from(&mut bytes).await.unwrap();
                assert_eq!(from, sender.local_addr().unwrap());
                assert_eq!(length, 1);
                seen.push(bytes[0]);
            }
            seen.sort_unstable();
            assert_eq!(seen, [0, 2]);
        })
        .await
        .unwrap();
    }

    #[test]
    fn socket_diagnostic_keeps_nested_os_detail() {
        let inner = io::Error::last_os_error();
        let code = inner.raw_os_error().unwrap();
        let kind = inner.kind();
        let diagnostic = SocketError {
            operation: SocketOperation::Send,
            error: io::Error::other(inner),
        }
        .to_string();
        assert!(diagnostic.contains("UDP send_to: Other"));
        assert!(diagnostic.contains(&format!("{kind:?} (OS code {code})")));
    }
}

/// An unspecified address is never a destination, and a socket bound to
/// loopback cannot reach a peer on another interface.
pub fn destination_in_bind_scope(bind: Option<IpAddr>, destination: SocketAddr) -> bool {
    let ip = destination.ip().to_canonical();
    !ip.is_unspecified()
        && destination.port() != 0
        && bind.is_none_or(|bind| !bind.to_canonical().is_loopback() || ip.is_loopback())
}

fn validate_datagram(datagram: &Datagram, ipv4: bool) -> Result<(), MoverError> {
    if datagram.to.is_ipv4() != ipv4 || datagram.bytes.len() > MAX_DATAGRAM_BYTES {
        return Err(socket_failure(
            SocketOperation::Send,
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid destination family or datagram size",
            ),
        ));
    }
    Ok(())
}

fn check_sent(datagram: &Datagram, sent: usize) -> Result<(), MoverError> {
    if sent != datagram.bytes.len() {
        return Err(socket_failure(
            SocketOperation::Send,
            io::Error::new(io::ErrorKind::WriteZero, "partial UDP send"),
        ));
    }
    Ok(())
}

pub(crate) async fn dispatch_datagrams(
    datagrams: &[Datagram],
    ipv4: bool,
    mut send: impl AsyncFnMut(&Datagram) -> io::Result<usize>,
    mut record: impl FnMut(DatagramSent<'_>),
) -> Result<(), MoverError> {
    for datagram in datagrams {
        validate_datagram(datagram, ipv4)?;
        match send(datagram).await {
            Ok(sent) => {
                if let Err(error) = check_sent(datagram, sent) {
                    if let MoverError::Socket(detail) = &error {
                        record(DatagramSent::Failed(datagram, detail));
                    }
                    return Err(error);
                }
                record(DatagramSent::Sent(datagram));
            }
            // Tokio send_to waits through WouldBlock; actual socket errors
            // describe this attempt only, not the remaining datagrams.
            Err(error) => match datagram_fault(SocketOperation::Send, error) {
                Ok(warning) => record(DatagramSent::Warning(datagram, warning)),
                Err(error) => {
                    if let MoverError::Socket(detail) = &error {
                        record(DatagramSent::Failed(datagram, detail));
                    }
                    return Err(error);
                }
            },
        }
    }
    Ok(())
}

#[derive(Debug)]
pub enum MoverEvent {
    Network(NetworkEnvelope),
    Completion(NetworkCompletion),
    TransferAdmission(Box<TransferAdmission>),
    ObservedPointer {
        context: GenerationContext,
        pointer: SocketAddr,
    },
    ValidatedSession {
        context: GenerationContext,
        peer: Peer,
        session: Option<[u8; 16]>,
    },
}

#[derive(Debug, Default)]
pub struct MoverOutput {
    pub datagrams: Vec<Datagram>,
    pub events: Vec<MoverEvent>,
}

#[derive(Debug)]
pub(crate) enum QueueAdmission {
    Queued,
    AtCapacity(Option<Box<NetworkCompletion>>),
    Reused(Box<TransferAdmission>),
}

fn abandoned_send(metadata: NetworkMetadata, reply: bool) -> Option<NetworkCompletion> {
    // Replies do not own a core attempt; only the peer can decide to retry.
    (!reply).then_some(NetworkCompletion {
        metadata,
        outcome: NetworkOutcome::GaveUp,
    })
}

fn delivery_verdict(route_can_recover: bool, lifetime_left: bool) -> NetworkOutcome {
    if route_can_recover && lifetime_left {
        NetworkOutcome::DirectUnreachable
    } else {
        NetworkOutcome::GaveUp
    }
}

fn reopen_completion_outcome(delivered: bool) -> NetworkOutcome {
    if delivered {
        NetworkOutcome::GaveUp
    } else {
        NetworkOutcome::DirectUnreachable
    }
}

impl MoverOutput {
    fn packet(&mut self, to: SocketAddr, frame: Frame) -> Result<(), MoverError> {
        self.datagrams.push(Datagram {
            to,
            bytes: frame.encode()?,
        });
        Ok(())
    }
    fn append(&mut self, mut other: Self) {
        self.datagrams.append(&mut other.datagrams);
        self.events.append(&mut other.events);
    }
}

#[derive(Debug)]
struct HandshakeAttempt {
    initiator: Option<Initiator>,
    last: Option<Duration>,
    attempts: u8,
    confirm: Option<Frame>,
}

/// An owned, point-in-time view of the mover's slot table, including entries
/// that have expired by the sampled time but have not yet been reclaimed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSlotsSnapshot {
    pub context: Option<GenerationContext>,
    pub limit: usize,
    /// The number of entries is the occupancy; each consumes one slot.
    pub slots: Vec<SessionSlot>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionSlot {
    pub id: [u8; 16],
    pub pointer: SocketAddr,
    /// Monotonic time since the handshake or session key was created.
    pub age: Duration,
    pub state: SessionSlotState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionSlotState {
    Hello,
    Confirm,
    /// An admitted slot. All flags false means unowned by the peer anchors
    /// and not marked for drain; in-flight work may still reference it.
    Established {
        preferred: bool,
        /// The responder's proven anchor, not just proof of reachability.
        proven: bool,
        candidate: bool,
        draining: bool,
    },
}

fn served_boxes(response: &Response) -> Vec<BoxReference> {
    let Response::Data(Verb::Data { shelf, boxes, .. }) = response else {
        return Vec::new();
    };
    let shelf = Shelf::from_placement(*shelf);
    boxes
        .iter()
        .map(|bytes| BoxReference {
            shelf,
            body: body_hash(bytes),
        })
        .collect()
}

#[derive(Debug)]
struct Queued {
    served: Vec<BoxReference>,
    metadata: NetworkMetadata,
    body: BoundedBytes,
    wire: PendingKey,
    reply_path: Option<ValidatedPath>,
    reply_ingress: Option<MessageKey>,
    priority_delayed: bool,
    result_proof: Option<CarriedResultProof>,
    relay: Option<RelayReturn>,
    open: MessageOpen,
    origin: EnqueueOrigin,
    // Only a locally owned GET (direct or carried) can share its ask's birth.
    get_shelf: Option<Placement>,
    // A moved request keeps the lifetime of the first concrete reservation.
    retry_born: Option<Duration>,
}

/// A relay's egress is a send and a bounded reply owner. The upstream
/// capability is assigned only from the incoming authenticated request.
#[derive(Clone, Copy, Debug)]
struct RelayReturn {
    ingress: MessageKey,
    upstream: ValidatedPath,
    final_peer: Peer,
    birth: RelayBirth,
    signal: bool,
}

fn is_relay_signal(verb: &Verb) -> bool {
    match verb {
        Verb::Forward { message, .. } => matches!(message.as_ref(), Verb::Wake { .. }),
        _ => matches!(verb, Verb::Wake { .. }),
    }
}

#[derive(Debug)]
struct ReplyGrant {
    ingress: MessageKey,
    remaining: usize,
}

#[derive(Clone, Copy)]
enum RelaySlot {
    Queued(usize),
    Outgoing(MessageKey),
}

impl Queued {
    fn retry_expired(&self, now: Duration) -> bool {
        self.retry_born
            .is_some_and(|born| request_expired(born, now))
    }

    fn observe(
        &self,
        stage: &'static str,
        reason: &'static str,
        session: Option<[u8; 16]>,
    ) -> RequestObservation {
        RequestObservation {
            token: Some(self.wire.token),
            session,
            reply: Some(self.wire.reply),
            round: Some(self.wire.round),
            ..RequestObservation::new(
                stage,
                reason,
                self.wire.target,
                Some(self.metadata.request.context),
            )
        }
    }
}

/// Until a session is known, only the same target can share a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingKey {
    target: SocketAddr,
    token: Digest,
    reply: bool,
    round: u64,
}

impl PendingKey {
    fn resolve(self, session: [u8; 16]) -> MessageKey {
        MessageKey {
            session,
            token: self.token,
            reply: self.reply,
            round: self.round,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct EnqueueOrigin {
    producer: Producer,
    verb: &'static str,
    initial_request: bool,
}

impl EnqueueOrigin {
    fn describe(
        self,
        metadata: NetworkMetadata,
        target: SocketAddr,
        open: &MessageOpen,
    ) -> Enqueuer {
        Enqueuer {
            producer: self.producer,
            verb: self.verb,
            request: metadata.request,
            recipient: metadata.recipient,
            path: metadata.path,
            target,
            open: open.clone(),
        }
    }
}

impl Queued {
    fn enqueuer(&self) -> Enqueuer {
        self.origin
            .describe(self.metadata, self.wire.target, &self.open)
    }

    fn collision(
        &self,
        original: Enqueuer,
        key: Option<MessageKey>,
        same_body: bool,
    ) -> Box<TransferAdmission> {
        // A coincident key cannot redirect the original's immutable route or
        // header, even if the application bytes happen to match.
        let outcome = if same_body
            && self.wire.target == original.target
            && self.open == original.open
            && self.metadata.recipient == original.recipient
            && self.metadata.path == original.path
        {
            AdmissionOutcome::Duplicate
        } else {
            AdmissionOutcome::Conflict
        };
        Box::new(TransferAdmission {
            outcome,
            key,
            reply: self.wire.reply,
            original,
            competing: self.enqueuer(),
        })
    }
}

#[derive(Debug)]
struct Outbound {
    served: Vec<BoxReference>,
    metadata: NetworkMetadata,
    open: MessageOpen,
    target: SocketAddr,
    origin: EnqueueOrigin,
    body_digest: Digest,
    send: Option<SendState>,
    reply: bool,
    // A delivered request can still own a semantic reply or a carried receipt.
    outcome: Option<NetworkOutcome>,
    // Refusal closes reply ownership even while delivery bookkeeping is kept.
    reply_refused: bool,
    result_proof: Option<CarriedResultProof>,
    relay: Option<RelayReturn>,
    endpoint_paths: Vec<ValidatedPath>,
    born: Duration,
    phase_started: Duration,
    redialed: bool,
}

#[derive(Debug)]
struct SendState {
    window: SendWindow,
    admitted: bool,
    open_last: Option<Duration>,
    open_attempts: u8,
}

#[derive(Default)]
enum IngressSend {
    #[default]
    None,
    Progress,
    Acknowledged(MessageKey),
}

impl Outbound {
    fn ack_retirement(&self) -> Option<(&'static str, NetworkOutcome)> {
        let send = self.send.as_ref()?;
        if !send.admitted || !send.window.complete() {
            return None;
        }
        if self.reply {
            // Replies have no further delivery receipt on this hop.
            return Some(("reply_parts_acked", NetworkOutcome::GaveUp));
        }
        // These fields are assigned together from the mover-validated inbound
        // reverse path, never on a requester-originated FORWARD.
        (self.open.forwarded_for.is_some() && self.open.carrier_id.is_some())
            .then_some(("relay_hop_handed_off", NetworkOutcome::RelayHopHandedOff))
    }

    fn observe(
        &self,
        key: MessageKey,
        stage: &'static str,
        reason: &'static str,
    ) -> RequestObservation {
        RequestObservation {
            token: Some(key.token),
            session: Some(key.session),
            reply: Some(key.reply),
            round: Some(key.round),
            ..RequestObservation::new(
                stage,
                reason,
                self.target,
                Some(self.metadata.request.context),
            )
        }
    }
    fn collision(&self, key: MessageKey, candidate: &Queued) -> Box<TransferAdmission> {
        candidate.collision(
            self.origin.describe(self.metadata, self.target, &self.open),
            Some(key),
            self.send.as_ref().map_or_else(
                || {
                    self.body_digest
                        == hash_local(LocalHashPurpose::TransferBody, candidate.body.as_slice())
                },
                |send| send.window.same_body(candidate.body.as_slice()),
            ),
        )
    }
}

#[derive(Debug)]
struct Incoming {
    metadata: NetworkMetadata,
    open: MessageOpen,
    reply_to: Option<ReplyTo>,
    path: ReversePath,
    accepted: Option<bool>,
    body_delivered: bool,
    forward: bool,
    result_proof: Option<CarriedResultProof>,
    result_digest: Option<Digest>,
    relay_birth: Option<RelayBirth>,
    opened_at: Duration,
    relay_closed: bool,
}

mod ingress {
    use super::{
        HashMap, Incoming, MessageKey, MoverError, NetworkMetadata, RequestToken, ReversePathToken,
    };
    use crate::parts::shrink_excess_capacity;
    use std::sync::{Arc, Mutex};

    type Handle = (RequestToken, ReversePathToken);

    #[derive(Debug, Default)]
    struct References {
        live: HashMap<Handle, usize>,
        retired: HashMap<Handle, usize>,
    }

    /// Outstanding driver bookkeeping only, not a live reverse path.
    #[derive(Debug)]
    pub(crate) struct RequestWork {
        handle: Handle,
        references: Arc<Mutex<References>>,
    }

    impl Drop for RequestWork {
        fn drop(&mut self) {
            let mut references = self.references.lock().expect("request references");
            let map = if references.retired.contains_key(&self.handle) {
                &mut references.retired
            } else {
                &mut references.live
            };
            let n = map.get_mut(&self.handle).expect("owned reference");
            *n -= 1;
            if *n == 0 {
                map.remove(&self.handle);
            }
        }
    }

    #[derive(Debug, Default)]
    pub(super) struct Ingress {
        by_key: HashMap<MessageKey, Incoming>,
        by_reverse: HashMap<ReversePathToken, MessageKey>,
        references: Arc<Mutex<References>>,
    }

    impl Ingress {
        #[cfg(test)]
        pub(super) fn index_capacities(&self) -> (usize, usize) {
            (self.by_key.capacity(), self.by_reverse.capacity())
        }

        pub(super) fn retain_work(&self, metadata: NetworkMetadata) -> Option<RequestWork> {
            let token = metadata.reverse_path?;
            let handle = (metadata.request, token);
            let mut refs = self.references.lock().expect("request references");
            if let Some(n) = refs.retired.get_mut(&handle) {
                *n += 1;
            } else {
                let (_, owner) = self.resolve(token)?;
                if owner.metadata.request != metadata.request {
                    return None;
                }
                *refs.live.entry(handle).or_default() += 1;
            }
            Some(RequestWork {
                handle,
                references: Arc::clone(&self.references),
            })
        }

        pub(super) fn is_retired(&self, metadata: NetworkMetadata) -> bool {
            metadata.reverse_path.is_some_and(|token| {
                self.references
                    .lock()
                    .expect("request references")
                    .retired
                    .contains_key(&(metadata.request, token))
            })
        }

        pub(super) fn record_generation_retirement(&self) {
            let mut refs = self.references.lock().expect("request references");
            let References { live, retired } = &mut *refs;
            live.retain(|&(request, token), n| {
                if self
                    .resolve(token)
                    .is_some_and(|(_, owner)| owner.metadata.request == request)
                {
                    retired.insert((request, token), *n);
                    false
                } else {
                    true
                }
            });
        }

        #[cfg(test)]
        pub(super) fn retired_count(&self) -> usize {
            self.references
                .lock()
                .expect("request references")
                .retired
                .len()
        }
        // This is correlation, not validation. Callers still check request,
        // metadata, and ownership as required by the action they are taking.
        pub(super) fn resolve(
            &self,
            reverse: ReversePathToken,
        ) -> Option<(&MessageKey, &Incoming)> {
            let key = self.by_reverse.get(&reverse)?;
            let record = self.by_key.get(key)?;
            (record.path.token() == reverse).then_some((key, record))
        }

        pub(super) fn check_reverse(
            &self,
            key: MessageKey,
            reverse: ReversePathToken,
        ) -> Result<(), MoverError> {
            if self
                .by_reverse
                .get(&reverse)
                .is_some_and(|owner| *owner != key)
            {
                return Err(MoverError::Conflict);
            }
            Ok(())
        }

        pub(super) fn insert(
            &mut self,
            key: MessageKey,
            record: Incoming,
        ) -> Result<(), MoverError> {
            let reverse = record.path.token();
            self.check_reverse(key, reverse)?;
            if let Some(old) = self.by_key.insert(key, record) {
                self.by_reverse.remove(&old.path.token());
            }
            self.by_reverse.insert(reverse, key);
            Ok(())
        }

        pub(super) fn remove(&mut self, key: &MessageKey) {
            if let Some(record) = self.by_key.remove(key) {
                self.by_reverse.remove(&record.path.token());
            }
        }

        pub(super) fn clear(&mut self) {
            self.by_key.clear();
            self.by_reverse.clear();
        }

        pub(super) fn release_excess_capacity(&mut self) {
            shrink_excess_capacity(self.by_key.len(), self.by_key.capacity(), |target| {
                self.by_key.shrink_to(target);
            });
            shrink_excess_capacity(
                self.by_reverse.len(),
                self.by_reverse.capacity(),
                |target| {
                    self.by_reverse.shrink_to(target);
                },
            );
        }

        pub(super) fn get(&self, key: &MessageKey) -> Option<&Incoming> {
            self.by_key.get(key)
        }

        #[cfg(test)]
        pub(super) fn contains_key(&self, key: &MessageKey) -> bool {
            self.by_key.contains_key(key)
        }

        // Mutate progress only; replace admitted identity through insert.
        pub(super) fn get_mut(&mut self, key: &MessageKey) -> Option<&mut Incoming> {
            self.by_key.get_mut(key)
        }

        pub(super) fn iter(&self) -> impl Iterator<Item = (&MessageKey, &Incoming)> {
            self.by_key.iter()
        }

        pub(super) fn values(&self) -> impl Iterator<Item = &Incoming> {
            self.by_key.values()
        }
    }
}

pub(crate) use ingress::RequestWork;

#[derive(Clone, Copy, Debug)]
struct RelayBirth {
    at: Duration,
    shelf: Option<Placement>,
    final_peer: Peer,
}

struct IncomingOpen {
    metadata: NetworkMetadata,
    open: MessageOpen,
    reply_to: Option<ReplyTo>,
    opened_at: Duration,
    result_proof: Option<CarriedResultProof>,
}

#[derive(Debug, Clone, Copy)]
struct ReplyTo {
    request: MessageKey,
    from_carrier: bool,
}

#[derive(Debug)]
struct PendingOrigin {
    open: MessageOpen,
    opened_at: Duration,
    key: MessageKey,
    metadata: NetworkMetadata,
    probe: OriginProbe,
    last: Option<Duration>,
    attempts: u8,
}

#[derive(Debug)]
struct AttemptOwner {
    metadata: NetworkMetadata,
    last: Duration,
    get: Option<GetLifetime>,
    reach: Option<ReachKind>,
    failed: Option<NetworkMetadata>,
    recovery_born: Option<Duration>,
}

#[derive(Debug, Clone, Copy)]
struct GetLifetime {
    shelf: Placement,
    born: Option<Duration>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReachKind {
    Index(Placement),
    Get(Placement),
    Wake(Placement),
    FindNode(Digest),
    Deposit(Placement, u64),
}

impl ReachKind {
    fn of(verb: &Verb) -> Option<Self> {
        match *verb {
            Verb::Index { shelf, .. } => Some(Self::Index(shelf)),
            Verb::Get { shelf, .. } => Some(Self::Get(shelf)),
            Verb::Wake { shelf, .. } => Some(Self::Wake(shelf)),
            Verb::FindNode { target } => Some(Self::FindNode(target)),
            Verb::Deposit { shelf, epoch, .. } => Some(Self::Deposit(shelf, epoch)),
            _ => None,
        }
    }
}

impl AttemptOwner {
    fn owns_get(&self, metadata: NetworkMetadata, shelf: Placement) -> bool {
        self.metadata.origin == metadata.origin
            && self.metadata.recipient == metadata.recipient
            && self.get.is_some_and(|get| get.shelf == shelf)
    }

    fn get_born(&self) -> Option<Duration> {
        self.get?.born
    }

    fn owns_route(&self, metadata: NetworkMetadata) -> bool {
        self.metadata.origin == metadata.origin && self.metadata.recipient == metadata.recipient
    }

    fn allows_redial(&self, metadata: NetworkMetadata, reach: Option<ReachKind>) -> bool {
        self.failed.is_some()
            && metadata.path == NetworkPath::Direct
            && self.metadata.origin == metadata.origin
            && self.metadata.recipient.id == metadata.recipient.id
            && self.metadata.recipient.pointer != metadata.recipient.pointer
            && self.reach.is_some()
            && self.reach == reach
    }
}

fn local_get_shelf(verb: &Verb) -> Option<Placement> {
    let inner = match verb {
        Verb::Forward { message, .. } => message.as_ref(),
        verb => verb,
    };
    match inner {
        Verb::Get { shelf, .. } => Some(*shelf),
        _ => None,
    }
}

fn request_expired(born: Duration, now: Duration) -> bool {
    now.checked_sub(born)
        .is_none_or(|age| age >= Duration::from_secs(REQUEST_LIFETIME_SECS))
}

#[derive(Debug, Default)]
struct ResponderSessions {
    candidate: Option<[u8; 16]>,
    proven: Option<[u8; 16]>,
}

#[derive(Debug)]
struct BoundSocket {
    // Same socket/receive queue; the direct handle does not depend on whether
    // Tokio has processed a readiness notification yet.
    direct: StdUdpSocket,
    registered: UdpSocket,
}

#[derive(Debug)]
pub struct UdpMover {
    socket: Option<BoundSocket>,
    reserved: Option<StdUdpSocket>,
    bind: SocketAddr,
    port_pinned: bool,
    started_once: bool,
    cookies: CookieJar,
    owner: Option<(GenerationContext, Digest)>,
    sessions: HashMap<[u8; 16], Session>,
    peers: HashMap<SocketAddr, [u8; 16]>,
    responder: HashMap<SocketAddr, ResponderSessions>,
    // Negative evidence for new requests only; existing transfers and reply
    // capabilities can still use the session until normal retirement.
    stale_request_paths: HashSet<([u8; 16], SocketAddr)>,
    handshakes: HashMap<SocketAddr, HandshakeAttempt>,
    queued: VecDeque<Queued>,
    queued_bytes: usize,
    reply_grant: Option<ReplyGrant>,
    durable_ingress: Option<MessageKey>,
    durable_reply_grant: Option<ReplyGrant>,
    // The exact forwarded ingress retains room for its ordinary terminal
    // refusal even after its downstream body or session is released.
    relay_refusals: HashSet<MessageKey>,
    outgoing_bytes: usize,
    outgoing_active: usize,
    outgoing: HashMap<MessageKey, Outbound>,
    incoming: Ingress,
    #[cfg(test)]
    dispatch_inspections: std::cell::Cell<usize>,
    pending_origins: HashMap<MessageKey, PendingOrigin>,
    rounds: HashMap<RequestToken, (u64, Duration)>,
    // Counts live Outbound.send owners only, not correlation receipts.
    session_sent: HashMap<[u8; 16], usize>,
    attempt_owners: HashMap<RequestToken, AttemptOwner>,
    assembly: Reassembler,
    announced: HashMap<(GenerationContext, Peer), [u8; 16]>,
    invalidations: Vec<(GenerationContext, Peer)>,
    // Session-fact sync must not take the terminal events of retired requests.
    retired_completions: Vec<NetworkCompletion>,
    observations: Option<Vec<RequestObservation>>,
    served: Option<Vec<BoxReference>>,
    slot_refusal_snapshot: Option<SessionSlotsSnapshot>,
    traced_full_slots: bool,
    #[cfg(test)]
    result_fixture: Option<RequestToken>,
    #[cfg(test)]
    rejected_fixture_birth: Option<Duration>,
    #[cfg(test)]
    injected_send_errors: std::cell::RefCell<VecDeque<io::Error>>,
}

impl UdpMover {
    /// Offline construction binds no socket. Starting is explicit after recovery.
    pub fn offline(bind: SocketAddr) -> Result<Self, MoverError> {
        Ok(Self {
            socket: None,
            reserved: None,
            bind,
            port_pinned: bind.port() != 0,
            started_once: false,
            cookies: CookieJar::generate()?,
            owner: None,
            sessions: HashMap::new(),
            peers: HashMap::new(),
            responder: HashMap::new(),
            stale_request_paths: HashSet::new(),
            handshakes: HashMap::new(),
            queued: VecDeque::new(),
            queued_bytes: 0,
            reply_grant: None,
            durable_ingress: None,
            durable_reply_grant: None,
            relay_refusals: HashSet::new(),
            outgoing_bytes: 0,
            outgoing_active: 0,
            outgoing: HashMap::new(),
            incoming: Ingress::default(),
            #[cfg(test)]
            dispatch_inspections: std::cell::Cell::new(0),
            pending_origins: HashMap::new(),
            rounds: HashMap::new(),
            session_sent: HashMap::new(),
            attempt_owners: HashMap::new(),
            assembly: Reassembler::default(),
            announced: HashMap::new(),
            invalidations: Vec::new(),
            retired_completions: Vec::new(),
            observations: None,
            served: None,
            slot_refusal_snapshot: None,
            traced_full_slots: false,
            #[cfg(test)]
            result_fixture: None,
            #[cfg(test)]
            rejected_fixture_birth: None,
            #[cfg(test)]
            injected_send_errors: std::cell::RefCell::new(VecDeque::new()),
        })
    }

    #[cfg(test)]
    pub(crate) fn check_altered_result_in_fixture(&mut self, request: RequestToken) {
        self.result_fixture = Some(request);
    }

    #[cfg(test)]
    pub(crate) fn fixture_result_births(
        &self,
        request: RequestToken,
    ) -> Option<(Duration, Duration)> {
        let audited = self.rejected_fixture_birth?;
        let retained = self
            .outgoing
            .values()
            .find(|owner| !owner.reply && owner.metadata.request == request)?;
        Some((audited, retained.born))
    }
    pub(crate) fn enable_activity(&mut self) {
        self.served.get_or_insert_with(Vec::new);
    }

    pub(crate) fn take_served(&mut self) -> Vec<BoxReference> {
        self.served.as_mut().map(std::mem::take).unwrap_or_default()
    }

    pub(crate) fn enable_observations(&mut self) {
        self.observations.get_or_insert_with(Vec::new);
    }
    pub(crate) fn take_observations(&mut self) -> Vec<RequestObservation> {
        self.observations
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    }
    pub(crate) fn take_slot_refusal_snapshot(&mut self) -> Option<SessionSlotsSnapshot> {
        self.slot_refusal_snapshot.take()
    }
    /// Reserve the real family-specific bind without admitting any network IO.
    /// Only start registers it with the runtime and makes it visible to polling.
    pub(crate) fn reserve_bind(&mut self) -> Result<SocketAddr, MoverError> {
        if self.socket.is_some() || self.reserved.is_some() || self.started_once {
            return Err(MoverError::InvalidState);
        }
        let socket = bind_std_family(self.bind)?;
        let address = socket
            .local_addr()
            .map_err(|error| socket_failure(SocketOperation::LocalAddr, error))?;
        self.bind = address;
        self.reserved = Some(socket);
        Ok(address)
    }

    pub fn start(&mut self) -> Result<SocketAddr, MoverError> {
        if self.socket.is_some() {
            return Err(MoverError::InvalidState);
        }
        let direct = match self.reserved.take() {
            Some(socket) => socket,
            None => bind_std_family(self.bind)?,
        };
        let socket = register_socket(
            direct
                .try_clone()
                .map_err(|error| socket_failure(SocketOperation::Register, error))?,
        )?;
        let address = socket
            .local_addr()
            .map_err(|error| socket_failure(SocketOperation::LocalAddr, error))?;
        self.bind = address;
        self.socket = Some(BoundSocket {
            direct,
            registered: socket,
        });
        self.started_once = true;
        Ok(address)
    }
    pub(crate) fn was_started(&self) -> bool {
        self.started_once
    }
    pub fn activate(
        &mut self,
        context: GenerationContext,
        local_id: Digest,
    ) -> Result<(), MoverError> {
        let ipv4 = matches!(context.ring.family, AddressFamily::Ipv4);
        if ipv4 != self.bind.is_ipv4() {
            return Err(MoverError::WrongPeer);
        }
        if self.owner != Some((context, local_id)) {
            if self.owner.is_some_and(|(previous, _)| previous != context) {
                self.incoming.record_generation_retirement();
            }
            self.retire_requests();
            self.owner = Some((context, local_id));
        }
        Ok(())
    }
    /// Replace a locally unusable socket, retaining identity but not any
    /// pre-outage session or reply authority. Completions remain drainable
    /// even if the configured local address cannot yet be rebound.
    pub fn reopen_socket(&mut self) -> Result<SocketAddr, MoverError> {
        let owner = self.owner;
        let mut affected = HashMap::new();
        let mut delivered = HashSet::new();
        for work in &self.queued {
            if work.reply_path.is_none() {
                affected.insert(work.metadata.request, work.metadata);
            }
        }
        for work in self.outgoing.values().filter(|work| !work.reply) {
            affected.insert(work.metadata.request, work.metadata);
            // Delivery leaves the request alive only to await its reply.
            // Replacement removes that reply owner and its expiry timer.
            if work.outcome == Some(NetworkOutcome::FinalDelivered) {
                delivered.insert(work.metadata.request);
            }
        }
        for failed in self
            .attempt_owners
            .values()
            .filter_map(|owner| owner.failed)
        {
            affected.entry(failed.request).or_insert(failed);
        }
        let mut completions = std::mem::take(&mut self.retired_completions);
        let completed: HashSet<_> = completions
            .iter()
            .map(|completion| completion.metadata.request)
            .collect();
        completions.extend(
            affected
                .into_values()
                .filter(|metadata| {
                    owner.is_some_and(|(context, _)| metadata.request.context == context)
                        && !completed.contains(&metadata.request)
                })
                .map(|metadata| NetworkCompletion {
                    metadata,
                    outcome: reopen_completion_outcome(delivered.contains(&metadata.request)),
                }),
        );
        self.incoming.record_generation_retirement();
        let retired = self.suspend_network();
        self.owner = owner;
        self.retired_completions = completions;
        retired?;
        match self.start() {
            Err(MoverError::Socket(error))
                if !self.port_pinned
                    && error.operation == SocketOperation::Bind
                    && error.error.kind() == io::ErrorKind::AddrInUse =>
            {
                self.bind.set_port(0);
                self.start()
            }
            result => result,
        }
    }

    pub(crate) fn take_recovery_events(&mut self) -> Vec<MoverEvent> {
        let mut events = self.take_session_events();
        events.extend(
            self.retired_completions
                .drain(..)
                .map(MoverEvent::Completion),
        );
        events
    }
    pub(crate) fn retain_request_work(&self, metadata: NetworkMetadata) -> Option<RequestWork> {
        self.incoming.retain_work(metadata)
    }

    pub(crate) fn request_was_retired(&self, metadata: NetworkMetadata) -> bool {
        self.incoming.is_retired(metadata)
    }

    #[cfg(test)]
    pub(crate) fn retired_request_count(&self) -> usize {
        self.incoming.retired_count()
    }
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.socket
            .as_ref()
            .and_then(|socket| socket.registered.local_addr().ok())
    }
    pub fn active_context(&self) -> Option<GenerationContext> {
        self.owner.map(|(context, _)| context)
    }
    pub(crate) fn observed_local_for_context(&self, now: Duration) -> Option<SocketAddr> {
        self.active_context()?;
        self.peers
            .iter()
            .filter_map(|(&peer, &id)| {
                let session = self.sessions.get(&id)?;
                if !session.is_current(now) || self.stale_request_paths.contains(&(id, peer)) {
                    return None;
                }
                let pointer = session.observed_local()?;
                Some((session.expires_at(), id, pointer))
            })
            // Expiry orders sessions by challenge acceptance, when the
            // observed address was learned. Traffic does not renew it.
            .max_by_key(|(expiry, id, _)| (*expiry, *id))
            .map(|(_, _, pointer)| pointer)
    }
    /// Inspect occupancy without ticking the mover or touching its queues.
    pub(crate) fn outbound_transfers(&self) -> usize {
        self.queued.len() + self.outgoing_active
    }

    pub fn session_slots(&self, now: Duration) -> SessionSlotsSnapshot {
        let mut slots = Vec::with_capacity(self.session_slots_occupied());
        slots.extend(self.handshakes.iter().map(|(&pointer, attempt)| {
            // An attempt is removed from the table before taking its initiator.
            let initiator = attempt.initiator.as_ref().expect("reserved handshake");
            SessionSlot {
                id: initiator.id(),
                pointer,
                age: initiator.age(now),
                state: if attempt.confirm.is_some() {
                    SessionSlotState::Confirm
                } else {
                    SessionSlotState::Hello
                },
            }
        }));
        slots.extend(self.sessions.iter().map(|(&id, session)| {
            let pointer = session.peer();
            let responder = self.responder.get(&pointer);
            SessionSlot {
                id,
                pointer,
                age: session.age(now),
                state: SessionSlotState::Established {
                    preferred: self.peers.get(&pointer) == Some(&id),
                    proven: responder.is_some_and(|r| r.proven == Some(id)),
                    candidate: responder.is_some_and(|r| r.candidate == Some(id)),
                    // A drain mark can still have work pinning the session.
                    draining: session.drain_deadline().is_some(),
                },
            }
        }));
        slots.sort_unstable_by_key(|slot| (slot.pointer, slot.id));
        SessionSlotsSnapshot {
            context: self.active_context(),
            limit: MAX_SESSIONS,
            slots,
        }
    }
    fn session_slots_occupied(&self) -> usize {
        self.handshakes.len() + self.sessions.len()
    }
    fn trace_slot_refusal(&mut self, now: Duration) {
        if self.observations.is_some() && !self.traced_full_slots {
            // Keep at most one pending snapshot even if a standalone mover is
            // not draining observations like the driver does.
            if self.slot_refusal_snapshot.is_none() {
                self.slot_refusal_snapshot = Some(self.session_slots(now));
            }
            self.traced_full_slots = true;
        }
    }
    fn reset_slot_refusal_if_room(&mut self) {
        if self.traced_full_slots && self.session_slots_occupied() < MAX_SESSIONS {
            self.traced_full_slots = false;
        }
    }
    pub fn reassembly_bytes(&self) -> usize {
        self.assembly.reserved_bytes()
    }
    #[cfg(test)]
    pub(crate) fn ingress_slots_for_test(&self) -> (usize, usize) {
        (
            self.assembly.active_messages(),
            self.assembly.completed_messages_for_test(),
        )
    }

    #[cfg(test)]
    pub(crate) fn request_open_for_test(
        &mut self,
        metadata: NetworkMetadata,
        body_bytes: usize,
        now: Duration,
    ) -> Vec<u8> {
        let peer = metadata.recipient.pointer;
        let session = self
            .current_session_id(peer, now)
            .expect("live peer session");
        let open = MessageOpen {
            sender_id: metadata.origin.id,
            recipient_id: metadata.recipient.id,
            forwarded_for: None,
            carrier_id: None,
            body_bytes,
            round: 0,
        };
        self.sessions
            .get_mut(&session)
            .unwrap()
            .control(
                FrameKind::RequestOpen,
                metadata.request.id.0,
                open.encode_reply(None).unwrap(),
                now,
            )
            .unwrap()
            .encode()
            .unwrap()
    }

    #[cfg(test)]
    pub(crate) fn assembly_deadline_for_test(&self, key: &MessageKey) -> Option<Duration> {
        self.assembly.deadline_for_test(key)
    }

    #[cfg(test)]
    pub(crate) async fn peek_datagram_for_test(&self) -> (Vec<u8>, SocketAddr) {
        let mut bytes = vec![0; MAX_DATAGRAM_BYTES + 1];
        let (length, peer) = self
            .socket
            .as_ref()
            .unwrap()
            .registered
            .peek_from(&mut bytes)
            .await
            .unwrap();
        bytes.truncate(length);
        (bytes, peer)
    }
    #[cfg(test)]
    pub(crate) fn fill_queue_byte_budget_for_test(&mut self) {
        assert!(self.queued.is_empty() && self.outgoing.is_empty());
        self.queued_bytes = REASSEMBLY_BYTES;
    }
    pub fn suspend_network(&mut self) -> Result<(), MoverError> {
        self.reserved = None;
        self.socket.take();
        self.owner = None;
        self.retire_requests();
        self.sessions.clear();
        self.peers.clear();
        self.responder.clear();
        self.stale_request_paths.clear();
        self.handshakes.clear();
        self.reset_slot_refusal_if_room();
        // Retire cookies too: a pre-sleep confirm cannot revive an old session.
        self.cookies = CookieJar::generate()?;
        Ok(())
    }
    fn retire_requests(&mut self) {
        if let Some(events) = &mut self.observations {
            events.extend(
                self.queued
                    .iter()
                    .map(|entry| entry.observe("mover_retired", "generation", None)),
            );
            events.extend(
                self.outgoing
                    .iter()
                    .map(|(key, entry)| entry.observe(*key, "mover_retired", "generation")),
            );
        }
        for ((context, peer), _) in self.announced.drain() {
            self.invalidations.push((context, peer));
        }
        self.retired_completions.clear();
        self.queued.clear();
        self.queued_bytes = 0;
        self.reply_grant = None;
        self.durable_ingress = None;
        self.durable_reply_grant = None;
        self.relay_refusals.clear();
        self.outgoing_bytes = 0;
        self.outgoing_active = 0;
        self.outgoing.clear();
        self.session_sent.clear();
        self.incoming.clear();
        self.pending_origins.clear();
        self.rounds.clear();
        self.attempt_owners.clear();
        self.assembly = Reassembler::default();
    }
    pub fn take_session_events(&mut self) -> Vec<MoverEvent> {
        self.invalidations
            .drain(..)
            .map(|(context, peer)| MoverEvent::ValidatedSession {
                context,
                peer,
                session: None,
            })
            .collect()
    }
    fn announce_session(
        &mut self,
        context: GenerationContext,
        peer: Peer,
        session: [u8; 16],
        output: &mut MoverOutput,
    ) {
        if self.announced.insert((context, peer), session) != Some(session) {
            output.events.push(MoverEvent::ValidatedSession {
                context,
                peer,
                session: Some(session),
            });
        }
    }
    fn current_session_id(&self, peer: SocketAddr, now: Duration) -> Option<[u8; 16]> {
        self.select_session(peer, now, |_| true)
    }
    fn select_session(
        &self,
        peer: SocketAddr,
        now: Duration,
        eligible: impl Fn(&Session) -> bool,
    ) -> Option<[u8; 16]> {
        let usable = |id: &[u8; 16]| {
            self.sessions
                .get(id)
                .is_some_and(|s| s.is_current(now) && eligible(s))
        };
        let preferred = self.peers.get(&peer).copied().filter(usable);
        preferred
            .filter(|id| self.has_session_budget(*id))
            .or_else(|| {
                self.responder
                    .get(&peer)
                    .and_then(|r| r.proven)
                    .filter(|id| usable(id) && self.has_session_budget(*id))
            })
            .or(preferred)
    }
    fn confirm_session_use(
        &mut self,
        peer: SocketAddr,
        id: [u8; 16],
        started_transfer: bool,
        now: Duration,
    ) {
        let preferred = self.peers.get(&peer).copied();
        let session = self.sessions.get_mut(&id).expect("authenticated session");
        let mut switch = session.confirm_peer_using() && preferred == Some(id);
        let successor_expiry = session.expires_at();
        if let Some(responder) = self.responder.get_mut(&peer) {
            if responder.candidate == Some(id) {
                // Follow a proven responder replacement, but do not discard
                // an independent initiator key from a crossed handshake.
                if preferred == responder.proven {
                    self.peers.insert(peer, id);
                }
                responder.proven = responder.candidate.take();
                switch = true;
            } else if started_transfer
                && preferred == Some(id)
                && responder.proven != Some(id)
                && responder
                    .proven
                    .and_then(|proven| self.sessions.get(&proven))
                    .is_some_and(|proven| successor_expiry >= proven.expires_at())
            {
                // A peer starting work on our newer chosen key is stronger
                // proof of its selection than an ACK on that key.
                responder.proven = Some(id);
                switch = true;
            }
        }
        if switch {
            self.retire_displaced_sessions(peer, now);
        }
    }
    fn retire_displaced_sessions(&mut self, peer: SocketAddr, now: Duration) {
        let preferred = self.peers.get(&peer).copied();
        let responder = self.responder.get(&peer);
        for session in self.sessions.values_mut() {
            if session.peer() == peer
                && !Self::is_session_anchor(preferred, responder, session.id())
            {
                session.supersede(now);
            }
        }
    }
    fn is_session_anchor(
        preferred: Option<[u8; 16]>,
        responder: Option<&ResponderSessions>,
        id: [u8; 16],
    ) -> bool {
        // Crossed handshakes can leave the peers with different choices.
        // Keep the peer-initiated path until a newer one is proven usable.
        preferred == Some(id)
            || responder.is_some_and(|r| r.proven == Some(id) || r.candidate == Some(id))
    }
    fn install_responder_session(&mut self, session: Session, now: Duration) {
        let peer = session.peer();
        let id = session.id();
        // Confirm alone does not prove receipt of Ready. Keep a usable send
        // key until authenticated traffic proves the candidate is installed.
        let usable = self
            .session_id(peer, now)
            .filter(|id| self.sessions.get(id).is_some_and(Session::peer_is_using));
        self.responder.entry(peer).or_default().candidate = Some(id);
        self.peers.insert(peer, usable.unwrap_or(id));
        self.sessions.insert(id, session);
        self.retire_displaced_sessions(peer, now);
    }
    fn drain_deadline(&self, session: &Session, now: Duration) -> Option<Duration> {
        let deadline = session.drain_deadline()?;
        if deadline > now {
            return Some(deadline);
        }
        let id = session.id();
        if Self::is_session_anchor(
            self.peers.get(&session.peer()).copied(),
            self.responder.get(&session.peer()),
            id,
        ) || self.outgoing.keys().any(|key| key.session == id)
            || self.pending_origins.keys().any(|key| key.session == id)
            || self.incoming.iter().any(|(key, incoming)| {
                (key.session == id || incoming.path.path().session() == id)
                    && (self.assembly.pending(key)
                        || self.assembly.dispatch_pending(key)
                        || self
                            .queued
                            .iter()
                            .any(|work| work.metadata.reverse_path == Some(incoming.path.token())))
            })
        {
            return None;
        }
        Some(deadline)
    }
    fn session_has_work(&self, id: [u8; 16]) -> bool {
        let uses_path = |path: ValidatedPath| path.session() == id;
        let uses_relay =
            |relay: RelayReturn| relay.ingress.session == id || uses_path(relay.upstream);
        self.outgoing.iter().any(|(key, work)| {
            key.session == id
                || work.relay.is_some_and(uses_relay)
                || work.endpoint_paths.iter().copied().any(uses_path)
        }) || self.queued.iter().any(|work| {
            work.reply_path.is_some_and(uses_path)
                || work.reply_ingress.is_some_and(|key| key.session == id)
                || work.relay.is_some_and(uses_relay)
        }) || self
            .incoming
            .iter()
            .any(|(key, incoming)| key.session == id || uses_path(incoming.path.path()))
            || self.pending_origins.keys().any(|key| key.session == id)
    }
    fn evictable_idle_slot(&self) -> Option<[u8; 16]> {
        let draining = self
            .sessions
            .values()
            .filter_map(|session| {
                let id = session.id();
                let deadline = session.drain_deadline()?;
                let peer = session.peer();
                let anchored = Self::is_session_anchor(
                    self.peers.get(&peer).copied(),
                    self.responder.get(&peer),
                    id,
                );
                (!anchored && !self.session_has_work(id)).then_some((deadline, id))
            })
            .min()
            .map(|(_, id)| id);
        draining.or_else(|| {
            self.sessions
                .values()
                .filter(|session| !self.session_has_work(session.id()))
                .min_by_key(|session| (session.activity(), session.id()))
                .map(Session::id)
        })
    }
    fn has_session_budget(&self, id: [u8; 16]) -> bool {
        self.session_active_sends(id) < MAX_SESSION_MESSAGES
    }
    fn can_promote(&self, id: [u8; 16]) -> bool {
        self.outgoing_active < MAX_SESSION_MESSAGES && self.has_session_budget(id)
    }

    fn send_bytes_used(&self) -> usize {
        self.queued_bytes
            + self.outgoing_bytes
            + self.relay_refusals.len() * Response::EMPTY_REFUSAL_BYTES
            + self.reply_grant.as_ref().map_or(0, |grant| grant.remaining)
            + self
                .durable_reply_grant
                .as_ref()
                .map_or(0, |grant| grant.remaining)
    }

    fn reply_grant(&self, ingress: MessageKey) -> Option<&ReplyGrant> {
        self.reply_grant
            .iter()
            .chain(self.durable_reply_grant.iter())
            .find(|grant| grant.ingress == ingress)
    }

    fn reply_grant_mut(&mut self, ingress: MessageKey) -> Option<&mut ReplyGrant> {
        self.reply_grant
            .iter_mut()
            .chain(self.durable_reply_grant.iter_mut())
            .find(|grant| grant.ingress == ingress)
    }

    fn reply_credit(&self, ingress: MessageKey) -> usize {
        self.reply_grant(ingress).map_or(0, |grant| grant.remaining)
            + usize::from(self.relay_refusals.contains(&ingress)) * Response::EMPTY_REFUSAL_BYTES
    }

    pub(crate) fn completed_request(&self) -> Option<(NetworkMetadata, &[u8])> {
        let (key, bytes) = self.assembly.completed_head()?;
        (!key.reply).then(|| {
            (
                self.incoming.get(&key).expect("charged ingress").metadata,
                bytes,
            )
        })
    }

    /// Only the charged FIFO head is considered, never a later GET.
    pub(crate) fn completed_get(&self) -> Option<(NetworkMetadata, &[u8])> {
        self.completed_request()
            .filter(|(_, bytes)| matches!(decode_verb(bytes), Ok(Verb::Get { .. })))
    }

    pub(crate) fn dispatch_ingress(
        &mut self,
        request_bound: usize,
        now: Duration,
    ) -> Result<Option<MoverOutput>, MoverError> {
        let Some((key, bytes)) = self.assembly.completed_head() else {
            return Ok(None);
        };
        let incoming = self.incoming.get(&key).ok_or(MoverError::UnknownRequest)?;
        let reservation = if key.reply {
            incoming.reply_to.and_then(|owner| {
                self.outgoing.get(&owner.request).and_then(|work| {
                    let relay = work.relay?;
                    Some((
                        relay.ingress,
                        if owner.from_carrier {
                            Response::EMPTY_REFUSAL_BYTES
                        } else {
                            bytes.len().max(Response::EMPTY_REFUSAL_BYTES)
                        },
                    ))
                })
            })
        } else {
            Some((key, request_bound))
        };
        if let Some((ingress, bound)) = reservation {
            debug_assert!(self.reply_grant.is_none());
            let extra = bound.saturating_sub(self.reply_credit(ingress));
            if extra > REASSEMBLY_BYTES.saturating_sub(self.send_bytes_used()) {
                return Ok(None);
            }
            self.reply_grant = Some(ReplyGrant {
                ingress,
                remaining: extra,
            });
        }
        let (key, bytes) = self.assembly.take_completed().expect("peeked ingress");
        let mut output = MoverOutput::default();
        if let Err(error) = self.dispatch_completed(key, bytes, now, &mut output) {
            self.finish_ingress_dispatch();
            return Err(error);
        }
        Ok(Some(output))
    }

    pub(crate) fn finish_ingress_dispatch(&mut self) {
        self.reply_grant = None;
    }

    /// An already dispatched input can lend its work to the one pending
    /// store transition. Park its charge, without renewing its receive
    /// deadline or emitting an acceptance, while a FIFO-head GET is served.
    pub(crate) fn hold_ingress_for_durable(
        &mut self,
        metadata: NetworkMetadata,
    ) -> Result<(), MoverError> {
        let reverse = metadata.reverse_path.ok_or(MoverError::Unvalidated)?;
        let (key, incoming) = self
            .incoming
            .resolve(reverse)
            .filter(|(_, incoming)| incoming.metadata == metadata && incoming.body_delivered)
            .ok_or(MoverError::UnknownRequest)?;
        if self.durable_ingress.is_some() {
            return Err(MoverError::Conflict);
        }
        let key = *key;
        if !key.reply {
            self.assembly.retain_request(
                key,
                incoming
                    .opened_at
                    .saturating_add(Duration::from_secs(REQUEST_LIFETIME_SECS)),
            );
        }
        self.durable_ingress = Some(key);
        self.durable_reply_grant = self.reply_grant.take();
        Ok(())
    }

    /// Run only after draining the receipt's ordered effects. Those effects
    /// may have already transferred the charge to an encoded queued reply.
    pub(crate) fn finish_durable_ingress(
        &mut self,
        metadata: NetworkMetadata,
        now: Duration,
    ) -> Result<MoverOutput, MoverError> {
        let key = self
            .durable_ingress
            .filter(|key| {
                self.incoming
                    .get(key)
                    .is_some_and(|incoming| incoming.metadata == metadata)
            })
            .ok_or(MoverError::UnknownRequest)?;
        self.durable_ingress = None;
        self.durable_reply_grant = None;
        if self
            .incoming
            .get(&key)
            .is_some_and(|incoming| !incoming.forward)
            && !self
                .queued
                .iter()
                .any(|send| send.reply_ingress == Some(key))
        {
            self.assembly.release_request(key);
        }
        self.finish_request(metadata, true, now)
    }
    fn session_active_sends(&self, id: [u8; 16]) -> usize {
        self.session_sent.get(&id).copied().unwrap_or(0)
    }
    fn session_id(&self, peer: SocketAddr, now: Duration) -> Option<[u8; 16]> {
        self.current_session_id(peer, now)
            .filter(|id| self.has_session_budget(*id))
    }
    fn try_ensure_handshake(
        &mut self,
        peer: SocketAddr,
        now: Duration,
    ) -> Result<bool, MoverError> {
        self.try_ensure_send_route(peer, None, now)
    }
    fn try_ensure_send_route(
        &mut self,
        peer: SocketAddr,
        queued: Option<&Queued>,
        now: Duration,
    ) -> Result<bool, MoverError> {
        self.reclaim_sessions(now);
        let has_route = match queued {
            Some(work) => self.queued_key(work, now).is_some_and(|key| {
                // Local admission needs a route, even when promotion must
                // wait. Automatic redials still need room on the session.
                (work.open.forwarded_for.is_none() && work.retry_born.is_none())
                    || self.has_session_budget(key.session)
            }),
            None => self.session_id(peer, now).is_some(),
        };
        if has_route || self.handshakes.contains_key(&peer) {
            return Ok(true);
        }
        let reclaim = if self.session_slots_occupied() >= MAX_SESSIONS {
            let Some(id) = self.evictable_idle_slot() else {
                self.trace_slot_refusal(now);
                return Ok(false);
            };
            Some(id)
        } else {
            None
        };
        let initiator = Initiator::begin(peer, now)?;
        if let Some(id) = reclaim {
            self.retire_session(id, now);
        }
        self.reset_slot_refusal_if_room();
        self.handshakes.insert(
            peer,
            HandshakeAttempt {
                initiator: Some(initiator),
                last: None,
                attempts: 0,
                confirm: None,
            },
        );
        Ok(true)
    }
    pub fn queue(&mut self, envelope: NetworkEnvelope, now: Duration) -> Result<(), MoverError> {
        match self.queue_effect(envelope, now, Producer::MoverApi)? {
            QueueAdmission::Queued => Ok(()),
            QueueAdmission::AtCapacity(_) => Err(MoverError::Limit),
            QueueAdmission::Reused(admission) => match admission.outcome {
                AdmissionOutcome::Duplicate => Ok(()),
                AdmissionOutcome::Conflict => Err(MoverError::Conflict),
            },
        }
    }
    pub(crate) fn queue_effect(
        &mut self,
        envelope: NetworkEnvelope,
        now: Duration,
        producer: Producer,
    ) -> Result<QueueAdmission, MoverError> {
        self.queue_relay_effect(envelope, now, producer, None)
    }

    pub(crate) fn queue_relay_effect(
        &mut self,
        envelope: NetworkEnvelope,
        now: Duration,
        producer: Producer,
        predecessor: Option<ReversePathToken>,
    ) -> Result<QueueAdmission, MoverError> {
        self.queue_owned_effect(envelope, now, producer, predecessor, None)
    }

    pub(crate) fn queue_owned_effect(
        &mut self,
        envelope: NetworkEnvelope,
        now: Duration,
        producer: Producer,
        predecessor: Option<ReversePathToken>,
        final_peer: Option<Peer>,
    ) -> Result<QueueAdmission, MoverError> {
        self.queue_transfer(envelope, now, producer, predecessor, final_peer, false)
    }

    fn queue_transfer(
        &mut self,
        envelope: NetworkEnvelope,
        now: Duration,
        producer: Producer,
        predecessor: Option<ReversePathToken>,
        final_peer: Option<Peer>,
        scope_refusal: bool,
    ) -> Result<QueueAdmission, MoverError> {
        if self.socket.is_none() {
            return Err(MoverError::Offline);
        }
        let (context, local) = self.owner.ok_or(MoverError::Unvalidated)?;
        if envelope.metadata.request.context != context {
            return Err(MoverError::Expired);
        }
        let verb = decode_verb(envelope.body.as_slice()).ok();
        let (reply, verb_name, served) = if let Some(verb) = &verb {
            (false, request_verb(verb), Vec::new())
        } else {
            let response = Response::decode(envelope.body.as_slice())?;
            let served = if self.served.is_some() {
                served_boxes(&response)
            } else {
                Vec::new()
            };
            (true, reply_verb(&response), served)
        };
        let mut metadata = envelope.metadata;
        let mut track_owner = false;
        if !reply && metadata.origin.id == local {
            if let Some(Verb::Forward { to, message, .. }) = &verb {
                let recipient = if let Some(owner) = self.attempt_owners.get(&metadata.request) {
                    owner.metadata.recipient
                } else if let (Some(peer), Verb::Deposit { .. }) = (final_peer, message.as_ref()) {
                    // The core owns the exact checked target for this fresh
                    // token. Admission below installs the ordinary owner.
                    track_owner = true;
                    peer
                } else {
                    return Err(MoverError::UnknownRequest);
                };
                if recipient.pointer != *to {
                    return Err(MoverError::WrongPeer);
                }
                metadata = NetworkMetadata {
                    recipient,
                    path: NetworkPath::Carried {
                        carrier: metadata.recipient,
                    },
                    ..metadata
                };
            } else {
                track_owner = true;
            }
        }
        let get_shelf = (metadata.origin.id == local)
            .then(|| verb.as_ref().and_then(local_get_shelf))
            .flatten();
        let previous = self.attempt_owners.get(&metadata.request);
        let reach = verb.as_ref().and_then(|verb| match verb {
            Verb::Forward { message, .. } => ReachKind::of(message),
            _ => ReachKind::of(verb),
        });
        let redial =
            track_owner && previous.is_some_and(|owner| owner.allows_redial(metadata, reach));
        if track_owner
            && previous.is_some_and(|owner| {
                owner.reach.is_some() && !owner.owns_route(metadata) && !redial
            })
        {
            return Err(MoverError::WrongPeer);
        }
        if redial
            && previous
                .and_then(|owner| owner.recovery_born.or(owner.get_born()))
                .is_some_and(|born| request_expired(born, now))
        {
            return Ok(QueueAdmission::AtCapacity(
                abandoned_send(metadata, reply).map(Box::new),
            ));
        }
        let ingress = if reply || metadata.origin.id != local {
            let reverse = metadata.reverse_path.ok_or(MoverError::Unvalidated)?;
            Some(
                self.incoming
                    .resolve(reverse)
                    .filter(|(_, incoming)| incoming.metadata.request == metadata.request)
                    .ok_or(MoverError::UnknownRequest)?,
            )
        } else {
            None
        };
        let (round, next_round) = if let Some((key, _)) = ingress {
            (key.round, None)
        } else {
            let round = self
                .rounds
                .get(&metadata.request)
                .map(|(round, _)| *round)
                .unwrap_or(0);
            (
                round,
                Some(round.checked_add(1).ok_or(MoverError::Exhausted)?),
            )
        };
        let mut result_proof = None;
        let mut relay = None;
        let mut result_sender = local;
        let mut relay_ingress = None;
        let mut close_ingress = None;
        let (forwarded_for, reply_path) = if reply {
            let (ingress, incoming) = ingress
                .filter(|(key, _)| !key.reply)
                .ok_or(MoverError::UnknownRequest)?;
            let route = if incoming.path.carrier().is_none() {
                incoming.path.path()
            } else if let Some(route) = self
                .sessions
                .get(&ingress.session)
                .and_then(|session| session.path(now).ok())
            {
                route
            } else {
                return Ok(QueueAdmission::AtCapacity(None));
            };
            if incoming.forward {
                close_ingress = Some(*ingress);
                // A scope refusal is this helper's own verdict, even if a
                // buffered target result happens to have identical bytes.
                if !scope_refusal
                    && let Some((peer, proof)) = self.relay_result(
                        metadata.request,
                        incoming.path.token(),
                        hash_carried_result(envelope.body.as_slice()),
                    )
                {
                    result_sender = peer.id;
                    result_proof = Some(proof);
                }
            } else if incoming.path.carrier().is_some() {
                let endpoint = self
                    .sessions
                    .get(&incoming.path.path().session())
                    .ok_or(MoverError::Expired)?;
                result_proof = Some(endpoint.seal_result(
                    ResultContext {
                        origin: incoming.metadata.origin.id,
                        final_peer: local,
                        token: ingress.token,
                        round: ingress.round,
                        body_digest: hash_carried_result(envelope.body.as_slice()),
                    },
                    now,
                )?);
            }
            // Replies use the validated origin path, never an effect-supplied
            // reverse pointer. Keep the original ask's local correlation.
            metadata.origin = Peer {
                id: local,
                pointer: self.bind,
            };
            metadata.recipient = incoming
                .path
                .carrier()
                .unwrap_or_else(|| incoming.path.origin());
            metadata.path = NetworkPath::Direct;
            (None, Some(route))
        } else if metadata.origin.id != local {
            let (ingress, inbound) = ingress
                .filter(|(key, _)| !key.reply)
                .ok_or(MoverError::Unvalidated)?;
            if inbound.path.origin() != metadata.origin {
                return Err(MoverError::WrongPeer);
            }
            if inbound.relay_closed {
                return Ok(QueueAdmission::AtCapacity(
                    abandoned_send(metadata, false).map(Box::new),
                ));
            }
            let target = final_peer.unwrap_or(metadata.recipient);
            let shelf = verb.as_ref().and_then(local_get_shelf);
            let birth = self.relay_birth(*ingress, inbound, target, shelf, now);
            relay_ingress = Some(*ingress);
            relay = Some(RelayReturn {
                ingress: *ingress,
                upstream: self
                    .sessions
                    .get(&ingress.session)
                    .ok_or(MoverError::Expired)?
                    .path(now)?,
                final_peer: target,
                birth,
                signal: verb.as_ref().is_some_and(is_relay_signal),
            });
            // forwarded_for comes from the validated observed inbound path.
            (Some(inbound.path.origin().pointer), None)
        } else {
            (None, None)
        };
        let target = if reply || forwarded_for.is_some() {
            metadata.recipient.pointer
        } else {
            match metadata.path {
                NetworkPath::Direct => metadata.recipient.pointer,
                NetworkPath::Carried { carrier } => carrier.pointer,
            }
        };
        if target.is_ipv4() != self.bind.is_ipv4() {
            return Err(MoverError::WrongPeer);
        }
        let body_len = envelope.body.len();
        if body_len == 0 || body_len > REASSEMBLY_BYTES {
            return Err(MoverError::Limit);
        }
        let candidate = Queued {
            // A forwarded result is not DATA served from our holdings.
            served: if close_ingress.is_none() {
                served
            } else {
                Vec::new()
            },
            metadata,
            body: envelope.body,
            wire: PendingKey {
                target,
                token: metadata.request.id.0,
                reply,
                round,
            },
            reply_path,
            reply_ingress: reply.then(|| *ingress.expect("validated reply ingress").0),
            priority_delayed: false,
            result_proof,
            relay,
            open: MessageOpen {
                sender_id: if reply {
                    result_sender
                } else {
                    metadata.origin.id
                },
                recipient_id: match metadata.path {
                    NetworkPath::Carried { carrier } if !reply && forwarded_for.is_none() => {
                        carrier.id
                    }
                    _ => metadata.recipient.id,
                },
                forwarded_for,
                carrier_id: forwarded_for.map(|_| local),
                body_bytes: body_len,
                round,
            },
            origin: EnqueueOrigin {
                producer,
                verb: verb_name,
                initial_request: track_owner,
            },
            get_shelf,
            retry_born: None,
        };
        // Effects can be drained before mover maintenance for this turn. An
        // expired continuation must not reserve a route or refresh tracking.
        if self.queued_lifetime_expired(&candidate, now) {
            return Ok(QueueAdmission::AtCapacity(
                abandoned_send(metadata, reply).map(Box::new),
            ));
        }
        let replaced = predecessor.and_then(|previous| {
            (forwarded_for.is_some()
                && matches!(
                    &verb,
                    Some(Verb::Get {
                        recognition: airgraph_wire::recognition::Recognition::Bloom { .. },
                        ..
                    })
                ))
            .then(|| self.relay_slot(&candidate, previous))
            .flatten()
        });
        let (released_bytes, released_slots, same_route) =
            self.relay_slot_credit(replaced, target, now);
        let occupied = self.outbound_transfers() - released_slots;
        let credit = candidate
            .reply_ingress
            .map_or(0, |key| self.reply_credit(key))
            .min(body_len);
        let bytes = self
            .send_bytes_used()
            .checked_sub(released_bytes)
            .and_then(|n| n.checked_add(body_len - credit))
            .ok_or(MoverError::InvalidState)?;
        let queue_full = bytes > REASSEMBLY_BYTES || occupied >= MAX_SESSION_MESSAGES;
        if let Some(admission) = self.queued_collision(&candidate, now, queue_full) {
            if let Some(events) = &mut self.observations {
                let reason = match admission.outcome {
                    AdmissionOutcome::Duplicate => "duplicate",
                    AdmissionOutcome::Conflict => "conflict",
                };
                events.push(candidate.observe("mover_reused", reason, None));
            }
            return Ok(QueueAdmission::Reused(admission));
        }
        if let Some(relay) = relay
            && self.relay_successor(relay.ingress).is_some()
        {
            // Distinct work may replace only through the authorized
            // predecessor cut. This exact ingress already owns a successor.
            return Err(MoverError::Conflict);
        }
        // Validate first, then admit all resources before changing request state.
        let tracking_limit = MAX_SESSION_MESSAGES * MAX_SESSIONS;
        let limit = if track_owner
            && self.attempt_owners.len() >= tracking_limit
            && !self.attempt_owners.contains_key(&metadata.request)
        {
            Some(("attempt_owners", self.attempt_owners.len(), tracking_limit))
        } else if next_round.is_some()
            && self.rounds.len() >= tracking_limit
            && !self.rounds.contains_key(&metadata.request)
        {
            Some(("rounds", self.rounds.len(), tracking_limit))
        } else if bytes > REASSEMBLY_BYTES {
            Some(("queue_bytes", self.send_bytes_used(), REASSEMBLY_BYTES))
        } else if forwarded_for.is_some() && occupied >= MAX_SESSION_MESSAGES && released_slots == 0
        {
            // Carrying for a remote origin is still subject to the helper's
            // count budget. Local work waits for the active transfer window.
            Some(("queue_count", occupied, MAX_SESSION_MESSAGES))
        } else if candidate.reply_path.is_some() {
            self.reclaim_sessions(now);
            if self.queued_key(&candidate, now).is_none() {
                Some(("reply_session_unavailable", 0, 1))
            } else {
                None
            }
        } else if !same_route && !self.try_ensure_send_route(target, Some(&candidate), now)? {
            Some(("session_slots", self.session_slots_occupied(), MAX_SESSIONS))
        } else {
            None
        };
        if let Some((reason, occupied, bound)) = limit {
            if let Some(events) = &mut self.observations {
                events.push(
                    candidate
                        .observe(
                            "mover_refused",
                            reason,
                            reply_path.map(|path| path.session()),
                        )
                        .occupancy(occupied, bound),
                );
            }
            // Report the same route as a queued transfer would, even when it
            // cannot be admitted. Core correlates the attempted hop by path.
            return Ok(QueueAdmission::AtCapacity(
                abandoned_send(metadata, reply).map(Box::new),
            ));
        }
        // The new round owns an admitted slot now. This is not a delivery or
        // a failure of the replaced work; retain the inbound replay records.
        if let Some(slot) = replaced {
            let old = match slot {
                RelaySlot::Queued(index) => self.queued[index].relay,
                RelaySlot::Outgoing(key) => self.outgoing[&key].relay,
            };
            self.retire_relay_slot(slot);
            if let Some(old) = old {
                self.close_relay_ingress(old.ingress);
            }
        }
        let owns_ingress_slot = candidate.reply_ingress.is_some_and(|key| {
            self.reply_grant(key).is_some() || self.relay_refusals.contains(&key)
        });
        if let Some(key) = close_ingress {
            self.close_relay_ingress(key);
        }
        if let Some(key) = candidate.reply_ingress {
            if let Some(grant) = self.reply_grant_mut(key) {
                grant.remaining = grant.remaining.saturating_sub(body_len);
            }
            if owns_ingress_slot {
                self.assembly.retain_for_queued_reply(key);
            }
        }
        if let (Some(key), Some(relay)) = (relay_ingress, relay) {
            if let Some(grant) = self.reply_grant_mut(key) {
                let refusal = Response::EMPTY_REFUSAL_BYTES;
                debug_assert!(grant.remaining >= refusal);
                grant.remaining -= refusal;
                self.relay_refusals.insert(key);
            }
            let inbound = self.incoming.get_mut(&key).expect("admitted relay ingress");
            inbound.relay_birth = Some(relay.birth);
            if inbound.forward {
                self.assembly.retain_request(
                    key,
                    relay
                        .birth
                        .at
                        .saturating_add(Duration::from_secs(REQUEST_LIFETIME_SECS)),
                );
            }
        }
        if track_owner {
            let previous = self.attempt_owners.get(&metadata.request);
            let recovery_born = previous
                .filter(|owner| redial || owner.owns_route(metadata))
                .and_then(|owner| owner.recovery_born);
            let get = get_shelf.map(|shelf| {
                previous
                    .filter(|owner| redial || owner.owns_get(metadata, shelf))
                    .and_then(|owner| owner.get)
                    .unwrap_or(GetLifetime { shelf, born: None })
            });
            self.attempt_owners.insert(
                metadata.request,
                AttemptOwner {
                    metadata,
                    last: now,
                    get,
                    reach,
                    failed: None,
                    recovery_born,
                },
            );
        } else if !reply
            && let Some(owner) = self.attempt_owners.get_mut(&metadata.request)
            && owner.owns_route(metadata)
            // A shared directory flight can finish one carrier group while
            // another still needs to re-resolve within the original cutoff.
            && !matches!(owner.reach, Some(ReachKind::FindNode(_)))
        {
            owner.failed = None;
        }
        if let Some(next) = next_round {
            self.rounds.insert(metadata.request, (next, now));
        }
        self.queued_bytes += body_len;
        if self.observations.is_some() {
            let session = self.queued_key(&candidate, now).map(|key| key.session);
            let reason = match session {
                Some(_) if reply && self.outgoing_active >= MAX_SESSION_MESSAGES => {
                    "aggregate_budget"
                }
                Some(id) if self.can_promote(id) => "session_available",
                Some(_) => "session_budget",
                None => "handshake_pending",
            };
            let linked_session = session
                .filter(|id| candidate.reply_path.is_some() || self.has_session_budget(*id))
                .or_else(|| {
                    self.handshakes.get(&target).and_then(|attempt| {
                        attempt
                            .confirm
                            .as_ref()
                            .map(|frame| frame.session)
                            .or_else(|| {
                                attempt
                                    .initiator
                                    .as_ref()
                                    .map(|initiator| initiator.hello().session)
                            })
                    })
                });
            if let Some(events) = &mut self.observations {
                let fact = candidate.observe("mover_queued", reason, linked_session);
                events.push(if matches!(reason, "session_budget" | "aggregate_budget") {
                    fact.occupancy(MAX_SESSION_MESSAGES, MAX_SESSION_MESSAGES)
                } else {
                    fact
                });
            }
        }
        if reply {
            let after_replies = self
                .queued
                .iter()
                .take_while(|work| work.wire.reply)
                .count();
            self.queued.insert(after_replies, candidate);
        } else {
            self.queued.push_back(candidate);
        }
        Ok(QueueAdmission::Queued)
    }

    fn relay_result(
        &self,
        request: RequestToken,
        reverse: ReversePathToken,
        digest: Digest,
    ) -> Option<(Peer, CarriedResultProof)> {
        self.incoming.values().find_map(|incoming| {
            let owner = self.outgoing.get(&incoming.reply_to?.request)?;
            let relay = owner.relay?;
            (owner.metadata.request == request
                && owner.metadata.reverse_path == Some(reverse)
                && incoming.result_digest == Some(digest))
            .then_some((relay.final_peer, incoming.result_proof?))
        })
    }

    fn relay_birth(
        &self,
        key: MessageKey,
        inbound: &Incoming,
        final_peer: Peer,
        shelf: Option<Placement>,
        now: Duration,
    ) -> RelayBirth {
        if let Some(birth) = inbound.relay_birth {
            return birth;
        }
        let previous = shelf.and_then(|shelf| {
            self.incoming
                .iter()
                .filter_map(|(earlier, incoming)| {
                    let birth = incoming.relay_birth?;
                    (!earlier.reply
                        && earlier.session == key.session
                        && earlier.token == key.token
                        && earlier.round < key.round
                        && incoming.metadata.request == inbound.metadata.request
                        && incoming.metadata.origin == inbound.metadata.origin
                        && incoming.metadata.path == inbound.metadata.path
                        && birth.shelf == Some(shelf)
                        && birth.final_peer == final_peer)
                        .then_some(birth)
                })
                .min_by_key(|birth| birth.at)
        });
        previous.unwrap_or(RelayBirth {
            at: inbound.opened_at.min(now),
            shelf,
            final_peer,
        })
    }

    pub(crate) fn authenticated_forward_round(
        &self,
        metadata: NetworkMetadata,
    ) -> Option<ForwardRound> {
        let (key, incoming) = self.incoming.resolve(metadata.reverse_path?)?;
        (!key.reply && incoming.body_delivered && incoming.metadata == metadata).then_some(
            ForwardRound {
                number: key.round,
                session: if incoming.forward {
                    key.session
                } else {
                    incoming.path.path().session()
                },
            },
        )
    }

    fn relay_slot(&self, next: &Queued, reverse: ReversePathToken) -> Option<RelaySlot> {
        let prior = |metadata: NetworkMetadata, open: &MessageOpen, reply: bool| {
            !reply
                && open.forwarded_for.is_some()
                && metadata.request == next.metadata.request
                && metadata.origin == next.metadata.origin
                && metadata.path == next.metadata.path
                && metadata.reverse_path == Some(reverse)
                && next.metadata.reverse_path != Some(reverse)
                && open.round < next.wire.round
        };
        if let Some(index) = self
            .queued
            .iter()
            .position(|queued| prior(queued.metadata, &queued.open, queued.wire.reply))
        {
            return Some(RelaySlot::Queued(index));
        }
        self.outgoing.iter().find_map(|(key, outgoing)| {
            prior(outgoing.metadata, &outgoing.open, outgoing.reply)
                .then_some(RelaySlot::Outgoing(*key))
        })
    }

    fn relay_successor(&self, ingress: MessageKey) -> Option<RelaySlot> {
        if let Some(index) = self
            .queued
            .iter()
            .position(|queued| queued.relay.is_some_and(|relay| relay.ingress == ingress))
        {
            return Some(RelaySlot::Queued(index));
        }
        self.outgoing.iter().find_map(|(key, outgoing)| {
            outgoing
                .relay
                .is_some_and(|relay| relay.ingress == ingress)
                .then_some(RelaySlot::Outgoing(*key))
        })
    }

    fn close_relay_ingress(&mut self, key: MessageKey) {
        self.retire_durable_grant(key);
        self.relay_refusals.remove(&key);
        self.assembly.release_request(key);
        if let Some(successor) = self.relay_successor(key) {
            self.retire_relay_slot(successor);
        }
        if let Some(incoming) = self.incoming.get_mut(&key) {
            incoming.relay_closed = true;
        }
    }

    pub(crate) fn names_live_session(&self, session: [u8; 16], now: Duration) -> bool {
        self.sessions
            .get(&session)
            .is_some_and(|session| session.is_current(now))
    }

    pub(crate) fn relay_ingress_present(&self, metadata: NetworkMetadata) -> bool {
        metadata
            .reverse_path
            .and_then(|reverse| self.incoming.resolve(reverse))
            .is_some_and(|(_, incoming)| {
                !incoming.relay_closed && incoming.metadata.request == metadata.request
            })
    }

    pub(crate) fn closed_result_dispatch(&self, metadata: NetworkMetadata) -> bool {
        let Some((_, incoming)) = metadata
            .reverse_path
            .and_then(|reverse| self.incoming.resolve(reverse))
        else {
            return false;
        };
        #[cfg(test)]
        self.dispatch_inspections
            .set(self.dispatch_inspections.get() + 1);
        incoming.metadata == metadata
            && incoming.result_proof.is_some()
            && incoming
                .reply_to
                .is_some_and(|owner| !self.outgoing.contains_key(&owner.request))
    }

    pub(crate) fn owns_prepared_datagram(&self, datagram: &Datagram) -> bool {
        let Ok(frame) = decode_frame(&datagram.bytes) else {
            return true;
        };
        let (reply, round) = match frame.kind {
            FrameKind::RequestOpen => (
                false,
                MessageOpen::decode(&frame.payload)
                    .ok()
                    .map(|open| open.round),
            ),
            FrameKind::ReplyOpen => (
                true,
                MessageOpen::decode_reply(&frame.payload)
                    .ok()
                    .map(|(open, _)| open.round),
            ),
            FrameKind::RequestPart => (false, part_round(&frame).ok()),
            FrameKind::ReplyPart => (true, part_round(&frame).ok()),
            _ => return true,
        };
        round.is_some_and(|round| {
            self.outgoing
                .get(&MessageKey {
                    session: frame.session,
                    token: frame.token,
                    reply,
                    round,
                })
                .is_some_and(|outgoing| outgoing.target == datagram.to && outgoing.send.is_some())
        })
    }

    pub(crate) fn retire_scope_ingress(&mut self, metadata: NetworkMetadata) {
        let key = metadata
            .reverse_path
            .and_then(|reverse| self.incoming.resolve(reverse))
            .filter(|(key, incoming)| !key.reply && incoming.metadata.request == metadata.request)
            .map(|(key, _)| *key);
        if let Some(key) = key {
            self.assembly.cancel_request(key);
            self.remove_ingress(key);
        }
    }

    pub(crate) fn queue_scope_refusal(
        &mut self,
        reply: NetworkEnvelope,
        now: Duration,
    ) -> Result<(), MoverError> {
        let metadata = reply.metadata;
        if !self.relay_ingress_present(metadata) {
            return Ok(());
        }
        // Normal reply admission spends the retained refusal credit and
        // closes the exact downstream relay without dropping the reply path.
        match self.queue_transfer(reply, now, Producer::MoverApi, None, None, true)? {
            QueueAdmission::Queued => Ok(()),
            QueueAdmission::Reused(fact) if fact.outcome == AdmissionOutcome::Duplicate => Ok(()),
            QueueAdmission::Reused(_) => Err(MoverError::Conflict),
            QueueAdmission::AtCapacity(_) if !self.relay_ingress_present(metadata) => Ok(()),
            QueueAdmission::AtCapacity(_) => Err(MoverError::Limit),
        }
    }

    fn relay_slot_credit(
        &self,
        slot: Option<RelaySlot>,
        target: SocketAddr,
        now: Duration,
    ) -> (usize, usize, bool) {
        match slot {
            Some(RelaySlot::Queued(index)) => (self.queued[index].body.len(), 1, false),
            Some(RelaySlot::Outgoing(key)) if self.outgoing[&key].send.is_some() => (
                self.outgoing[&key].open.body_bytes,
                1,
                self.current_session_id(target, now) == Some(key.session),
            ),
            _ => (0, 0, false),
        }
    }

    fn retire_relay_slot(&mut self, slot: RelaySlot) {
        match slot {
            RelaySlot::Queued(index) => {
                let old = self.queued.remove(index).expect("matching old relay slot");
                self.queued_bytes -= old.body.len();
            }
            RelaySlot::Outgoing(key) => {
                self.remove_outgoing(key);
            }
        }
    }

    fn validated_reply_key(&self, queued: &Queued, now: Duration) -> Option<MessageKey> {
        let (ingress, incoming) = self.incoming.resolve(queued.metadata.reverse_path?)?;
        if Some(*ingress) != queued.reply_ingress || !self.is_live_path(incoming.path.path(), now) {
            return None;
        }
        let path = queued.reply_path?;
        let target = queued.wire.target;
        let session = self.sessions.get(&path.session())?;
        if path.peer() != target
            || session.peer() != target
            || !path.is_current(now)
            || !session.is_current(now)
        {
            return None;
        }
        Some(queued.wire.resolve(path.session()))
    }

    fn is_live_path(&self, path: ValidatedPath, now: Duration) -> bool {
        self.sessions
            .get(&path.session())
            .and_then(|session| session.path(now).ok())
            == Some(path)
    }

    fn queued_key(&self, queued: &Queued, now: Duration) -> Option<MessageKey> {
        if queued.reply_path.is_some() {
            return self.validated_reply_key(queued, now);
        }
        let target = queued.wire.target;
        self.select_session(target, now, |session| {
            !queued.origin.initial_request
                || (!self.stale_request_paths.contains(&(session.id(), target))
                    && (queued.retry_born.is_none() || session.peer_is_using()))
        })
        .map(|id| queued.wire.resolve(id))
    }

    fn queued_collision(
        &self,
        candidate: &Queued,
        now: Duration,
        queue_full: bool,
    ) -> Option<Box<TransferAdmission>> {
        let key = self.queued_key(candidate, now);
        // An unpublished address route remains pending for enqueue diagnostics
        // and reports an active collision at promotion. Publication controls
        // comparison timing only: the key always comes from the reply capability.
        // Under capacity pressure compare now so a live owner is never refused.
        let resolved_at_enqueue = candidate.reply_path.is_none()
            || self
                .current_session_id(candidate.wire.target, now)
                .is_some();
        if let Some(key) = key
            && (resolved_at_enqueue || queue_full || !self.has_session_budget(key.session))
            && let Some(active) = self.outgoing.get(&key)
        {
            return Some(active.collision(key, candidate));
        }
        self.queued
            .iter()
            .find(|pending| match (key, self.queued_key(pending, now)) {
                (None, None) => {
                    candidate.reply_path.is_none()
                        && pending.reply_path.is_none()
                        && pending.wire == candidate.wire
                }
                (key, pending_key) => key == pending_key,
            })
            .map(|pending| {
                candidate.collision(
                    pending.enqueuer(),
                    key.filter(|_| resolved_at_enqueue),
                    pending.body.as_slice() == candidate.body.as_slice(),
                )
            })
    }
    /// Raw IO only; ingestion samples the clocks after the await in the driver.
    pub async fn receive_datagram(&self) -> Result<(Vec<u8>, SocketAddr), MoverError> {
        let socket = self.socket.as_ref().ok_or(MoverError::Offline)?;
        // A +1 byte buffer detects a too-large UDP datagram instead of accepting
        // a valid prefix of a truncated oversized packet.
        let mut bytes = vec![0; MAX_DATAGRAM_BYTES + 1];
        let (length, observed) = socket
            .registered
            .recv_from(&mut bytes)
            .await
            .map_err(|error| socket_failure(SocketOperation::Receive, error))?;
        if length > MAX_DATAGRAM_BYTES {
            return Err(MoverError::Limit);
        }
        bytes.truncate(length);
        Ok((bytes, observed))
    }
    pub(crate) fn poll_datagram(
        &self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<DatagramRead, MoverError>> {
        let Some(socket) = self.socket.as_ref() else {
            return Poll::Pending;
        };
        let mut bytes = [0; MAX_DATAGRAM_BYTES + 1];
        let mut buffer = ReadBuf::new(&mut bytes);
        match socket.registered.poll_recv_from(cx, &mut buffer) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => match DatagramRead::from_error(error) {
                Ok(Some(received)) => Poll::Ready(Ok(received)),
                Ok(None) => Poll::Pending,
                Err(error) => Poll::Ready(Err(error)),
            },
            Poll::Ready(Ok(observed)) => {
                let filled = buffer.filled();
                if filled.len() > MAX_DATAGRAM_BYTES {
                    Poll::Ready(Err(MoverError::Limit))
                } else {
                    Poll::Ready(Ok(DatagramRead::Received(filled.to_vec(), observed)))
                }
            }
        }
    }
    pub(crate) fn try_datagram(&self) -> Result<Option<DatagramRead>, MoverError> {
        let Some(socket) = self.socket.as_ref() else {
            return Ok(None);
        };
        let mut bytes = vec![0; MAX_DATAGRAM_BYTES + 1];
        match socket.direct.recv_from(&mut bytes) {
            Ok((length, observed)) => {
                if length > MAX_DATAGRAM_BYTES {
                    return Err(MoverError::Limit);
                }
                bytes.truncate(length);
                Ok(Some(DatagramRead::Received(bytes, observed)))
            }
            Err(error) => DatagramRead::from_error(error),
        }
    }

    // Strict raw I/O adapter used by mover callers without an owned event lane.
    pub async fn dispatch(&self, datagrams: &[Datagram]) -> Result<(), MoverError> {
        let socket = self.socket.as_ref().ok_or(MoverError::Offline)?;
        for datagram in datagrams {
            validate_datagram(datagram, self.bind.is_ipv4())?;
            let sent = self
                .send_datagram(&socket.registered, datagram)
                .await
                .map_err(|error| socket_failure(SocketOperation::Send, error))?;
            check_sent(datagram, sent)?;
        }
        Ok(())
    }

    pub(crate) async fn dispatch_poll(
        &self,
        datagrams: &[Datagram],
        record: impl FnMut(DatagramSent<'_>),
    ) -> Result<(), MoverError> {
        let socket = self.socket.as_ref().ok_or(MoverError::Offline)?;
        dispatch_datagrams(
            datagrams,
            self.bind.is_ipv4(),
            async |datagram| self.send_datagram(&socket.registered, datagram).await,
            record,
        )
        .await
    }

    async fn send_datagram(&self, socket: &UdpSocket, datagram: &Datagram) -> io::Result<usize> {
        #[cfg(test)]
        if let Some(error) = self.injected_send_errors.borrow_mut().pop_front() {
            return Err(error);
        }
        if !destination_in_bind_scope(Some(self.bind.ip()), datagram.to) {
            return Err(io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                "UDP destination is outside the bound socket's address scope",
            ));
        }
        socket.send_to(&datagram.bytes, datagram.to).await
    }
    #[cfg(test)]
    pub(crate) fn inject_send_faults_for_test(&self, kind: io::ErrorKind, count: usize) {
        *self.injected_send_errors.borrow_mut() = (0..count)
            .map(|_| {
                let code = match kind {
                    io::ErrorKind::NetworkUnreachable => Some(if cfg!(windows) {
                        10051
                    } else if cfg!(target_os = "macos") {
                        51
                    } else {
                        101
                    }),
                    io::ErrorKind::AddrNotAvailable => Some(if cfg!(windows) {
                        10049
                    } else if cfg!(target_os = "macos") {
                        49
                    } else {
                        99
                    }),
                    _ => None,
                };
                code.map(io::Error::from_raw_os_error)
                    .unwrap_or_else(|| kind.into())
            })
            .collect();
    }
    #[cfg(test)]
    pub(crate) fn set_bind_for_test(&mut self, bind: SocketAddr) {
        self.bind = bind;
    }
    #[cfg(test)]
    pub(crate) fn configured_bind_for_test(&self) -> SocketAddr {
        self.bind
    }
    /// Apply one datagram, including prompt send progression for standalone
    /// callers. Call `tick` separately for maintenance without inbound work.
    pub fn ingest(
        &mut self,
        bytes: &[u8],
        observed: SocketAddr,
        wall_secs: u64,
        now: Duration,
    ) -> Result<MoverOutput, MoverError> {
        let mut send = IngressSend::None;
        let mut output = self.apply_datagram(bytes, observed, wall_secs, now, &mut send, false)?;
        if !matches!(send, IngressSend::None) {
            output.append(self.progress_sends(now)?);
        }
        for event in &mut output.events {
            if let MoverEvent::Completion(completion) = event
                && matches!(completion.outcome, NetworkOutcome::CarrierRefused { .. })
            {
                completion.outcome = NetworkOutcome::Refused;
            }
        }
        Ok(output)
    }

    /// Apply a ready datagram and its immediate effects. The driver's `tick`
    /// after the drain owns all timer-driven send progression for the turn.
    pub(crate) fn ingest_ready(
        &mut self,
        bytes: &[u8],
        observed: SocketAddr,
        wall_secs: u64,
        now: Duration,
    ) -> Result<MoverOutput, MoverError> {
        let mut send = IngressSend::None;
        let mut output = self.apply_datagram(bytes, observed, wall_secs, now, &mut send, true)?;
        if let IngressSend::Acknowledged(key) = send
            && let Some(outgoing) = self.outgoing.get(&key)
            && !request_expired(outgoing.born, now)
            && let Some((reason, outcome)) = outgoing.ack_retirement()
        {
            // Exact ACK-driven completion is not timer maintenance. In
            // particular, release relay custody before the next core input.
            self.finish_acknowledged(key, reason, outcome, &mut output);
        }
        Ok(output)
    }

    fn apply_datagram(
        &mut self,
        bytes: &[u8],
        observed: SocketAddr,
        wall_secs: u64,
        now: Duration,
        send_progress: &mut IngressSend,
        defer_completed: bool,
    ) -> Result<MoverOutput, MoverError> {
        if self.socket.is_none() {
            return Err(MoverError::Offline);
        }
        if observed.is_ipv4() != self.bind.is_ipv4() {
            return Err(MoverError::WrongPeer);
        }
        let frame = decode_frame(bytes)?;
        let mut output = MoverOutput::default();
        match frame.kind {
            FrameKind::Hello => {
                let challenge = self
                    .cookies
                    .challenge(self.bind, observed, &frame, wall_secs)?;
                output.packet(observed, challenge)?;
                return Ok(output);
            }
            FrameKind::Challenge => {
                let handshake = self
                    .handshakes
                    .get_mut(&observed)
                    .ok_or(MoverError::UnknownRequest)?;
                let confirm = handshake
                    .initiator
                    .as_mut()
                    .ok_or(MoverError::InvalidState)?
                    .accept_challenge(observed, &frame, now)?;
                handshake.confirm = Some(confirm.clone());
                handshake.last = Some(now);
                handshake.attempts = 1;
                output.packet(observed, confirm)?;
                return Ok(output);
            }
            FrameKind::Confirm => {
                // Check an echoed cookie/key proof before any session allocation.
                let (candidate, ready) = accept_confirm(
                    &mut self.cookies,
                    self.bind,
                    observed,
                    &frame,
                    wall_secs,
                    now,
                )?;
                self.reclaim_sessions(now);
                if let Some(existing) = self.sessions.get_mut(&candidate.id()) {
                    if existing.peer() != observed {
                        return Err(MoverError::WrongPeer);
                    }
                    // Lost ready: preserve replay state and resend on the old
                    // session with a fresh sequence, never replace a live owner.
                    let ready = existing.control(FrameKind::Ready, [0; 32], vec![], now)?;
                    output.packet(observed, ready)?;
                } else {
                    let occupied = self.session_slots_occupied();
                    let reclaim = (occupied >= MAX_SESSIONS)
                        .then(|| self.evictable_idle_slot())
                        .flatten();
                    if occupied >= MAX_SESSIONS && reclaim.is_none() {
                        self.trace_slot_refusal(now);
                        if let Some(events) = &mut self.observations {
                            events.push(
                                RequestObservation {
                                    session: Some(candidate.id()),
                                    ..RequestObservation::new(
                                        "session_refused",
                                        "session_slots",
                                        observed,
                                        self.owner.map(|(ctx, _)| ctx),
                                    )
                                }
                                .occupancy(occupied, MAX_SESSIONS),
                            );
                        }
                        return Err(MoverError::Limit);
                    }
                    let id = candidate.id();
                    self.cookies.record_confirm(&candidate)?;
                    if let Some(id) = reclaim {
                        self.retire_session(id, now);
                    }
                    self.reset_slot_refusal_if_room();
                    self.install_responder_session(candidate, now);
                    if let Some(events) = &mut self.observations {
                        events.push(RequestObservation {
                            session: Some(id),
                            ..RequestObservation::new(
                                "session_established",
                                "confirm",
                                observed,
                                self.owner.map(|(ctx, _)| ctx),
                            )
                        });
                    }
                    output.packet(observed, ready)?;
                }
                return Ok(output);
            }
            FrameKind::Ready
                if self.handshakes.get(&observed).is_some_and(|attempt| {
                    attempt
                        .confirm
                        .as_ref()
                        .is_some_and(|confirm| confirm.session == frame.session)
                }) =>
            {
                let mut handshake = self
                    .handshakes
                    .remove(&observed)
                    .ok_or(MoverError::UnknownRequest)?;
                let initiator = handshake.initiator.take().ok_or(MoverError::InvalidState)?;
                let session = initiator.finish_ready(observed, &frame, now)?;
                let occupied = self.session_slots_occupied();
                if occupied >= MAX_SESSIONS {
                    self.trace_slot_refusal(now);
                    if let Some(events) = &mut self.observations {
                        events.push(
                            RequestObservation {
                                session: Some(session.id()),
                                ..RequestObservation::new(
                                    "session_refused",
                                    "session_slots",
                                    observed,
                                    self.owner.map(|(ctx, _)| ctx),
                                )
                            }
                            .occupancy(occupied, MAX_SESSIONS),
                        );
                    }
                    return Err(MoverError::Limit);
                }
                if let (Some((context, _)), Some(pointer)) = (self.owner, session.observed_local())
                {
                    output
                        .events
                        .push(MoverEvent::ObservedPointer { context, pointer });
                }
                self.peers.insert(observed, session.id());
                if let Some(events) = &mut self.observations {
                    events.push(RequestObservation {
                        session: Some(session.id()),
                        ..RequestObservation::new(
                            "session_established",
                            "ready",
                            observed,
                            self.owner.map(|(ctx, _)| ctx),
                        )
                    });
                }
                let id = session.id();
                self.sessions.insert(id, session);
                self.confirm_session_use(observed, id, false, now);
                self.retire_displaced_sessions(observed, now);
                *send_progress = IngressSend::Progress;
                return Ok(output);
            }
            _ => {}
        }
        let session = self
            .sessions
            .get_mut(&frame.session)
            .ok_or(MoverError::Unvalidated)?;
        let authenticated = session.authenticate(observed, &frame, now)?;
        // An authenticated reply proves the key is installed, not that the
        // peer selected it for new work: a reply can follow the request's key.
        self.confirm_session_use(
            observed,
            frame.session,
            frame.kind == FrameKind::RequestOpen,
            now,
        );
        match frame.kind {
            FrameKind::RequestOpen | FrameKind::ReplyOpen => {
                self.receive_open(&authenticated, now, send_progress)
            }
            FrameKind::MessageAdmitted => {
                let (reply, round) = decode_transfer(&frame.payload)?;
                let key = MessageKey {
                    session: frame.session,
                    token: frame.token,
                    reply,
                    round,
                };
                let outgoing = self
                    .outgoing
                    .get_mut(&key)
                    .ok_or(MoverError::UnknownRequest)?;
                let Some(send) = &mut outgoing.send else {
                    return Ok(output);
                };
                if !std::mem::replace(&mut send.admitted, true) {
                    outgoing.phase_started = now;
                    if let Some(events) = &mut self.observations {
                        events.push(outgoing.observe(key, "remote_admitted", "message_admitted"));
                    }
                }
                *send_progress = IngressSend::Progress;
                Ok(output)
            }
            FrameKind::RequestPart | FrameKind::ReplyPart => {
                self.receive_part(&authenticated, now, defer_completed)
            }
            FrameKind::SelectiveAck => {
                if frame.payload.len() != 19 {
                    return Err(MoverError::InvalidState);
                }
                let (reply, round) = decode_transfer(&frame.payload[..9])?;
                let key = MessageKey {
                    session: frame.session,
                    token: frame.token,
                    reply,
                    round,
                };
                let outgoing = self
                    .outgoing
                    .get_mut(&key)
                    .ok_or(MoverError::UnknownRequest)?;
                let Some(send) = &mut outgoing.send else {
                    return Ok(output);
                };
                let (progressed, sample) = send
                    .window
                    .acknowledge_progress_at(SelectiveAck::decode(&frame.payload[9..])?, now)?;
                if progressed {
                    outgoing.phase_started = now;
                }
                if let Some(sample) = sample {
                    self.sessions
                        .get_mut(&frame.session)
                        .ok_or(MoverError::Unvalidated)?
                        .record_rtt(sample);
                }
                *send_progress = IngressSend::Acknowledged(key);
                Ok(output)
            }
            FrameKind::OriginChallenge => {
                let value = decode_strict(&frame.payload)?;
                let fields = tuple(&value, 4)?;
                let token: Digest = fields[0].fixed()?;
                let id: Digest = fields[1].fixed()?;
                fields[2].fixed::<32>()?;
                let round = fields[3].uint()?;
                if token != frame.token || self.owner.is_none_or(|(_, local)| id != local) {
                    return Err(MoverError::WrongPeer);
                }
                let response = self
                    .sessions
                    .get_mut(&frame.session)
                    .ok_or(MoverError::Unvalidated)?
                    .control(FrameKind::OriginProof, frame.token, frame.payload, now)?;
                // Only an exact carried ask authorizes an endpoint to
                // authenticate its result here; a challenge on a different
                // peer's session does not change the ask's proof context.
                let sessions = &self.sessions;
                for (key, outgoing) in &mut self.outgoing {
                    if !key.reply
                        && key.token == token
                        && key.round == round
                        && outgoing.metadata.origin.id == id
                        && outgoing.relay.is_none()
                        && matches!(outgoing.metadata.path, NetworkPath::Carried { .. })
                        && outgoing.metadata.recipient.pointer == observed
                        && !request_expired(outgoing.born, now)
                        && !outgoing.endpoint_paths.contains(&authenticated.path())
                    {
                        outgoing
                            .endpoint_paths
                            .retain(|path| sessions.contains_key(&path.session()));
                        outgoing.endpoint_paths.push(authenticated.path());
                    }
                }
                output.packet(observed, response)?;
                Ok(output)
            }
            FrameKind::OriginProof => {
                let value = decode_strict(&frame.payload)?;
                let fields = tuple(&value, 4)?;
                let round = fields[3].uint()?;
                let key = self
                    .pending_origins
                    .iter()
                    .find_map(|(key, pending)| {
                        (key.token == frame.token
                            && key.round == round
                            && pending.probe.origin().pointer == observed
                            && pending.probe.payload() == frame.payload)
                            .then_some(*key)
                    })
                    .ok_or(MoverError::UnknownRequest)?;
                let pending = self
                    .pending_origins
                    .remove(&key)
                    .ok_or(MoverError::UnknownRequest)?;
                let session = self
                    .sessions
                    .get(&frame.session)
                    .ok_or(MoverError::Unvalidated)?;
                let path = match validate_reverse_path(pending.probe, session, &authenticated, now)
                {
                    Ok(path) => path,
                    Err(_) => {
                        return self.refuse_open(pending.key, pending.metadata.origin.id, now);
                    }
                };
                self.admit_incoming(
                    pending.key,
                    IncomingOpen {
                        open: pending.open,
                        metadata: pending.metadata,
                        reply_to: None,
                        opened_at: pending.opened_at,
                        result_proof: None,
                    },
                    path,
                    now,
                )
            }
            FrameKind::FinalDelivered | FrameKind::IntermediateAccepted | FrameKind::Refused => {
                self.receive_delivery(&authenticated, now)
            }
            FrameKind::Ready => Ok(output),
            _ => Err(MoverError::InvalidState),
        }
    }
    fn receive_open(
        &mut self,
        authenticated: &AuthenticatedFrame,
        now: Duration,
        send_progress: &mut IngressSend,
    ) -> Result<MoverOutput, MoverError> {
        let frame = authenticated.frame();
        let reply = frame.kind == FrameKind::ReplyOpen;
        let (open, result_proof) = if reply {
            MessageOpen::decode_reply(&frame.payload)?
        } else {
            (MessageOpen::decode(&frame.payload)?, None)
        };
        let key = MessageKey {
            session: frame.session,
            token: frame.token,
            reply,
            round: open.round,
        };
        let (context, local) = self.owner.ok_or(MoverError::Unvalidated)?;
        if open.recipient_id != local && open.recipient_id != [0; 32] {
            if reply {
                return Err(MoverError::WrongPeer);
            }
            if let Some(events) = &mut self.observations {
                events.push(RequestObservation {
                    token: Some(key.token),
                    session: Some(key.session),
                    reply: Some(false),
                    round: Some(key.round),
                    ..RequestObservation::new(
                        "inbound_rejected",
                        "wrong_peer",
                        authenticated.path().peer(),
                        Some(context),
                    )
                });
            }
            return self.refuse_open(key, open.sender_id, now);
        }
        if reply && open.recipient_id == [0; 32] {
            return Err(MoverError::WrongPeer);
        }
        if let Some(incoming) = self.incoming.get(&key) {
            if incoming.open != open || incoming.result_proof != result_proof {
                return Err(MoverError::Conflict);
            }
            let mut output = MoverOutput::default();
            let response = self
                .sessions
                .get_mut(&frame.session)
                .ok_or(MoverError::Unvalidated)?
                .control(
                    FrameKind::MessageAdmitted,
                    frame.token,
                    transfer_bytes(reply, key.round),
                    now,
                )?;
            output.packet(authenticated.path().peer(), response)?;
            if let Some(accepted) = incoming.accepted {
                output.append(self.delivery_for(key, accepted, now)?);
            }
            return Ok(output);
        }
        let remote = Peer {
            id: open.sender_id,
            pointer: open.forwarded_for.unwrap_or(authenticated.path().peer()),
        };
        let (metadata, reply_to, observed_peer) = if reply {
            if open.forwarded_for.is_some() {
                return Err(MoverError::Unvalidated);
            }
            let request = RequestToken {
                context,
                id: RequestId(frame.token),
            };
            let (owner_key, owned) = self
                .outgoing
                .iter()
                .find(|(key, outgoing)| {
                    if key.round != open.round
                        || outgoing.reply
                        || outgoing.metadata.request != request
                        || key.session != frame.session
                    {
                        return false;
                    }
                    let recipient = outgoing.metadata.recipient;
                    let from_recipient = recipient.pointer == remote.pointer
                        && (recipient.id == remote.id || recipient.id == [0; 32]);
                    let final_peer = outgoing.relay.map_or(recipient, |relay| relay.final_peer);
                    if let Some(proof) = result_proof {
                        !request_expired(outgoing.born, now)
                            && matches!(outgoing.metadata.path, NetworkPath::Carried { .. })
                            && remote.pointer == outgoing.target
                            && (remote.id == final_peer.id
                                || (final_peer.id == [0; 32]
                                    && outgoing.relay.is_none()
                                    && remote.id != [0; 32]))
                            && outgoing.relay.map_or_else(
                                || {
                                    outgoing.endpoint_paths.iter().any(|path| {
                                        path.session() == proof.session
                                            && self.is_live_path(*path, now)
                                    })
                                },
                                |relay| self.is_live_path(relay.upstream, now),
                            )
                    } else {
                        match outgoing.metadata.path {
                            NetworkPath::Direct => from_recipient,
                            NetworkPath::Carried { .. } => {
                                remote.pointer == outgoing.target
                                    && remote.id == outgoing.open.recipient_id
                                    && remote != final_peer
                            }
                        }
                    }
                })
                .ok_or(MoverError::UnknownRequest)?;
            if owned.reply_refused {
                return Err(MoverError::UnknownRequest);
            }
            let mut result_peer = owned
                .relay
                .map_or(owned.metadata.recipient, |relay| relay.final_peer);
            // A carried bootstrap knows the final pointer but not its name.
            // Keep the declaration provisional until the exact independently
            // selected endpoint key proves the body with that name.
            if result_peer.id == [0; 32] && result_proof.is_some() {
                result_peer.id = remote.id;
            }
            let from_carrier = result_proof.is_none()
                && matches!(owned.metadata.path, NetworkPath::Carried { .. });
            let observed_peer = Peer {
                id: owned.open.recipient_id,
                pointer: remote.pointer,
            };
            // Final attribution comes from the exact owning request, not the
            // immediate hop's asserted source. Keep its path distinct.
            (
                NetworkMetadata {
                    origin: if result_proof.is_some() {
                        result_peer
                    } else {
                        remote
                    },
                    recipient: owned.metadata.origin,
                    path: if result_proof.is_some() {
                        NetworkPath::Carried {
                            carrier: observed_peer,
                        }
                    } else {
                        NetworkPath::Direct
                    },
                    ..owned.metadata
                },
                Some(ReplyTo {
                    request: *owner_key,
                    from_carrier,
                }),
                if result_proof.is_some() {
                    observed_peer
                } else {
                    remote
                },
            )
        } else {
            (
                NetworkMetadata {
                    request: RequestToken {
                        context,
                        id: RequestId(frame.token),
                    },
                    origin: remote,
                    recipient: Peer {
                        id: local,
                        pointer: self.bind,
                    },
                    path: if let Some(carrier_id) = open.carrier_id {
                        NetworkPath::Carried {
                            carrier: Peer {
                                id: carrier_id,
                                pointer: authenticated.path().peer(),
                            },
                        }
                    } else {
                        NetworkPath::Direct
                    },
                    origin_validation: OriginValidation::Unvalidated,
                    reverse_path: None,
                },
                None,
                remote,
            )
        };
        if let Some(origin) = open.forwarded_for {
            if self.pending_origins.contains_key(&key) {
                return Ok(MoverOutput::default());
            }
            if self.pending_origins.len() >= MAX_SESSION_MESSAGES {
                if let Some(events) = &mut self.observations {
                    events.push(
                        RequestObservation {
                            token: Some(key.token),
                            session: Some(key.session),
                            reply: Some(key.reply),
                            round: Some(key.round),
                            ..RequestObservation::new(
                                "open_refused",
                                "pending_origins",
                                authenticated.path().peer(),
                                Some(context),
                            )
                        }
                        .occupancy(self.pending_origins.len(), MAX_SESSION_MESSAGES),
                    );
                }
                return self.refuse_open(key, metadata.origin.id, now);
            }
            let NetworkPath::Carried { carrier } = metadata.path else {
                return Err(MoverError::InvalidState);
            };
            let probe = OriginProbe::begin(metadata.request, remote, carrier, key.round, now)?;
            if !self.try_ensure_handshake(origin, now)? {
                let occupied = self.session_slots_occupied();
                if let Some(events) = &mut self.observations {
                    events.push(
                        RequestObservation {
                            token: Some(key.token),
                            session: Some(key.session),
                            reply: Some(key.reply),
                            round: Some(key.round),
                            ..RequestObservation::new(
                                "open_refused",
                                "session_slots",
                                origin,
                                Some(context),
                            )
                        }
                        .occupancy(occupied, MAX_SESSIONS),
                    );
                }
                return self.refuse_open(key, metadata.origin.id, now);
            }
            self.pending_origins.insert(
                key,
                PendingOrigin {
                    open,
                    opened_at: now,
                    key,
                    metadata,
                    probe,
                    last: None,
                    attempts: 0,
                },
            );
            *send_progress = IngressSend::Progress;
            return Ok(MoverOutput::default());
        }
        let session = self
            .sessions
            .get(&frame.session)
            .ok_or(MoverError::Unvalidated)?;
        let path = ReversePath::direct(metadata.request, observed_peer, session, now)?;
        self.admit_incoming(
            key,
            IncomingOpen {
                open,
                metadata,
                reply_to,
                opened_at: now,
                result_proof,
            },
            path,
            now,
        )
    }
    fn admit_incoming(
        &mut self,
        key: MessageKey,
        incoming: IncomingOpen,
        path: ReversePath,
        now: Duration,
    ) -> Result<MoverOutput, MoverError> {
        let IncomingOpen {
            open,
            mut metadata,
            reply_to,
            opened_at,
            result_proof,
        } = incoming;
        let active = self.assembly.active_messages();
        if active >= MAX_SESSION_MESSAGES * MAX_SESSIONS {
            if let Some(events) = &mut self.observations {
                events.push(
                    RequestObservation {
                        token: Some(key.token),
                        session: Some(key.session),
                        reply: Some(key.reply),
                        round: Some(key.round),
                        ..RequestObservation::new(
                            "open_refused",
                            "incoming_count",
                            path.origin().pointer,
                            Some(metadata.request.context),
                        )
                    }
                    .occupancy(active, MAX_SESSION_MESSAGES * MAX_SESSIONS),
                );
            }
            return Err(MoverError::Limit);
        }
        let session = self
            .sessions
            .get(&key.session)
            .ok_or(MoverError::Unvalidated)?;
        let path_proof = session.path(now)?;
        // A locally minted handle must not overwrite another ingress owner.
        // Check before changing either the assembly reservation or the table.
        self.incoming.check_reverse(key, path.token())?;
        let admission = match reply_to {
            Some(owner) => {
                self.assembly
                    .admit_reply(key, open.body_bytes, path_proof, now, owner.request)?
            }
            None => {
                self.assembly
                    .admit_request(key, open.body_bytes, path_proof, now, opened_at)?
            }
        };
        if admission != Admission::New && admission != Admission::Existing {
            return Err(MoverError::Replay);
        }
        metadata.origin_validation = OriginValidation::ReturnRoutable;
        metadata.reverse_path = Some(path.token());
        let mut output = MoverOutput::default();
        if let Some(carrier) = path.carrier() {
            self.announce_session(metadata.request.context, carrier, key.session, &mut output);
        }
        self.announce_session(
            metadata.request.context,
            path.origin(),
            path.path().session(),
            &mut output,
        );
        self.incoming.insert(
            key,
            Incoming {
                metadata,
                open,
                reply_to,
                path,
                accepted: None,
                body_delivered: false,
                forward: false,
                result_proof,
                result_digest: None,
                relay_birth: None,
                opened_at,
                relay_closed: false,
            },
        )?;
        let session = self
            .sessions
            .get_mut(&key.session)
            .ok_or(MoverError::Unvalidated)?;
        let frame = session.control(
            FrameKind::MessageAdmitted,
            key.token,
            transfer_bytes(key.reply, key.round),
            now,
        )?;
        output.packet(session.peer(), frame)?;
        if let Some(events) = &mut self.observations {
            events.push(RequestObservation {
                token: Some(key.token),
                session: Some(key.session),
                reply: Some(key.reply),
                round: Some(key.round),
                ..RequestObservation::new(
                    "open_admitted",
                    "incoming_reserved",
                    session.peer(),
                    Some(metadata.request.context),
                )
            });
        }
        Ok(output)
    }
    fn receive_part(
        &mut self,
        authenticated: &AuthenticatedFrame,
        now: Duration,
        defer_completed: bool,
    ) -> Result<MoverOutput, MoverError> {
        let frame = authenticated.frame();
        let reply = frame.kind == FrameKind::ReplyPart;
        let key = MessageKey {
            session: frame.session,
            token: frame.token,
            reply,
            round: part_round(frame)?,
        };
        let result = self.assembly.receive(authenticated, now)?;
        let (ack, bytes) = match result {
            Assembly::Pending(ack) | Assembly::Duplicate(ack) => (ack, None),
            Assembly::Complete { bytes, ack } => (ack, Some(bytes)),
        };
        #[cfg(test)]
        let bytes = bytes.map(|bytes| {
            let Some(incoming) = self.incoming.get(&key) else {
                return bytes;
            };
            if incoming.result_proof.is_some()
                && self.result_fixture == Some(incoming.metadata.request)
            {
                self.result_fixture = None;
                self.rejected_fixture_birth = incoming
                    .reply_to
                    .and_then(|r| self.outgoing.get(&r.request))
                    .map(|owner| owner.born);
                // Local codec boundary only: represent different valid
                // semantic bytes beneath the unchanged fixture's proof.
                return Response::Pong.encode().expect("fixture response");
            }
            bytes
        });
        let mut output = MoverOutput::default();
        if let Some(bytes) = &bytes
            && !self.accept_result_bytes(key, bytes, now)
        {
            self.incoming.remove(&key);
            self.assembly.reject_completed_reply(key);
            return Ok(output);
        }
        let mut payload = transfer_bytes(reply, key.round);
        payload.extend(ack.encode());
        let session = self
            .sessions
            .get_mut(&frame.session)
            .ok_or(MoverError::Unvalidated)?;
        let acknowledgement =
            session.control(FrameKind::SelectiveAck, frame.token, payload, now)?;
        output.packet(session.peer(), acknowledgement)?;
        if let Some(bytes) = bytes {
            let incoming = self.incoming.get(&key).ok_or(MoverError::UnknownRequest)?;
            let reply_to = incoming.reply_to;
            let opened_at = incoming.opened_at;
            if key.reply {
                Response::decode(&bytes)?;
            }
            if let Some(owner) = reply_to.filter(|owner| !owner.from_carrier) {
                // Authenticated semantic bytes release the exact send's body
                // independently of when the owner can dispatch the result.
                self.release_outgoing_body(owner.request);
            }
            if defer_completed {
                self.assembly.defer_completed(
                    key,
                    bytes,
                    reply_to.map(|owner| owner.request),
                    opened_at,
                );
            } else {
                self.dispatch_completed(key, bytes, now, &mut output)?;
            }
        }
        Ok(output)
    }

    fn dispatch_completed(
        &mut self,
        key: MessageKey,
        bytes: Vec<u8>,
        now: Duration,
        output: &mut MoverOutput,
    ) -> Result<(), MoverError> {
        let decoded = if key.reply {
            None
        } else {
            Some(decode_verb(&bytes)?)
        };
        let forward = decoded
            .as_ref()
            .is_some_and(|verb| matches!(verb, Verb::Forward { .. }));
        let incoming = self
            .incoming
            .get_mut(&key)
            .ok_or(MoverError::UnknownRequest)?;
        if incoming.open.recipient_id == [0; 32]
            && !matches!(decoded, Some(Verb::FindNode { .. } | Verb::Ping))
        {
            return Err(MoverError::WrongPeer);
        }
        if incoming.body_delivered {
            return Err(MoverError::Replay);
        }
        incoming.body_delivered = true;
        incoming.forward = forward;
        if forward {
            self.assembly.retain_request(
                key,
                incoming
                    .opened_at
                    .saturating_add(Duration::from_secs(REQUEST_LIFETIME_SECS)),
            );
        }
        if let Some(owner) = incoming.reply_to.filter(|owner| owner.from_carrier) {
            // A carrier's refusal is a mover outcome for the original ask,
            // never a semantic answer impersonating the final recipient.
            if !matches!(Response::decode(&bytes)?, Response::Refused { .. }) {
                return Err(MoverError::WrongPeer);
            }
            incoming.reply_to = None;
            let Some(outcome) =
                self.requester_disposition(owner.request, NetworkOutcome::Refused, true, now)
            else {
                return Ok(());
            };
            let original = self
                .remove_outgoing(owner.request)
                .ok_or(MoverError::UnknownRequest)?;
            self.record_failed_reach(original.metadata, owner.request.round, Some(original.born));
            output
                .events
                .push(MoverEvent::Completion(NetworkCompletion {
                    metadata: original.metadata,
                    outcome,
                }));
        } else {
            let envelope = NetworkEnvelope {
                metadata: incoming.metadata,
                body: BoundedBytes::new(bytes, ByteLimit(REASSEMBLY_BYTES))
                    .map_err(|_| MoverError::Limit)?,
            };
            output.events.push(MoverEvent::Network(envelope));
        }
        Ok(())
    }

    fn accept_result_bytes(&mut self, key: MessageKey, bytes: &[u8], now: Duration) -> bool {
        let Some(incoming) = self.incoming.get(&key) else {
            return false;
        };
        let Some(proof) = incoming.result_proof else {
            return true;
        };
        let Some(outgoing) = incoming
            .reply_to
            .and_then(|reply| self.outgoing.get(&reply.request))
        else {
            return false;
        };
        let digest = hash_carried_result(bytes);
        if request_expired(outgoing.born, now)
            || outgoing.relay.map_or_else(
                || {
                    !outgoing.endpoint_paths.iter().any(|path| {
                        path.session() == proof.session
                            && self.is_live_path(*path, now)
                            && self.sessions[&proof.session].verifies_result(
                                ResultContext {
                                    origin: outgoing.metadata.origin.id,
                                    final_peer: incoming.metadata.origin.id,
                                    token: key.token,
                                    round: key.round,
                                    body_digest: digest,
                                },
                                proof,
                                now,
                            )
                    })
                },
                |relay| !self.is_live_path(relay.upstream, now),
            )
        {
            return false;
        }
        self.incoming
            .get_mut(&key)
            .expect("checked reply")
            .result_digest = Some(digest);
        true
    }
    /// Driver calls only after the real core accepts the complete request input.
    /// Intermediate helper handling never emits FinalDelivered.
    pub fn finish_request(
        &mut self,
        metadata: NetworkMetadata,
        accepted: bool,
        now: Duration,
    ) -> Result<MoverOutput, MoverError> {
        let reverse = metadata.reverse_path.ok_or(MoverError::Unvalidated)?;
        let key = self
            .incoming
            .resolve(reverse)
            .filter(|(_, incoming)| incoming.metadata == metadata && incoming.body_delivered)
            .map(|(key, _)| *key)
            .ok_or(MoverError::UnknownRequest)?;
        let incoming = self
            .incoming
            .get_mut(&key)
            .ok_or(MoverError::UnknownRequest)?;
        if key.reply {
            // A real semantic reply closes mover retention for that ask. Core
            // separately accounts for every shared/waiting pull consumer.
            if let Some(owner) = incoming.reply_to.take() {
                self.remove_outgoing(owner.request);
            }
            return Ok(MoverOutput::default());
        }
        incoming.accepted = Some(accepted);
        if !accepted {
            self.close_relay_ingress(key);
        }
        self.delivery_for(key, accepted, now)
    }
    fn delivery_for(
        &mut self,
        key: MessageKey,
        accepted: bool,
        now: Duration,
    ) -> Result<MoverOutput, MoverError> {
        let incoming = self.incoming.get(&key).ok_or(MoverError::UnknownRequest)?;
        let (_, local) = self.owner.ok_or(MoverError::Unvalidated)?;
        // Original recipient id differs at a helper: core receives FORWARD and
        // subsequently carries a separate inner verb to its final recipient.
        let intermediate = incoming.forward;
        let kind = if !accepted {
            FrameKind::Refused
        } else if intermediate {
            FrameKind::IntermediateAccepted
        } else {
            FrameKind::FinalDelivered
        };
        // Intermediate admission belongs to the transport peer that handed
        // this particular leg off. Only the final receipt uses origin proof.
        let session_id = if intermediate {
            key.session
        } else {
            incoming.path.path().session()
        };
        let payload = encode_canonical(&Value::Array(vec![
            b(&local),
            b(&incoming.metadata.origin.id),
            Value::Uint(key.round),
        ]));
        let session = self
            .sessions
            .get_mut(&session_id)
            .ok_or(MoverError::Unvalidated)?;
        let frame = session.control(kind, key.token, payload, now)?;
        let mut output = MoverOutput::default();
        output.packet(session.peer(), frame)?;
        Ok(output)
    }
    fn refuse_open(
        &mut self,
        key: MessageKey,
        origin: Digest,
        now: Duration,
    ) -> Result<MoverOutput, MoverError> {
        let (_, local) = self.owner.ok_or(MoverError::Unvalidated)?;
        let session = self
            .sessions
            .get_mut(&key.session)
            .ok_or(MoverError::Unvalidated)?;
        let payload = encode_canonical(&Value::Array(vec![
            b(&local),
            b(&origin),
            Value::Uint(key.round),
        ]));
        let frame = session.control(FrameKind::Refused, key.token, payload, now)?;
        let mut output = MoverOutput::default();
        output.packet(session.peer(), frame)?;
        Ok(output)
    }
    fn receive_delivery(
        &mut self,
        authenticated: &AuthenticatedFrame,
        now: Duration,
    ) -> Result<MoverOutput, MoverError> {
        let frame = authenticated.frame();
        let value = decode_strict(&frame.payload)?;
        let fields = tuple(&value, 3)?;
        let round = fields[2].uint()?;
        let by = Peer {
            id: fields[0].fixed()?,
            pointer: authenticated.path().peer(),
        };
        let origin: Digest = fields[1].fixed()?;
        let (context, _) = self.owner.ok_or(MoverError::Unvalidated)?;
        let (key, outgoing) = self
            .outgoing
            .iter()
            .find(|(key, outgoing)| {
                key.round == round
                    && !outgoing.reply
                    && outgoing.metadata.request.id.0 == frame.token
                    && outgoing.metadata.request.context == context
                    && outgoing.metadata.origin.id == origin
                    && (key.session == frame.session
                        || outgoing.metadata.recipient.pointer == by.pointer)
            })
            .ok_or(MoverError::UnknownRequest)?;
        let downstream_helper = outgoing.relay.is_some_and(|relay| {
            relay.final_peer != outgoing.metadata.recipient
                && outgoing.metadata.recipient == by
                && key.session == frame.session
        });
        // A stale name can be refused by the authenticated socket on the
        // exact transfer session. It cannot establish a replacement name.
        let wrong_peer_refusal = frame.kind == FrameKind::Refused
            && outgoing.metadata.path == NetworkPath::Direct
            && key.session == frame.session
            && by.pointer == outgoing.target
            && by.id != outgoing.metadata.recipient.id;
        let checked_metadata = if downstream_helper {
            NetworkMetadata {
                recipient: outgoing.relay.expect("downstream relay").final_peer,
                path: NetworkPath::Carried { carrier: by },
                ..outgoing.metadata
            }
        } else if wrong_peer_refusal
            || (outgoing.metadata.recipient.id == [0; 32]
                && outgoing.metadata.recipient.pointer == by.pointer)
        {
            NetworkMetadata {
                recipient: by,
                ..outgoing.metadata
            }
        } else {
            outgoing.metadata
        };
        let outcome = classify_delivery(&checked_metadata, by, frame.kind)?
            .ok_or(MoverError::InvalidState)?;
        if outgoing.outcome == Some(outcome) {
            return Ok(MoverOutput::default());
        }
        if outgoing.outcome == Some(NetworkOutcome::FinalDelivered) {
            return Err(MoverError::InvalidState);
        }
        let key = *key;
        let metadata = outgoing.metadata;
        let from_carrier = by != checked_metadata.recipient
            && matches!(metadata.path, NetworkPath::Carried { carrier } if carrier == by);
        let Some(outcome) = self.requester_disposition(key, outcome, from_carrier, now) else {
            return Ok(MoverOutput::default());
        };
        if matches!(outcome, NetworkOutcome::CarrierRefused { .. }) {
            let born = self.outgoing[&key].born;
            self.record_failed_reach(metadata, key.round, Some(born));
        }
        if matches!(
            outcome,
            NetworkOutcome::Refused | NetworkOutcome::CarrierRefused { .. }
        ) {
            self.remove_outgoing(key);
        } else if self.outgoing[&key].relay.is_some_and(|relay| relay.signal)
            && matches!(
                outcome,
                NetworkOutcome::IntermediateAccepted { .. } | NetworkOutcome::FinalDelivered
            )
        {
            let mut output = MoverOutput::default();
            self.finish_acknowledged(
                key,
                "relay_hop_handed_off",
                NetworkOutcome::RelayHopHandedOff,
                &mut output,
            );
            return Ok(output);
        } else if !self.sessions.contains_key(&key.session) {
            // A detached entry owns a semantic reply, not delivery progress
            // on the retired send.
            return Ok(MoverOutput::default());
        } else {
            let outgoing = self
                .outgoing
                .get_mut(&key)
                .ok_or(MoverError::UnknownRequest)?;
            outgoing.outcome = Some(outcome);
            // A delivery receipt proves the body arrived independently of
            // selective ACKs. The exact correlation can still own a reply.
            self.release_outgoing_body(key);
        }
        Ok(MoverOutput {
            datagrams: vec![],
            events: vec![MoverEvent::Completion(NetworkCompletion {
                metadata,
                outcome,
            })],
        })
    }
    fn requester_disposition(
        &self,
        request: MessageKey,
        outcome: NetworkOutcome,
        from_carrier: bool,
        now: Duration,
    ) -> Option<NetworkOutcome> {
        if outcome != NetworkOutcome::Refused || !from_carrier {
            return Some(outcome);
        }
        let Some(outgoing) = self.outgoing.get(&request).filter(|outgoing| {
            !request.reply
                && !outgoing.reply_refused
                && outgoing.metadata.request.id.0 == request.token
                && Some(outgoing.metadata.request.context) == self.active_context()
                && matches!(outgoing.metadata.path, NetworkPath::Carried { .. })
        }) else {
            return Some(outcome);
        };

        // An admitted final reply owns its reservation until it finishes or
        // normal retirement releases it. The send session can be detached;
        // the recipient's independently checked receive session cannot.
        let recipient = outgoing.metadata.recipient;
        let NetworkPath::Carried { carrier } = outgoing.metadata.path else {
            unreachable!()
        };
        let final_reply_admitted = self.incoming.iter().any(|(reply, incoming)| {
            if reply.token != request.token || reply.round != request.round || !reply.reply {
                return false;
            }
            let path = incoming.path.path();
            incoming
                .reply_to
                .is_some_and(|owner| owner.request == request && !owner.from_carrier)
                && incoming.path.request() == outgoing.metadata.request
                && (incoming.result_proof.is_some() || incoming.path.origin() == recipient)
                && self.is_live_path(path, now)
                && self.assembly.owns_pending_reply(*reply, path, request)
        });
        (!final_reply_admitted).then_some(NetworkOutcome::CarrierRefused { by: carrier })
    }
    fn reclaim_sessions(&mut self, now: Duration) {
        let expired = self
            .sessions
            .iter()
            .filter_map(|(id, s)| {
                (!s.is_current(now) || self.drain_deadline(s, now).is_some_and(|at| now >= at))
                    .then_some(*id)
            })
            .collect::<Vec<_>>();
        for id in expired {
            self.retire_session(id, now);
        }
        self.reset_slot_refusal_if_room();
    }

    fn retire_session(&mut self, id: [u8; 16], now: Duration) {
        let facts = self
            .announced
            .iter()
            .filter_map(|((context, peer), session)| (*session == id).then_some((*context, *peer)))
            .collect::<Vec<_>>();
        for (context, peer) in facts {
            self.announced.remove(&(context, peer));
            self.invalidations.push((context, peer));
        }
        if let Some(session) = self.sessions.remove(&id) {
            self.stale_request_paths.remove(&(id, session.peer()));
        }
        for outgoing in self.outgoing.values_mut() {
            outgoing.endpoint_paths.retain(|path| path.session() != id);
        }
        self.peers.retain(|_, value| *value != id);
        self.responder.retain(|_, responder| {
            if responder.candidate == Some(id) {
                responder.candidate = None;
            }
            if responder.proven == Some(id) {
                responder.proven = None;
            }
            responder.candidate.is_some() || responder.proven.is_some()
        });
        self.assembly.retire_session(id);
        let retired_ingress: Vec<_> = self
            .incoming
            .iter()
            .filter_map(|(key, incoming)| {
                (key.session == id || incoming.path.path().session() == id).then_some(*key)
            })
            .collect();
        for key in retired_ingress {
            if !key.reply {
                self.assembly.cancel_request(key);
            }
            if let Some(completion) = self.remove_ingress(key) {
                self.retired_completions.push(completion);
            }
        }
        self.incoming.release_excess_capacity();
        self.pending_origins.retain(|key, _| key.session != id);
        let keys = self
            .outgoing
            .keys()
            .filter(|key| key.session == id)
            .copied()
            .collect::<Vec<_>>();
        for key in keys {
            if self.reply_owner_survives_send_retirement(key, now) {
                // The dead session ID remains only as the original owner
                // key. No frame or send slot can use it after reclamation.
                self.release_outgoing_body(key);
                continue;
            }
            if let Some(outgoing) = self.remove_outgoing(key) {
                if let Some(events) = &mut self.observations {
                    events.push(outgoing.observe(key, "mover_retired", "session_expired"));
                }
                self.retired_completions
                    .extend(abandoned_send(outgoing.metadata, outgoing.reply));
            }
        }
    }
    fn reply_owner_survives_send_retirement(&self, key: MessageKey, now: Duration) -> bool {
        let outgoing = &self.outgoing[&key];
        if key.reply || outgoing.reply_refused || request_expired(outgoing.born, now) {
            return false;
        }
        matches!(
            outgoing.outcome,
            Some(NetworkOutcome::FinalDelivered | NetworkOutcome::IntermediateAccepted { .. })
        ) || self.has_live_reply(key, now, |reply| reply.session != key.session)
    }

    fn has_live_reply(
        &self,
        key: MessageKey,
        now: Duration,
        on: impl Fn(&MessageKey) -> bool,
    ) -> bool {
        self.incoming.iter().any(|(reply, incoming)| {
            incoming.reply_to.is_some_and(|owner| owner.request == key)
                && on(reply)
                && (self.assembly.pending(reply) || self.assembly.dispatch_pending(reply))
                && self
                    .sessions
                    .get(&reply.session)
                    .is_some_and(|session| session.is_current(now))
        })
    }
    fn owns_initial_round(&self, metadata: NetworkMetadata, round: u64) -> bool {
        self.attempt_owners
            .get(&metadata.request)
            .is_some_and(|owner| owner.metadata == metadata)
            && self.latest_round(metadata.request, round)
    }

    fn latest_round(&self, token: RequestToken, round: u64) -> bool {
        self.rounds
            .get(&token)
            .is_some_and(|(next, _)| round.checked_add(1) == Some(*next))
    }

    fn record_failed_reach(
        &mut self,
        metadata: NetworkMetadata,
        round: u64,
        born: Option<Duration>,
    ) {
        if self.latest_round(metadata.request, round)
            && let Some(owner) = self.attempt_owners.get_mut(&metadata.request)
            && owner.owns_route(metadata)
            && owner.reach.is_some()
        {
            owner.failed = Some(metadata);
            owner.recovery_born = owner.recovery_born.or(owner.get_born()).or(born);
        }
    }

    fn retry_superseded(&self, queued: &Queued) -> bool {
        // The queue owns the work now. Aging out lookup-only tracking is not
        // itself a replacement; an explicitly newer round is.
        queued.retry_born.is_some()
            && self
                .rounds
                .get(&queued.metadata.request)
                .is_some_and(|(next, _)| queued.wire.round.saturating_add(1) < *next)
    }

    fn queued_lifetime_born(&self, queued: &Queued) -> Option<Duration> {
        if let Some(relay) = queued.relay {
            return Some(relay.birth.at);
        }
        let owner = self.attempt_owners.get(&queued.metadata.request)?;
        if queued.wire.reply || !owner.owns_route(queued.metadata) {
            return None;
        }
        owner.recovery_born.or_else(|| {
            queued
                .get_shelf
                .filter(|shelf| owner.owns_get(queued.metadata, *shelf))?;
            owner.get_born()
        })
    }

    fn queued_lifetime_expired(&self, queued: &Queued, now: Duration) -> bool {
        self.queued_lifetime_born(queued)
            .is_some_and(|born| request_expired(born, now))
    }

    fn queued_first_promotions(&self) -> HashSet<RequestToken> {
        self.queued
            .iter()
            .filter(|queued| {
                queued.origin.initial_request
                    && queued.retry_born.is_none()
                    && self.queued_lifetime_born(queued).is_none()
                    && self.owns_initial_round(queued.metadata, queued.wire.round)
            })
            .map(|queued| queued.metadata.request)
            .collect()
    }

    fn promotion_born(&mut self, queued: &Queued, now: Duration) -> Duration {
        let inherited = self.queued_lifetime_born(queued).or(queued.retry_born);
        let born = inherited.unwrap_or(now);
        if inherited.is_none()
            && queued.origin.initial_request
            && self.owns_initial_round(queued.metadata, queued.wire.round)
        {
            let token = queued.metadata.request;
            self.attempt_owners
                .get_mut(&token)
                .expect("owned request")
                .last = born;
            self.rounds.get_mut(&token).expect("owned round").1 = born;
        }
        if let Some(shelf) = queued.get_shelf
            && let Some(owner) = self.attempt_owners.get_mut(&queued.metadata.request)
            && owner.owns_get(queued.metadata, shelf)
            && let Some(get) = &mut owner.get
        {
            return *get.born.get_or_insert(born);
        }
        born
    }

    fn requeue_unadmitted(&mut self, key: MessageKey, outgoing: &mut Outbound) -> bool {
        if outgoing.metadata.path != NetworkPath::Direct
            || outgoing.redialed
            || !outgoing.origin.initial_request
            || outgoing.outcome.is_some()
            || !self.owns_initial_round(outgoing.metadata, key.round)
            || self
                .sessions
                .get(&key.session)
                .is_none_or(|session| session.peer() != outgoing.target)
        {
            return false;
        }
        let Some(send) = outgoing.send.take().filter(|send| !send.admitted) else {
            return false;
        };
        let Some(body) = send.window.into_unsent_body() else {
            return false;
        };
        let Ok(body) = BoundedBytes::new(body, ByteLimit(REASSEMBLY_BYTES)) else {
            return false;
        };
        // An opener may have reserved receiver state. Only this unsent body
        // moves; the peer's assembly and replay record remain its own.
        self.mark_session_route_stale(key.session, outgoing.target);
        self.queued_bytes += body.len();
        self.queued.push_back(Queued {
            served: std::mem::take(&mut outgoing.served),
            metadata: outgoing.metadata,
            open: outgoing.open.clone(),
            body,
            wire: PendingKey {
                target: outgoing.target,
                token: key.token,
                reply: key.reply,
                round: key.round,
            },
            reply_path: None,
            reply_ingress: None,
            priority_delayed: false,
            result_proof: outgoing.result_proof,
            relay: outgoing.relay,
            origin: outgoing.origin,
            get_shelf: self
                .attempt_owners
                .get(&outgoing.metadata.request)
                .and_then(|owner| owner.get)
                .map(|get| get.shelf),
            retry_born: Some(outgoing.born),
        });
        true
    }

    fn mark_session_route_stale(&mut self, session: [u8; 16], peer: SocketAddr) {
        // Keep the session installed for transfers and exact reply paths that
        // already own it; only fresh request selection excludes this route.
        self.stale_request_paths.insert((session, peer));
    }

    fn mark_silent_send_route_stale(&mut self, key: MessageKey, now: Duration) {
        let outgoing = &self.outgoing[&key];
        if outgoing.reply || outgoing.send.is_none() {
            return;
        }
        if let Some(session) = self.sessions.get(&key.session)
            && session.is_current(now)
            && session
                .last_inbound()
                .is_none_or(|at| at <= outgoing.phase_started)
        {
            self.mark_session_route_stale(key.session, session.peer());
        }
    }

    /// Explicit maintenance, after a driver drain or by a standalone caller.
    pub fn tick(&mut self, now: Duration) -> Result<MoverOutput, MoverError> {
        let mut expired_relays = Vec::new();
        for expired in self.assembly.expire(now) {
            expired_relays.extend(self.remove_ingress(expired));
        }
        let mut output = self.progress_sends(now)?;
        output
            .events
            .splice(0..0, expired_relays.into_iter().map(MoverEvent::Completion));
        Ok(output)
    }

    fn remove_ingress(&mut self, key: MessageKey) -> Option<NetworkCompletion> {
        self.retire_durable_grant(key);
        self.assembly.cancel_completed(key);
        self.relay_refusals.remove(&key);
        self.queued.retain(|work| {
            if work.reply_ingress == Some(key) {
                self.queued_bytes -= work.body.len();
                false
            } else {
                true
            }
        });
        let abandoned = self.relay_successor(key).and_then(|slot| {
            let metadata = match slot {
                RelaySlot::Queued(index) => self.queued[index].metadata,
                RelaySlot::Outgoing(outbound) => self.outgoing[&outbound].metadata,
            };
            self.retire_relay_slot(slot);
            abandoned_send(metadata, false)
        });
        self.incoming.remove(&key);
        abandoned
    }

    fn retire_durable_grant(&mut self, key: MessageKey) {
        if self.durable_ingress == Some(key) {
            self.durable_ingress = None;
            self.durable_reply_grant = None;
        } else if self
            .durable_reply_grant
            .as_ref()
            .is_some_and(|grant| grant.ingress == key)
        {
            self.durable_reply_grant = None;
        }
    }

    // Called by tick, or by standalone ingest to respond promptly. The
    // driver's datagram-application path must not run this timer pass.
    fn progress_sends(&mut self, now: Duration) -> Result<MoverOutput, MoverError> {
        if self.socket.is_none() {
            return Err(MoverError::Offline);
        }
        let mut output = MoverOutput::default();
        self.reclaim_sessions(now);
        let rto = retransmission_timeout(Duration::ZERO);
        // While core resolves a replacement, no wire round owns this cut.
        // Return it on the failed path so only that still-waiting reach can close.
        for (token, owner) in &mut self.attempt_owners {
            if owner
                .recovery_born
                .is_some_and(|born| request_expired(born, now))
                && let Some(metadata) = owner.failed.take()
            {
                let round = self
                    .rounds
                    .get(token)
                    .and_then(|(next, _)| next.checked_sub(1));
                if self.queued.iter().any(|queued| {
                    queued.metadata.request == *token
                        && !queued.wire.reply
                        && Some(queued.wire.round) == round
                }) || self.outgoing.iter().any(|(key, outgoing)| {
                    outgoing.metadata.request == *token && !key.reply && Some(key.round) == round
                }) {
                    // That transfer reports its own lifetime expiration.
                    continue;
                }
                output
                    .events
                    .extend(abandoned_send(metadata, false).map(MoverEvent::Completion));
            }
        }
        let first_promotions = self.queued_first_promotions();
        self.rounds.retain(|token, (_, last)| {
            !request_expired(*last, now)
                || first_promotions.contains(token)
                || self
                    .attempt_owners
                    .get(token)
                    .is_some_and(|owner| owner.get.is_some())
        });
        self.attempt_owners.retain(|token, owner| {
            owner.get.is_some()
                || !request_expired(owner.last, now)
                || first_promotions.contains(token)
                || owner
                    .recovery_born
                    .is_some_and(|born| !request_expired(born, now))
        });
        let mut failed = Vec::new();
        for (peer, attempt) in &mut self.handshakes {
            if attempt
                .last
                .is_some_and(|last| now >= last && now - last < rto)
            {
                continue;
            }
            if attempt.attempts > MOVER_RETRIES {
                failed.push(*peer);
                continue;
            }
            let frame = if let Some(confirm) = &attempt.confirm {
                confirm.clone()
            } else {
                attempt
                    .initiator
                    .as_ref()
                    .ok_or(MoverError::InvalidState)?
                    .hello()
                    .clone()
            };
            if let Some(events) = &mut self.observations {
                events.push(RequestObservation {
                    session: Some(frame.session),
                    occupied: Some(usize::from(attempt.attempts) + 1),
                    bound: Some(usize::from(MOVER_RETRIES) + 1),
                    ..RequestObservation::new(
                        "handshake_attempt",
                        if frame.kind == FrameKind::Hello {
                            "hello"
                        } else {
                            "confirm"
                        },
                        *peer,
                        self.owner.map(|(ctx, _)| ctx),
                    )
                });
            }
            output.packet(*peer, frame)?;
            attempt.attempts += 1;
            attempt.last = Some(now);
        }
        for peer in failed {
            let attempt = self.handshakes.remove(&peer);
            let session = self
                .observations
                .as_ref()
                .and(attempt.as_ref())
                .and_then(|attempt| {
                    attempt
                        .confirm
                        .as_ref()
                        .map(|frame| frame.session)
                        .or_else(|| {
                            attempt
                                .initiator
                                .as_ref()
                                .map(|initiator| initiator.hello().session)
                        })
                });
            drop(attempt);
            if let Some(events) = &mut self.observations {
                events.push(RequestObservation {
                    session,
                    ..RequestObservation::new(
                        "handshake_expired",
                        "retries",
                        peer,
                        self.owner.map(|(ctx, _)| ctx),
                    )
                });
            }
            let mut keep = VecDeque::new();
            while let Some(queued) = self.queued.pop_front() {
                let target = queued.wire.target;
                let defer_retry_to_promotion = queued.retry_born.is_some()
                    && (queued.retry_expired(now)
                        || self.retry_superseded(&queued)
                        || self
                            .queued_key(&queued, now)
                            .is_some_and(|key| self.has_session_budget(key.session)));
                let lifetime_left = !self.queued_lifetime_expired(&queued, now);
                let request_route = queued.reply_path.is_none();
                if target == peer && request_route && !defer_retry_to_promotion && lifetime_left {
                    self.queued_bytes -= queued.body.len();
                    if let Some(events) = &mut self.observations {
                        events.push(queued.observe("mover_retired", "handshake_expired", session));
                    }
                    self.record_failed_reach(queued.metadata, queued.wire.round, queued.retry_born);
                    output
                        .events
                        .push(MoverEvent::Completion(NetworkCompletion {
                            metadata: queued.metadata,
                            outcome: delivery_verdict(request_route, lifetime_left),
                        }));
                } else {
                    keep.push_back(queued);
                }
            }
            self.queued = keep;
            let refused = self
                .pending_origins
                .iter()
                .filter_map(|(key, pending)| {
                    (pending.probe.origin().pointer == peer).then_some(*key)
                })
                .collect::<Vec<_>>();
            for key in refused {
                if let Some(pending) = self.pending_origins.remove(&key) {
                    output.append(self.refuse_open(key, pending.metadata.origin.id, now)?);
                }
            }
        }
        self.reset_slot_refusal_if_room();
        let mut wait = VecDeque::new();
        while let Some(mut queued) = self.queued.pop_front() {
            if queued.retry_expired(now) || self.queued_lifetime_expired(&queued, now) {
                if let Some(key) = queued.reply_ingress {
                    self.assembly.release_request(key);
                }
                self.queued_bytes -= queued.body.len();
                output.events.extend(
                    abandoned_send(queued.metadata, queued.wire.reply).map(MoverEvent::Completion),
                );
                continue;
            }
            if self.retry_superseded(&queued) {
                self.queued_bytes -= queued.body.len();
                continue;
            }
            let target = queued.wire.target;
            let key = self.queued_key(&queued, now);
            // A pending route can acquire a concrete key only now. Recheck
            // against the owner first, even if this session cannot admit more.
            if let Some(key) = key
                && let Some(original) = self.outgoing.get(&key)
            {
                if let Some(events) = &mut self.observations {
                    events.push(queued.observe(
                        "mover_reused",
                        "promotion_collision",
                        Some(key.session),
                    ));
                }
                self.queued_bytes -= queued.body.len();
                output.events.push(MoverEvent::TransferAdmission(
                    original.collision(key, &queued),
                ));
                if let Some(key) = queued.reply_ingress {
                    self.assembly.release_request(key);
                }
                continue;
            }
            let Some(key) = key.filter(|key| self.can_promote(key.session)) else {
                if let Some(path) = queued.reply_path {
                    if key.is_some() {
                        wait.push_back(queued);
                        continue;
                    }
                    self.queued_bytes -= queued.body.len();
                    if let Some(key) = queued.reply_ingress {
                        self.assembly.release_request(key);
                    }
                    if let Some(events) = &mut self.observations {
                        events.push(queued.observe(
                            "mover_retired",
                            "reply_session_unavailable",
                            Some(path.session()),
                        ));
                    }
                    continue;
                }
                if let Some(key) = key {
                    if !queued.priority_delayed
                        && queued.open.forwarded_for.is_none()
                        && let Some(events) = &mut self.observations
                    {
                        events.push(
                            queued
                                .observe("mover_queued", "outbound_budget", Some(key.session))
                                .occupancy(self.outgoing_active, MAX_SESSION_MESSAGES),
                        );
                    }
                    queued.priority_delayed = true;
                    wait.push_back(queued);
                    continue;
                }
                let route = if queued.origin.initial_request {
                    self.try_ensure_send_route(target, Some(&queued), now)
                } else {
                    self.try_ensure_handshake(target, now)
                };
                let (ensured, reason) = match route {
                    Ok(ensured) => (ensured, "session_slots"),
                    Err(_) if queued.retry_born.is_some() => (false, "handshake_error"),
                    Err(error) => {
                        wait.push_back(queued);
                        wait.append(&mut self.queued);
                        self.queued = wait;
                        return Err(error);
                    }
                };
                if ensured {
                    wait.push_back(queued);
                } else {
                    self.queued_bytes -= queued.body.len();
                    let occupied = self.session_slots_occupied();
                    if let Some(events) = &mut self.observations {
                        events.push(
                            queued
                                .observe("mover_retired", reason, key.map(|key| key.session))
                                .occupancy(occupied, MAX_SESSIONS),
                        );
                    }
                    output.events.extend(
                        abandoned_send(queued.metadata, queued.wire.reply)
                            .map(MoverEvent::Completion),
                    );
                }
                continue;
            };
            let rtt = self
                .sessions
                .get(&key.session)
                .ok_or(MoverError::Unvalidated)?
                .rtt();
            let window = SendWindow::new(queued.body.as_slice(), rtt)?;
            if let Some(key) = queued.reply_ingress {
                self.assembly.release_request(key);
            }
            self.queued_bytes -= queued.body.len();
            self.outgoing_bytes += queued.body.len();
            self.outgoing_active += 1;
            let active = self.session_sent.entry(key.session).or_default();
            *active += 1;
            if let Some(events) = &mut self.observations {
                events.push(
                    queued
                        .observe("transfer_reserved", "session_available", Some(key.session))
                        .occupancy(*active, MAX_SESSION_MESSAGES),
                );
            }
            let born = self.promotion_born(&queued, now);
            self.outgoing.insert(
                key,
                Outbound {
                    served: queued.served,
                    metadata: queued.metadata,
                    open: queued.open,
                    target,
                    origin: queued.origin,
                    body_digest: hash_local(LocalHashPurpose::TransferBody, queued.body.as_slice()),
                    send: Some(SendState {
                        window,
                        admitted: false,
                        open_last: None,
                        open_attempts: 0,
                    }),
                    reply: key.reply,
                    outcome: None,
                    reply_refused: false,
                    result_proof: queued.result_proof,
                    relay: queued.relay,
                    endpoint_paths: Vec::new(),
                    born,
                    phase_started: now,
                    redialed: queued.retry_born.is_some(),
                },
            );
        }
        self.queued = wait;
        let mut open_exhausted = Vec::new();
        let mut retired = Vec::new();
        let mut retire = |key, reason, outcome| retired.push((key, reason, outcome));
        for (key, outgoing) in &mut self.outgoing {
            if request_expired(outgoing.born, now) {
                retire(*key, "request_lifetime", delivery_verdict(false, false));
                continue;
            }
            if let Some((reason, outcome)) = outgoing.ack_retirement() {
                retire(*key, reason, outcome);
                continue;
            }
            let Some(send) = &mut outgoing.send else {
                continue;
            };
            let session = self
                .sessions
                .get_mut(&key.session)
                .ok_or(MoverError::Unvalidated)?;
            let rto = retransmission_timeout(session.rtt());
            if !send.admitted {
                if send
                    .open_last
                    .is_some_and(|last| now >= last && now - last < rto)
                {
                    continue;
                }
                if send.open_attempts > MOVER_RETRIES {
                    open_exhausted.push(*key);
                    continue;
                }
                let kind = if outgoing.reply {
                    FrameKind::ReplyOpen
                } else {
                    FrameKind::RequestOpen
                };
                let frame = session.control(
                    kind,
                    key.token,
                    outgoing.open.encode_reply(outgoing.result_proof)?,
                    now,
                )?;
                output.packet(session.peer(), frame)?;
                send.open_attempts += 1;
                send.open_last = Some(now);
                continue;
            }
            let parts = match send.window.poll(now) {
                Ok(parts) => parts,
                Err(MoverError::Exhausted) => {
                    retire(*key, "part_retries", NetworkOutcome::DirectUnreachable);
                    continue;
                }
                Err(error) => return Err(error),
            };
            for part in parts {
                let mut payload = key.round.to_be_bytes().to_vec();
                payload.extend(part.bytes);
                let frame = Frame {
                    kind: if outgoing.reply {
                        FrameKind::ReplyPart
                    } else {
                        FrameKind::RequestPart
                    },
                    session: key.session,
                    sequence: 0,
                    token: key.token,
                    part_index: part.index,
                    part_count: part.count,
                    payload,
                    mac: None,
                };
                let frame = session.sign_frame(frame, now)?;
                output.packet(session.peer(), frame)?;
            }
            if send.window.complete() {
                // Re-open asks for the receiver's cached acceptance receipt if
                // final delivery was lost; never manufacture it from part ACKs.
                if send
                    .open_last
                    .is_none_or(|last| now >= last && now - last >= rto)
                {
                    if send.open_attempts > MOVER_RETRIES {
                        retire(*key, "delivery_retries", NetworkOutcome::DirectUnreachable);
                        continue;
                    }
                    let kind = if outgoing.reply {
                        FrameKind::ReplyOpen
                    } else {
                        FrameKind::RequestOpen
                    };
                    let frame = session.control(
                        kind,
                        key.token,
                        outgoing.open.encode_reply(outgoing.result_proof)?,
                        now,
                    )?;
                    output.packet(session.peer(), frame)?;
                    send.open_attempts += 1;
                    send.open_last = Some(now);
                }
            }
        }
        for key in open_exhausted {
            self.retire_unadmitted_send(key, now, &mut output);
        }
        for (key, reason, outcome) in retired {
            if matches!(
                reason,
                "part_retries" | "delivery_retries" | "request_lifetime"
            ) {
                self.mark_silent_send_route_stale(key, now);
            }
            if outcome == NetworkOutcome::RelayHopHandedOff {
                self.finish_acknowledged(key, "relay_hop_handed_off", outcome, &mut output);
            } else if outcome == NetworkOutcome::DirectUnreachable {
                self.retire_failed_send(key, Some(reason), now, &mut output);
            } else {
                self.retire_send(key, Some(reason), outcome, &mut output);
            }
        }
        // Fresh work can wait longer than an active request lives. Keep its
        // exact admission tracking until promotion, without renewing queued
        // continuations or redials at their original lifetime cut.
        let first_promotions = self.queued_first_promotions();
        self.attempt_owners.retain(|token, owner| {
            !request_expired(owner.last, now)
                || first_promotions.contains(token)
                || owner
                    .recovery_born
                    .is_some_and(|born| !request_expired(born, now))
                || match owner.get {
                    Some(GetLifetime {
                        born: Some(born), ..
                    }) => !request_expired(born, now),
                    Some(GetLifetime { shelf, born: None }) => self.queued.iter().any(|queued| {
                        queued.metadata.request == *token
                            && queued.get_shelf == Some(shelf)
                            && owner.owns_get(queued.metadata, shelf)
                    }),
                    None => false,
                }
        });
        self.rounds.retain(|token, (_, last)| {
            !request_expired(*last, now)
                || first_promotions.contains(token)
                || self
                    .attempt_owners
                    .get(token)
                    .is_some_and(|owner| owner.get.is_some())
        });
        let origin_tokens = self.pending_origins.keys().copied().collect::<Vec<_>>();
        for token in origin_tokens {
            let pointer = self.pending_origins[&token].probe.origin().pointer;
            let Some(id) = self.session_id(pointer, now) else {
                continue;
            };
            let rto = retransmission_timeout(
                self.sessions.get(&id).ok_or(MoverError::Unvalidated)?.rtt(),
            );
            let pending = self
                .pending_origins
                .get_mut(&token)
                .ok_or(MoverError::UnknownRequest)?;
            if pending
                .last
                .is_some_and(|last| now >= last && now - last < rto)
            {
                continue;
            }
            if pending.attempts > MOVER_RETRIES {
                let metadata = pending.metadata;
                self.pending_origins.remove(&token);
                output.append(self.refuse_open(token, metadata.origin.id, now)?);
                continue;
            }
            let frame = self
                .sessions
                .get_mut(&id)
                .ok_or(MoverError::Unvalidated)?
                .control(
                    FrameKind::OriginChallenge,
                    token.token,
                    pending.probe.payload(),
                    now,
                )?;
            output.packet(pointer, frame)?;
            pending.last = Some(now);
            pending.attempts += 1;
        }
        // Keep pending retirements owned until send progression succeeds, and
        // report them before outcomes produced by that progression.
        if !self.invalidations.is_empty() || !self.retired_completions.is_empty() {
            let mut events = self.take_session_events();
            events.extend(
                self.retired_completions
                    .drain(..)
                    .map(MoverEvent::Completion),
            );
            events.append(&mut output.events);
            output.events = events;
        }
        Ok(output)
    }
    fn retire_send(
        &mut self,
        key: MessageKey,
        reason: Option<&'static str>,
        outcome: NetworkOutcome,
        output: &mut MoverOutput,
    ) {
        if let Some(outgoing) = self.remove_outgoing(key) {
            if outgoing.reply
                && outgoing.ack_retirement().is_some()
                && let Some(served) = &mut self.served
            {
                served.extend(outgoing.served.iter().copied());
            }
            if let (Some(events), Some(reason)) = (&mut self.observations, reason) {
                events.push(outgoing.observe(key, "mover_retired", reason));
            }
            if !outgoing.reply {
                output
                    .events
                    .push(MoverEvent::Completion(NetworkCompletion {
                        metadata: outgoing.metadata,
                        outcome,
                    }));
            }
        }
    }

    fn finish_acknowledged(
        &mut self,
        key: MessageKey,
        reason: &'static str,
        outcome: NetworkOutcome,
        output: &mut MoverOutput,
    ) {
        if let Some(relay) = self.outgoing.get(&key).and_then(|outgoing| outgoing.relay) {
            let outgoing = &self.outgoing[&key];
            let metadata = outgoing.metadata;
            if let Some(events) = &mut self.observations {
                events.push(outgoing.observe(key, "mover_send_released", reason));
            }
            if relay.signal {
                // WAKE has no semantic result to return. The acknowledged
                // egress releases ingress; a failed egress leaves it for
                // the ordinary fallback or upstream refusal instead.
                self.close_relay_ingress(relay.ingress);
            } else {
                self.release_outgoing_body(key);
            }
            output
                .events
                .push(MoverEvent::Completion(NetworkCompletion {
                    metadata,
                    outcome,
                }));
        } else {
            self.retire_send(key, Some(reason), outcome, output);
        }
    }

    fn retire_failed_send(
        &mut self,
        key: MessageKey,
        reason: Option<&'static str>,
        now: Duration,
        output: &mut MoverOutput,
    ) {
        if self.reply_owner_survives_send_retirement(key, now) {
            self.release_outgoing_body(key);
            return;
        }
        let original = &self.outgoing[&key];
        let metadata = original.metadata;
        let outcome = self.exhausted_send_verdict(key, now);
        if outcome == NetworkOutcome::DirectUnreachable {
            self.record_failed_reach(metadata, key.round, Some(original.born));
        }
        self.retire_send(key, reason, outcome, output);
    }

    fn exhausted_send_verdict(&self, key: MessageKey, now: Duration) -> NetworkOutcome {
        let outgoing = &self.outgoing[&key];
        let metadata = outgoing.metadata;
        let local_owner = self.latest_round(metadata.request, key.round)
            && self
                .attempt_owners
                .get(&metadata.request)
                .is_some_and(|owner| owner.owns_route(metadata));
        let relay_owner = outgoing.relay.is_some_and(|relay| {
            self.is_live_path(relay.upstream, now)
                && self
                    .incoming
                    .get(&relay.ingress)
                    .is_some_and(|incoming| !incoming.relay_closed)
        });
        let can_recover = !outgoing.reply
            && outgoing.outcome.is_none()
            && !self.has_live_reply(key, now, |reply| reply.session == key.session)
            && (local_owner || relay_owner);
        delivery_verdict(can_recover, !request_expired(outgoing.born, now))
    }

    fn retire_unadmitted_send(&mut self, key: MessageKey, now: Duration, output: &mut MoverOutput) {
        let outcome = self.exhausted_send_verdict(key, now);
        let Some(mut outgoing) = self.remove_outgoing(key) else {
            return;
        };
        let moved = self.requeue_unadmitted(key, &mut outgoing);
        if let Some(events) = &mut self.observations {
            let stage = if moved {
                "mover_reresolved"
            } else {
                "mover_retired"
            };
            events.push(outgoing.observe(key, stage, "open_retries"));
        }
        if !moved && !outgoing.reply {
            if outcome == NetworkOutcome::DirectUnreachable {
                self.record_failed_reach(outgoing.metadata, key.round, Some(outgoing.born));
            }
            output
                .events
                .push(MoverEvent::Completion(NetworkCompletion {
                    metadata: outgoing.metadata,
                    outcome,
                }));
        }
    }
    fn release_outgoing_body(&mut self, key: MessageKey) {
        if let Some(outgoing) = self.outgoing.get_mut(&key)
            && outgoing.send.take().is_some()
        {
            let bytes = outgoing.open.body_bytes;
            self.release_send_slot(key.session, bytes);
        }
    }
    fn remove_outgoing(&mut self, key: MessageKey) -> Option<Outbound> {
        let outgoing = self.outgoing.remove(&key)?;
        if outgoing.send.is_some() {
            self.release_send_slot(key.session, outgoing.open.body_bytes);
        }
        if !key.reply {
            self.retire_partial_replies(key);
        }
        Some(outgoing)
    }
    fn retire_partial_replies(&mut self, request: MessageKey) {
        for reply in self.assembly.retire_replies_to(request) {
            self.retire_durable_grant(reply);
            self.incoming.remove(&reply);
        }
    }
    fn release_send_slot(&mut self, session: [u8; 16], bytes: usize) {
        self.outgoing_bytes -= bytes;
        self.outgoing_active -= 1;
        let active = self.session_sent.get_mut(&session).unwrap();
        *active -= 1;
        if *active == 0 {
            self.session_sent.remove(&session);
        }
    }
    pub fn next_deadline(&self, now: Duration) -> Option<Duration> {
        self.socket.as_ref()?;
        let rto = retransmission_timeout(Duration::ZERO);
        let handshake = self
            .handshakes
            .values()
            .map(|h| h.last.and_then(|last| last.checked_add(rto)).unwrap_or(now));
        let outgoing = self.outgoing.iter().filter_map(|(key, o)| {
            let expiry = o
                .born
                .checked_add(Duration::from_secs(REQUEST_LIFETIME_SECS))?;
            let progress = o.send.as_ref().and_then(|send| {
                let rto = retransmission_timeout(self.sessions.get(&key.session)?.rtt());
                if !send.admitted || send.window.complete() {
                    send.open_last
                        .and_then(|last| last.checked_add(rto))
                        .or(Some(now))
                } else {
                    send.window.next_deadline()
                }
            });
            Some(progress.map_or(expiry, |at| at.min(expiry)))
        });
        let origins = self.pending_origins.values().filter_map(|o| {
            let id = self.session_id(o.probe.origin().pointer, now)?;
            let rto = retransmission_timeout(self.sessions.get(&id)?.rtt());
            Some(o.last.and_then(|last| last.checked_add(rto)).unwrap_or(now))
        });
        let reroutes = self.queued.iter().filter_map(|queued| {
            if (queued.wire.reply || queued.priority_delayed)
                && !self.queued_lifetime_expired(queued, now)
                && self
                    .queued_key(queued, now)
                    .is_some_and(|key| self.can_promote(key.session))
            {
                return Some(now);
            }
            let born = queued.retry_born?;
            if !self.handshakes.contains_key(&queued.wire.target) {
                return Some(now);
            }
            born.checked_add(Duration::from_secs(REQUEST_LIFETIME_SECS))
        });
        let queued_lifetimes = self.queued.iter().filter_map(|queued| {
            self.queued_lifetime_born(queued)?
                .checked_add(Duration::from_secs(REQUEST_LIFETIME_SECS))
        });
        let failed_reaches = self.attempt_owners.values().filter_map(|owner| {
            owner.failed?;
            owner
                .recovery_born?
                .checked_add(Duration::from_secs(REQUEST_LIFETIME_SECS))
        });
        handshake
            .chain(outgoing)
            .chain(origins)
            .chain(reroutes)
            .chain(queued_lifetimes)
            .chain(failed_reaches)
            .chain(self.sessions.values().map(|session| {
                self.drain_deadline(session, now)
                    .map_or(session.expires_at(), |at| at.min(session.expires_at()))
            }))
            .chain(self.assembly.next_deadline())
            .min()
    }
}

fn request_verb(verb: &Verb) -> &'static str {
    match verb {
        Verb::Get { .. } => "GET",
        Verb::Data { .. } => "DATA",
        Verb::Deposit { .. } => "DEPOSIT",
        Verb::Register { .. } => "REGISTER",
        Verb::Index { .. } => "INDEX",
        Verb::Wake { .. } => "WAKE",
        Verb::FindNode { .. } => "FIND_NODE",
        Verb::Ping => "PING",
        Verb::Forward { .. } => "FORWARD",
    }
}

fn reply_verb(reply: &Response) -> &'static str {
    match reply {
        Response::Accepted => "ACCEPTED",
        Response::Refused { .. } => "REFUSED",
        Response::Nodes(_) => "NODES",
        Response::Listing { .. } => "LISTING",
        Response::Data(_) => "DATA",
        Response::RecognitionChallenge { .. } => "RECOGNITION_CHALLENGE",
        Response::Pong => "PONG",
    }
}

fn decode_direction(bytes: &[u8]) -> Result<bool, MoverError> {
    match bytes {
        [0] => Ok(false),
        [1] => Ok(true),
        _ => Err(MoverError::InvalidState),
    }
}

fn transfer_bytes(reply: bool, round: u64) -> Vec<u8> {
    let mut bytes = vec![u8::from(reply)];
    bytes.extend(round.to_be_bytes());
    bytes
}
pub(crate) fn decode_transfer(bytes: &[u8]) -> Result<(bool, u64), MoverError> {
    if bytes.len() != 9 {
        return Err(MoverError::InvalidState);
    }
    Ok((
        decode_direction(&bytes[..1])?,
        u64::from_be_bytes(
            bytes[1..]
                .try_into()
                .map_err(|_| MoverError::InvalidState)?,
        ),
    ))
}

#[cfg(test)]
#[path = "udp_load.rs"]
mod load;

#[cfg(test)]
mod reader_continuation_slot;

#[cfg(test)]
mod requester_custody;
#[cfg(test)]
mod routed_chain;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::provenance::CoreInput;

    mod outbound_waiting;
    mod session_capacity;

    const NOW: Duration = Duration::from_secs(1);

    #[test]
    fn delivery_verdict_requires_a_live_undelivered_route() {
        assert_eq!(
            delivery_verdict(true, true),
            NetworkOutcome::DirectUnreachable
        );
        assert_eq!(delivery_verdict(false, true), NetworkOutcome::GaveUp);
        assert_eq!(delivery_verdict(true, false), NetworkOutcome::GaveUp);
    }

    #[test]
    fn replacement_ends_delivered_reply_waits_but_preserves_undelivered_recovery() {
        assert_eq!(reopen_completion_outcome(true), NetworkOutcome::GaveUp);
        assert_eq!(
            reopen_completion_outcome(false),
            NetworkOutcome::DirectUnreachable
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn reopen_clears_sessions_and_completes_each_owned_attempt_once() {
        let (mut mover, metadata, old_session) = transfer_pair();
        let owner = mover.owner;
        let bind = mover.local_addr().unwrap();
        for (serial, recipient) in [
            (41, metadata.origin),
            (
                42,
                Peer {
                    pointer: "127.0.0.2:19001".parse().unwrap(),
                    id: [42; 32],
                },
            ),
        ] {
            mover
                .queue(
                    NetworkEnvelope {
                        metadata: NetworkMetadata {
                            request: RequestToken {
                                id: RequestId([serial; 32]),
                                ..metadata.request
                            },
                            origin: metadata.recipient,
                            recipient,
                            reverse_path: None,
                            origin_validation: OriginValidation::Unvalidated,
                            path: NetworkPath::Direct,
                        },
                        body: BoundedBytes::new(Verb::Ping.encode().unwrap(), ByteLimit(64))
                            .unwrap(),
                    },
                    NOW,
                )
                .unwrap();
        }
        mover.tick(NOW).unwrap();
        assert!(!mover.sessions.is_empty());
        assert!(!mover.handshakes.is_empty());
        assert_eq!(mover.reopen_socket().unwrap(), bind);
        assert_eq!(mover.owner, owner);
        assert!(
            mover.sessions.is_empty() && mover.handshakes.is_empty() && mover.queued.is_empty()
        );
        assert!(mover.outgoing.is_empty() && mover.incoming.iter().next().is_none());
        assert_eq!(
            (
                mover.queued_bytes,
                mover.outgoing_bytes,
                mover.outgoing_active
            ),
            (0, 0, 0)
        );
        let completions: Vec<_> = mover
            .take_recovery_events()
            .into_iter()
            .filter_map(|event| {
                if let MoverEvent::Completion(completion) = event {
                    Some(completion)
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(completions.len(), 2);
        let ids: HashSet<_> = completions
            .iter()
            .map(|completion| completion.metadata.request.id)
            .collect();
        assert_eq!(
            ids,
            HashSet::from([RequestId([41; 32]), RequestId([42; 32])])
        );
        assert!(
            completions
                .iter()
                .all(|completion| completion.outcome == NetworkOutcome::DirectUnreachable)
        );
        assert!(mover.take_recovery_events().is_empty());
        let (_, fresh_session) = seed_reply_test(&mut mover, NOW + Duration::from_secs(1));
        assert_ne!(fresh_session, old_session);
        assert_eq!(mover.sessions.len(), 1);
        assert_eq!(mover.owner, owner);
    }

    fn transfer_pair() -> (UdpMover, NetworkMetadata, [u8; 16]) {
        let mut mover = UdpMover::offline("127.0.0.1:0".parse().unwrap()).unwrap();
        mover.start().unwrap();
        let context = GenerationContext {
            ring: RingKey {
                connection: ConnectionId(1),
                family: AddressFamily::Ipv4,
            },
            generation: Generation(1),
        };
        mover.activate(context, [2; 32]).unwrap();
        let (metadata, session) = seed_reply_test(&mut mover, NOW);
        (mover, metadata, session)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn custody_same_session_waiting_replies_promote_one_at_a_time_in_order() {
        let (mut mover, a, session) = transfer_pair();
        let filler = |serial| NetworkEnvelope {
            metadata: NetworkMetadata {
                request: RequestToken {
                    id: RequestId([serial; 32]),
                    ..a.request
                },
                origin: a.recipient,
                recipient: a.origin,
                reverse_path: None,
                ..a
            },
            body: BoundedBytes::new(Verb::Ping.encode().unwrap(), ByteLimit(64)).unwrap(),
        };
        for serial in 10..73 {
            mover.queue(filler(serial), NOW).unwrap();
        }
        mover.tick(NOW).unwrap();
        // This local send was accepted before either reply. Its body remains
        // queued while both replies take the first available reservations.
        mover.queue(filler(73), NOW).unwrap();
        let mut b = a;
        b.request.id = RequestId([2; 32]);
        let path =
            ReversePath::direct(b.request, b.origin, &mover.sessions[&session], NOW).unwrap();
        b.reverse_path = Some(path.token());
        let key = |metadata: NetworkMetadata, reply, round| MessageKey {
            session,
            reply,
            token: metadata.request.id.0,
            round,
        };
        mover
            .incoming
            .insert(key(b, false, 7), delivered_request(b, path, 7, NOW))
            .unwrap();
        let initial_bytes = mover.outgoing_bytes;
        let overflow = key(filler(80).metadata, false, 0);
        assert_eq!(mover.outbound_transfers(), MAX_SESSION_MESSAGES);
        for ask in [a, b] {
            mover.queue(response(ask, Response::Pong), NOW).unwrap();
        }
        mover.queue(response(a, Response::Pong), NOW).unwrap();
        assert!(matches!(
            mover.queue(response(a, Response::Accepted), NOW),
            Err(MoverError::Conflict)
        ));
        mover.queue(filler(80), NOW).unwrap();
        assert_eq!(mover.outgoing_bytes, initial_bytes);
        assert_eq!(mover.queued.len(), 4);
        mover.tick(NOW).unwrap();
        assert!(mover.outgoing.contains_key(&key(a, true, 7)));
        assert_eq!(mover.outgoing_active, MAX_SESSION_MESSAGES);
        assert_eq!(mover.queued.len(), 3);
        assert!(
            mover.next_deadline(NOW).is_some_and(|next| next > NOW),
            "a blocked FIFO cannot spin"
        );
        let local = key(filler(73).metadata, false, 0);
        mover
            .remove_outgoing(key(filler(10).metadata, false, 0))
            .unwrap();
        assert_eq!(mover.next_deadline(NOW), Some(NOW));
        mover.tick(NOW).unwrap();
        assert!(mover.outgoing.contains_key(&key(b, true, 7)));
        assert!(!mover.outgoing.contains_key(&local));
        assert_eq!(mover.queued.len(), 2);
        assert_eq!(mover.outgoing_active, MAX_SESSION_MESSAGES);
        mover
            .remove_outgoing(key(filler(11).metadata, false, 0))
            .unwrap();
        mover.tick(NOW).unwrap();
        assert!(mover.outgoing.contains_key(&local));
        assert_eq!(mover.outgoing_active, MAX_SESSION_MESSAGES);
        assert_eq!(mover.session_sent[&session], MAX_SESSION_MESSAGES);
        assert!(!mover.outgoing.contains_key(&overflow));
        assert_eq!(mover.queued.len(), 1);
        mover
            .remove_outgoing(key(filler(12).metadata, false, 0))
            .unwrap();
        mover.tick(NOW).unwrap();
        assert!(mover.outgoing.contains_key(&overflow));
        assert_eq!(mover.outgoing_active, MAX_SESSION_MESSAGES);
        assert_eq!(mover.queued_bytes, 0);
        assert_eq!(mover.outgoing_bytes, initial_bytes + 2);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn custody_generated_reply_waits_past_request_assembly_cut() {
        let (mut mover, ask, session) = transfer_pair();
        let cut = NOW + Duration::from_secs(REQUEST_LIFETIME_SECS);
        let before = cut - Duration::from_millis(1);
        let (ingress, _) = mover.incoming.resolve(ask.reverse_path.unwrap()).unwrap();
        let ingress = *ingress;
        for serial in 10..74 {
            let filler = NetworkEnvelope {
                metadata: NetworkMetadata {
                    request: RequestToken {
                        id: RequestId([serial; 32]),
                        ..ask.request
                    },
                    origin: ask.recipient,
                    recipient: ask.origin,
                    reverse_path: None,
                    ..ask
                },
                body: BoundedBytes::new(Verb::Ping.encode().unwrap(), ByteLimit(64)).unwrap(),
            };
            mover.queue(filler, before).unwrap();
        }
        mover.tick(before).unwrap();
        assert_eq!(mover.outgoing_active, MAX_SESSION_MESSAGES);
        mover.reply_grant = Some(ReplyGrant {
            ingress,
            remaining: 2,
        });
        mover.queue(response(ask, Response::Pong), before).unwrap();
        mover.finish_ingress_dispatch();
        assert_eq!(mover.assembly.active_messages(), 1);
        assert_eq!(mover.queued_bytes, 2);

        mover.tick(cut).unwrap();
        assert!(mover.sessions[&session].is_current(cut));
        assert_eq!(mover.outgoing_active, MAX_SESSION_MESSAGES);
        assert_eq!(
            mover.queued_bytes, 2,
            "the old receive deadline cannot retire a generated reply"
        );
        assert_eq!(mover.assembly.active_messages(), 1);
        assert_eq!(mover.assembly.next_deadline(), None);

        let released = MessageKey {
            session,
            token: [10; 32],
            reply: false,
            round: 0,
        };
        mover.remove_outgoing(released).unwrap();
        let output = mover.tick(cut).unwrap();
        let [packet] = output.datagrams.as_slice() else {
            panic!("expected one promoted reply")
        };
        let frame = decode_frame(&packet.bytes).unwrap();
        assert_eq!(
            (frame.kind, frame.session, frame.token),
            (FrameKind::ReplyOpen, session, ingress.token)
        );
        assert_eq!(mover.queued_bytes, 0);
        assert_eq!(mover.assembly.active_messages(), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn r3_store_worker_authenticated_fifo_get_uses_only_unreserved_credit() {
        let (mut mover, metadata, session) = transfer_pair();
        let mut peer = Session::slot_fixture(session, metadata.origin.pointer, NOW);
        mover.sessions.insert(
            session,
            Session::slot_fixture(session, metadata.origin.pointer, NOW),
        );
        let mut ingress = |mover: &mut UdpMover, serial: u8, verb: Verb| {
            let metadata = NetworkMetadata {
                request: RequestToken {
                    id: RequestId([serial; 32]),
                    ..metadata.request
                },
                ..metadata
            };
            let bytes = verb.encode().unwrap();
            let key = MessageKey {
                session,
                token: metadata.request.id.0,
                reply: false,
                round: 0,
            };
            let path = ReversePath::direct(
                metadata.request,
                metadata.origin,
                &mover.sessions[&session],
                NOW,
            )
            .unwrap();
            mover
                .admit_incoming(
                    key,
                    IncomingOpen {
                        metadata,
                        open: MessageOpen {
                            sender_id: metadata.origin.id,
                            recipient_id: metadata.recipient.id,
                            forwarded_for: None,
                            carrier_id: None,
                            body_bytes: bytes.len(),
                            round: 0,
                        },
                        reply_to: None,
                        opened_at: NOW,
                        result_proof: None,
                    },
                    path,
                    NOW,
                )
                .unwrap();
            let mut payload = key.round.to_be_bytes().to_vec();
            payload.extend_from_slice(&bytes);
            let part = peer
                .sign_frame(
                    Frame {
                        kind: FrameKind::RequestPart,
                        session,
                        sequence: 0,
                        token: key.token,
                        part_index: 0,
                        part_count: 1,
                        payload,
                        mac: None,
                    },
                    NOW,
                )
                .unwrap()
                .encode()
                .unwrap();
            let received = mover
                .ingest_ready(&part, metadata.origin.pointer, 300, NOW)
                .unwrap();
            assert!(received.events.is_empty());
            assert_eq!(
                decode_frame(&received.datagrams[0].bytes).unwrap().kind,
                FrameKind::SelectiveAck
            );
            key
        };
        let earlier = ingress(&mut mover, 91, Verb::Ping);
        let output = mover.dispatch_ingress(2, NOW).unwrap().unwrap();
        let [MoverEvent::Network(earlier_input)] = output.events.as_slice() else {
            panic!("missing earlier ingress")
        };
        let earlier_metadata = earlier_input.metadata;
        let deadline = NOW.saturating_add(Duration::from_secs(REQUEST_LIFETIME_SECS));
        mover.hold_ingress_for_durable(earlier_metadata).unwrap();
        mover.finish_ingress_dispatch();
        assert_eq!(mover.assembly.active_messages(), 1);
        assert_eq!(mover.assembly.next_deadline(), Some(deadline));
        assert_eq!(mover.send_bytes_used(), 2);
        assert_eq!(mover.incoming.get(&earlier).unwrap().accepted, None);

        let request = ingress(
            &mut mover,
            92,
            Verb::Get {
                shelf: airgraph_wire::schema::Placement::new([0; 32], 0).unwrap(),
                recognition: airgraph_wire::recognition::Recognition::Fingerprint([0; 16]),
            },
        );
        assert_eq!(mover.completed_get().unwrap().0.request.id.0, request.token);
        let bound = Response::EMPTY_REFUSAL_BYTES;
        let filler = REASSEMBLY_BYTES - bound - 1;
        mover.queued_bytes += filler;
        assert!(mover.dispatch_ingress(bound, NOW).unwrap().is_none());
        assert_eq!(mover.assembly.active_messages(), 2);
        mover.queued_bytes -= filler;
        let output = mover.dispatch_ingress(bound, NOW).unwrap().unwrap();
        let [MoverEvent::Network(get)] = output.events.as_slice() else {
            panic!("missing GET ingress")
        };
        mover
            .queue(
                response(get.metadata, Response::Refused { closer: Vec::new() }),
                NOW,
            )
            .unwrap();
        let sent = mover.finish_request(get.metadata, true, NOW).unwrap();
        mover.finish_ingress_dispatch();
        assert_eq!(
            decode_frame(&sent.datagrams[0].bytes).unwrap().kind,
            FrameKind::FinalDelivered
        );
        assert_eq!(mover.incoming.get(&earlier).unwrap().accepted, None);
        assert_eq!(mover.reply_credit(earlier), 2);

        mover
            .queue(response(earlier_metadata, Response::Pong), NOW)
            .unwrap();
        let sent = mover.finish_durable_ingress(earlier_metadata, NOW).unwrap();
        assert_eq!(
            decode_frame(&sent.datagrams[0].bytes).unwrap().kind,
            FrameKind::FinalDelivered
        );
        assert_eq!(mover.reply_credit(earlier), 0);
        assert_eq!(mover.incoming.get(&earlier).unwrap().accepted, Some(true));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn custody_byte_block_keeps_ingress_charge_and_original_deadline() {
        for release in [true, false] {
            let (mut mover, mut metadata, session) = transfer_pair();
            mover.sessions.insert(
                session,
                Session::slot_fixture(session, metadata.origin.pointer, NOW),
            );
            metadata.request.id = RequestId([9; 32]);
            let bytes = Verb::Ping.encode().unwrap();
            let key = MessageKey {
                session,
                token: metadata.request.id.0,
                reply: false,
                round: 0,
            };
            let path = ReversePath::direct(
                metadata.request,
                metadata.origin,
                &mover.sessions[&session],
                NOW,
            )
            .unwrap();
            let open = MessageOpen {
                sender_id: metadata.origin.id,
                recipient_id: metadata.recipient.id,
                forwarded_for: None,
                carrier_id: None,
                body_bytes: bytes.len(),
                round: 0,
            };
            mover
                .admit_incoming(
                    key,
                    IncomingOpen {
                        metadata,
                        open,
                        reply_to: None,
                        opened_at: NOW,
                        result_proof: None,
                    },
                    path,
                    NOW,
                )
                .unwrap();
            let original_deadline = mover.assembly.next_deadline().unwrap();
            let mut payload = key.round.to_be_bytes().to_vec();
            payload.extend_from_slice(&bytes);
            let mut peer = Session::slot_fixture(session, metadata.origin.pointer, NOW);
            let part = peer
                .sign_frame(
                    Frame {
                        kind: FrameKind::RequestPart,
                        session,
                        sequence: 0,
                        token: key.token,
                        part_index: 0,
                        part_count: 1,
                        payload,
                        mac: None,
                    },
                    NOW,
                )
                .unwrap()
                .encode()
                .unwrap();
            mover.fill_queue_byte_budget_for_test();
            let receive = mover
                .ingest_ready(&part, metadata.origin.pointer, 300, NOW)
                .unwrap();
            assert!(receive.events.is_empty());
            assert_eq!(
                decode_frame(&receive.datagrams[0].bytes).unwrap().kind,
                FrameKind::SelectiveAck
            );
            assert!(mover.dispatch_ingress(2, NOW).unwrap().is_none());
            assert_eq!(mover.assembly.reserved_bytes(), bytes.len());
            assert_eq!(mover.assembly.active_messages(), 1);
            assert_eq!(mover.assembly.next_deadline(), Some(original_deadline));
            assert_eq!(mover.send_bytes_used(), REASSEMBLY_BYTES);
            if release {
                mover.queued_bytes -= 2;
                let output = mover.dispatch_ingress(2, NOW).unwrap().unwrap();
                let [MoverEvent::Network(input)] = output.events.as_slice() else {
                    panic!("exact PING not dispatched")
                };
                assert_eq!(input.body.as_slice(), bytes);
                assert_eq!(mover.assembly.reserved_bytes(), 0);
                mover
                    .queue(response(input.metadata, Response::Pong), NOW)
                    .unwrap();
                mover.finish_ingress_dispatch();
                assert_eq!(mover.send_bytes_used(), REASSEMBLY_BYTES);
                assert_eq!(mover.assembly.active_messages(), 1);
                // Restore the synthetic queued-byte filler to zero before
                // progressing the sole real send.
                mover.queued_bytes = 2;
                mover.tick(NOW).unwrap();
                assert_eq!(mover.outgoing_bytes, 2);
                assert_eq!(mover.assembly.active_messages(), 0);
            } else {
                mover.tick(original_deadline).unwrap();
                assert!(
                    mover
                        .dispatch_ingress(2, original_deadline)
                        .unwrap()
                        .is_none()
                );
                assert_eq!(mover.assembly.reserved_bytes(), 0);
                assert_eq!(mover.assembly.active_messages(), 0);
                assert!(!mover.incoming.contains_key(&key));
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn displaced_session_roles_settle_to_peer_baseline() {
        let mut mover = UdpMover::offline("127.0.0.1:0".parse().unwrap()).unwrap();
        mover.start().unwrap();
        let peer = "127.0.0.1:1701".parse().unwrap();
        let t = Duration::from_secs(1);
        let proven = [1; 16];
        let displaced = [2; 16];
        let candidate = [3; 16];
        mover.install_responder_session(Session::slot_fixture(proven, peer, t), t);
        mover.confirm_session_use(peer, proven, true, t);
        let baseline = mover.session_slots(t).slots.len();

        mover.install_responder_session(Session::slot_fixture(displaced, peer, t), t);
        mover.install_responder_session(Session::slot_fixture(candidate, peer, t), t);
        assert_eq!(mover.session_slots(t).slots.len(), baseline + 2);
        let deadline = mover.next_deadline(t).unwrap();
        mover.tick(deadline).unwrap();
        let occupied: Vec<_> = mover
            .session_slots(deadline)
            .slots
            .iter()
            .map(|s| s.id)
            .collect();
        assert_eq!(
            occupied,
            [proven, candidate],
            "only live selection roles may retain slots after drain"
        );

        mover.confirm_session_use(peer, candidate, true, deadline);
        let settled = mover.next_deadline(deadline).unwrap();
        mover.tick(settled).unwrap();
        let slots = mover.session_slots(settled).slots;
        assert_eq!(slots.len(), baseline);
        assert_eq!(slots[0].id, candidate);
    }

    #[tokio::test]
    async fn field_delivery_confirm_reclaims_oldest_idle_draining_session() {
        let (mut mover, ask, pinned) = transfer_pair();
        let local = mover.local_addr().unwrap();
        let peer = ask.origin.pointer;
        let incoming = "127.0.0.3:1700".parse().unwrap();
        let now = NOW + Duration::from_secs(1);
        let mut initiator = Initiator::begin(local, now).unwrap();
        let challenge = mover
            .ingest(&initiator.hello().encode().unwrap(), incoming, 300, now)
            .unwrap()
            .datagrams
            .pop()
            .unwrap();
        let confirm = initiator
            .accept_challenge(local, &decode_frame(&challenge.bytes).unwrap(), now)
            .unwrap()
            .encode()
            .unwrap();

        let same_peer = "127.0.0.2:1700".parse().unwrap();
        assert_ne!(peer, same_peer);
        for index in 1..MAX_SESSIONS {
            let id = [index as u8; 16];
            let born = NOW + Duration::from_millis(index as u64);
            mover.install_responder_session(Session::slot_fixture(id, same_peer, born), born);
        }
        assert_eq!(mover.session_slots_occupied(), MAX_SESSIONS);
        let ready = mover
            .ingest(&confirm, incoming, 300, now)
            .expect("valid CONFIRM can reuse an idle draining slot");
        assert_eq!(
            decode_frame(&ready.datagrams[0].bytes).unwrap().kind,
            FrameKind::Ready
        );
        assert_eq!(mover.session_slots_occupied(), MAX_SESSIONS);
        assert!(!mover.sessions.contains_key(&[1; 16]));
        assert!(mover.sessions.contains_key(&[2; 16]));
        assert!(mover.sessions.contains_key(&pinned));
        assert!(mover.sessions.contains_key(&[(MAX_SESSIONS - 1) as u8; 16]));
        assert!(mover.sessions.contains_key(&initiator.id()));
    }

    fn full_live_session_table() -> (UdpMover, [u8; 16], SocketAddr, Duration) {
        let (mut mover, _, pinned) = transfer_pair();
        let now = NOW + Duration::from_secs(1);
        for index in 1..MAX_SESSIONS {
            let peer = SocketAddr::from(([127, 0, 0, 2], 30000 + index as u16));
            let id = [index as u8; 16];
            let born = NOW + Duration::from_millis(if index == 3 { 2 } else { index as u64 });
            mover.install_responder_session(Session::slot_fixture(id, peer, born), born);
        }
        mover
            .sessions
            .get_mut(&[1; 16])
            .unwrap()
            .control(FrameKind::Ready, [0; 32], vec![], now)
            .unwrap();
        assert_eq!(mover.session_slots_occupied(), MAX_SESSIONS);
        let oldest_idle_peer = "127.0.0.2:30002".parse().unwrap();
        (mover, pinned, oldest_idle_peer, now)
    }

    fn assert_oldest_idle_session_evicted(mover: &UdpMover, pinned: [u8; 16], peer: SocketAddr) {
        assert_eq!(mover.session_slots_occupied(), MAX_SESSIONS);
        assert!(!mover.sessions.contains_key(&[2; 16]));
        assert!(!mover.peers.contains_key(&peer));
        assert!(!mover.responder.contains_key(&peer));
        assert!(mover.sessions.contains_key(&pinned));
        assert!(mover.sessions.contains_key(&[1; 16]));
        assert!(mover.sessions.contains_key(&[3; 16]));
    }

    #[tokio::test]
    async fn full_live_session_table_accepts_inbound_confirm_by_evicting_oldest_idle() {
        let (mut mover, pinned, oldest_idle_peer, now) = full_live_session_table();
        let local = mover.local_addr().unwrap();
        let incoming = "127.0.0.3:1700".parse().unwrap();
        let mut initiator = Initiator::begin(local, now).unwrap();
        let challenge = mover
            .ingest(&initiator.hello().encode().unwrap(), incoming, 300, now)
            .unwrap()
            .datagrams
            .pop()
            .unwrap();
        let confirm = initiator
            .accept_challenge(local, &decode_frame(&challenge.bytes).unwrap(), now)
            .unwrap()
            .encode()
            .unwrap();
        let ready = mover
            .ingest(&confirm, incoming, 300, now)
            .expect("valid CONFIRM can reclaim an idle established session");
        assert_eq!(
            decode_frame(&ready.datagrams[0].bytes).unwrap().kind,
            FrameKind::Ready
        );
        assert_eq!(mover.peers[&incoming], initiator.id());
        assert_oldest_idle_session_evicted(&mover, pinned, oldest_idle_peer);
    }

    #[tokio::test]
    async fn full_live_session_table_starts_outbound_handshake_by_evicting_oldest_idle() {
        let (mut mover, pinned, oldest_idle_peer, now) = full_live_session_table();
        let outgoing = "127.0.0.3:1700".parse().unwrap();
        assert!(mover.try_ensure_handshake(outgoing, now).unwrap());
        assert!(mover.handshakes.contains_key(&outgoing));
        assert_oldest_idle_session_evicted(&mover, pinned, oldest_idle_peer);
    }

    #[tokio::test]
    async fn session_capacity_trace_snapshots_once_per_full_episode() {
        let (mut mover, metadata, established) = transfer_pair();
        let context = metadata.request.context;
        let local = mover.local_addr().unwrap();
        let peers: Vec<_> = (0..MAX_SESSIONS - 1)
            .map(|offset| SocketAddr::from(([127, 0, 0, 2], 30000 + offset as u16)))
            .collect();
        for &peer in &peers {
            assert!(mover.try_ensure_handshake(peer, NOW).unwrap());
        }

        // Advance one reservation to Confirm, without delivering Ready.
        let confirming = peers[0];
        let hello = mover.handshakes[&confirming]
            .initiator
            .as_ref()
            .unwrap()
            .hello();
        let challenge = CookieJar::generate()
            .unwrap()
            .challenge(confirming, local, hello, 300)
            .unwrap();
        mover
            .ingest(&challenge.encode().unwrap(), confirming, 300, NOW)
            .unwrap();

        // A valid inbound Confirm needs another slot. The Hello is stateless.
        let incoming = "127.0.0.3:1700".parse().unwrap();
        let now = NOW + Duration::from_secs(1);
        let mut initiator = Initiator::begin(local, now).unwrap();
        let challenge = mover
            .ingest(&initiator.hello().encode().unwrap(), incoming, 300, now)
            .unwrap()
            .datagrams
            .pop()
            .unwrap();
        let confirm = initiator
            .accept_challenge(local, &decode_frame(&challenge.bytes).unwrap(), now)
            .unwrap()
            .encode()
            .unwrap();
        assert!(matches!(
            mover.ingest(&confirm, incoming, 300, now),
            Err(MoverError::Limit)
        ));
        assert!(mover.take_slot_refusal_snapshot().is_none());
        assert!(mover.take_observations().is_empty());

        mover.enable_observations();
        assert!(matches!(
            mover.ingest(&confirm, incoming, 300, now),
            Err(MoverError::Limit)
        ));
        let snapshot = mover.take_slot_refusal_snapshot().unwrap();
        assert_eq!(snapshot.context, Some(context));
        assert_eq!(snapshot.limit, MAX_SESSIONS);
        assert_eq!(snapshot.slots.len(), MAX_SESSIONS);
        assert!(snapshot.slots.iter().all(|slot| slot.age == now - NOW));
        assert!(snapshot.slots.iter().all(|slot| slot.pointer != incoming));
        assert!(
            snapshot.slots.iter().any(|slot| {
                slot.pointer == confirming && slot.state == SessionSlotState::Confirm
            })
        );
        assert!(snapshot.slots.iter().any(|slot| {
            slot.id == established
                && matches!(
                    slot.state,
                    SessionSlotState::Established {
                        preferred: true,
                        ..
                    }
                )
        }));
        assert_eq!(mover.session_slots(now), snapshot);
        assert!(matches!(
            mover.ingest(&confirm, incoming, 300, now),
            Err(MoverError::Limit)
        ));
        assert!(mover.take_slot_refusal_snapshot().is_none());
        let refusals = mover.take_observations();
        assert_eq!(refusals.len(), 2);
        assert!(refusals.iter().all(|fact| {
            fact.stage == "session_refused"
                && fact.reason == "session_slots"
                && fact.occupied == Some(MAX_SESSIONS)
                && fact.session == Some(initiator.id())
        }));

        // Expire the reservations via their normal retry deadlines, then fill
        // the same mover again. The next refusal has a new trace snapshot.
        for attempt in 0..=u64::from(MOVER_RETRIES) + 1 {
            mover.tick(now + Duration::from_secs(attempt)).unwrap();
        }
        assert!(mover.handshakes.is_empty());
        let later = now + Duration::from_secs(10);
        for &peer in &peers {
            assert!(mover.try_ensure_handshake(peer, later).unwrap());
        }
        assert!(!mover.try_ensure_handshake(incoming, later).unwrap());
        let next = mover.take_slot_refusal_snapshot().unwrap();
        assert_eq!(next.slots.len(), MAX_SESSIONS);
        assert_ne!(next, snapshot);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn r1_reply_expiry_retires_exact_owner_and_returns_capacity() {
        let (mut mover, _, session) = transfer_pair();
        let path = mover.sessions[&session].path(NOW).unwrap();
        // An independently validated return path need not be on the request
        // session, and a later round with the same token is a different owner.
        let owner = MessageKey {
            session: [19; 16],
            token: [21; 32],
            reply: false,
            round: 0,
        };
        let reply = MessageKey {
            session,
            reply: true,
            ..owner
        };
        let next = MessageKey { round: 1, ..reply };
        let other_owner = MessageKey { round: 1, ..owner };
        let request = MessageKey {
            session,
            token: [31; 32],
            ..owner
        };
        let assembly = &mut mover.assembly;
        assembly
            .admit_reply(reply, REASSEMBLY_BYTES - 1, path, NOW, owner)
            .unwrap();
        assembly
            .admit_reply(next, 1, path, NOW, other_owner)
            .unwrap();
        assert_eq!(assembly.reserved_bytes(), REASSEMBLY_BYTES);
        assert!(matches!(
            assembly.admit(request, 1, path, NOW, Duration::ZERO),
            Err(MoverError::Limit)
        ));
        let wrong_session = MessageKey { session, ..owner };
        assert!(assembly.retire_replies_to(wrong_session).is_empty());
        assert_eq!(assembly.reserved_bytes(), REASSEMBLY_BYTES);
        assert_eq!(assembly.retire_replies_to(owner), [reply]);
        assert_eq!(assembly.reserved_bytes(), 1);
        assert!(assembly.retire_replies_to(owner).is_empty());
        assert!(matches!(
            assembly.admit_reply(reply, 1, path, NOW, other_owner),
            Err(MoverError::Replay)
        ));
        assembly
            .admit(request, REASSEMBLY_BYTES - 1, path, NOW, Duration::ZERO)
            .unwrap();
        assert_eq!(assembly.reserved_bytes(), REASSEMBLY_BYTES);
        let at = assembly.next_deadline().unwrap();
        assert_eq!(assembly.expire(at), [request]);
        assert_eq!(assembly.reserved_bytes(), 1);
        assert_eq!(assembly.retire_replies_to(other_owner), [next]);
        assert_eq!(assembly.reserved_bytes(), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn r1_request_assembly_releases_exact_session_and_generation_cancellations() {
        let (mut mover, outgoing, ingress) = transfer_pair();
        let old = [27; 16];
        let peer = Peer {
            id: [8; 32],
            pointer: "127.0.0.1:1701".parse().unwrap(),
        };
        mover.sessions.insert(
            old,
            Session::slot_fixture(old, peer.pointer, Duration::ZERO),
        );
        let context = outgoing.request.context;
        let request = RequestToken {
            context,
            id: RequestId([9; 32]),
        };
        let size = Verb::Ping.encode().unwrap().len();
        let at = Duration::from_secs(SESSION_LIFETIME_SECS);
        let now = at - Duration::from_secs(1);
        let first = MessageKey {
            session: ingress,
            token: request.id.0,
            reply: false,
            round: 0,
        };
        let other = MessageKey { round: 1, ..first };
        // Exercise the ownership bookkeeping with two different validated
        // reverse-session IDs. The carried socket test covers actual origin proof.
        for (key, reverse) in [(first, old), (other, ingress)] {
            let session = &mover.sessions[&reverse];
            let origin = Peer {
                pointer: session.peer(),
                ..peer
            };
            let path = ReversePath::direct(request, origin, session, now).unwrap();
            let incoming = IncomingOpen {
                metadata: NetworkMetadata {
                    request,
                    origin,
                    recipient: outgoing.origin,
                    path: NetworkPath::Direct,
                    origin_validation: OriginValidation::Unvalidated,
                    reverse_path: None,
                },
                open: MessageOpen {
                    sender_id: origin.id,
                    recipient_id: outgoing.origin.id,
                    body_bytes: size,
                    forwarded_for: None,
                    carrier_id: None,
                    round: key.round,
                },
                reply_to: None,
                opened_at: now,
                result_proof: None,
            };
            mover.admit_incoming(key, incoming, path, now).unwrap();
        }
        assert_eq!(mover.reassembly_bytes(), size * 2);
        mover.tick(at).unwrap();
        assert!(!mover.sessions.contains_key(&old));
        assert!(mover.sessions.contains_key(&ingress));
        assert!(!mover.incoming.contains_key(&first));
        assert!(mover.incoming.contains_key(&other));
        assert_eq!(mover.reassembly_bytes(), size);
        let path = mover.sessions[&ingress].path(at).unwrap();
        assert!(matches!(
            mover.assembly.admit(first, size, path, at, Duration::ZERO),
            Err(MoverError::Replay)
        ));
        let next = GenerationContext {
            generation: Generation(context.generation.0 + 1),
            ..context
        };
        mover.activate(next, outgoing.origin.id).unwrap();
        assert!(mover.incoming.iter().next().is_none());
        assert_eq!(mover.reassembly_bytes(), 0);
    }

    pub(crate) fn seed_reply_test(a: &mut UdpMover, now: Duration) -> (NetworkMetadata, [u8; 16]) {
        let (context, id) = a.owner.unwrap();
        let local = Peer {
            id,
            pointer: a.local_addr().unwrap(),
        };
        let mut b = UdpMover::offline("127.0.0.1:0".parse().unwrap()).unwrap();
        let remote = Peer {
            id: [3; 32],
            pointer: b.start().unwrap(),
        };
        b.activate(context, remote.id).unwrap();
        a.try_ensure_handshake(remote.pointer, now).unwrap();
        let hello = a
            .tick(now)
            .unwrap()
            .datagrams
            .into_iter()
            .find(|datagram| datagram.to == remote.pointer)
            .unwrap();
        let challenge = b
            .ingest(&hello.bytes, local.pointer, 300, now)
            .unwrap()
            .datagrams
            .pop()
            .unwrap();
        let confirm = a
            .ingest(&challenge.bytes, remote.pointer, 300, now)
            .unwrap()
            .datagrams
            .pop()
            .unwrap();
        let ready = b
            .ingest(&confirm.bytes, local.pointer, 300, now)
            .unwrap()
            .datagrams
            .pop()
            .unwrap();
        a.ingest(&ready.bytes, remote.pointer, 300, now).unwrap();
        let session = a.peers[&remote.pointer];
        let request = RequestToken {
            context,
            id: RequestId([1; 32]),
        };
        let reverse = ReversePath::direct(request, remote, &a.sessions[&session], now).unwrap();
        let metadata = NetworkMetadata {
            request,
            origin: remote,
            recipient: local,
            path: NetworkPath::Direct,
            origin_validation: OriginValidation::ReturnRoutable,
            reverse_path: Some(reverse.token()),
        };
        a.incoming
            .insert(
                MessageKey {
                    session,
                    token: request.id.0,
                    reply: false,
                    round: 7,
                },
                delivered_request(metadata, reverse, 7, now),
            )
            .unwrap();
        (metadata, session)
    }

    fn delivered_request(
        metadata: NetworkMetadata,
        path: ReversePath,
        round: u64,
        now: Duration,
    ) -> Incoming {
        Incoming {
            metadata,
            open: MessageOpen {
                sender_id: metadata.origin.id,
                recipient_id: metadata.recipient.id,
                forwarded_for: None,
                carrier_id: None,
                body_bytes: 1,
                round,
            },
            reply_to: None,
            path,
            accepted: None,
            body_delivered: true,
            forward: false,
            result_proof: None,
            result_digest: None,
            relay_birth: None,
            opened_at: now,
            relay_closed: false,
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn reverse_handles_follow_exact_ingress_lifetime() {
        let (mut mover, original, session) = transfer_pair();
        let handle = original.reverse_path.unwrap();
        let (key, _) = mover.incoming.resolve(handle).unwrap();
        let key = *key;
        let other = MessageKey {
            round: key.round + 1,
            ..key
        };
        let new_path = || {
            ReversePath::direct(
                original.request,
                original.origin,
                &mover.sessions[&session],
                NOW,
            )
            .unwrap()
        };
        let mut collision = new_path();
        collision.reverse = handle;
        assert!(matches!(
            mover.incoming.insert(
                other,
                delivered_request(original, collision, other.round, NOW)
            ),
            Err(MoverError::Conflict)
        ));
        assert!(mover.incoming.get(&other).is_none());
        assert_eq!(mover.incoming.resolve(handle).unwrap().0, &key);

        let replacement = new_path();
        let new_handle = replacement.token();
        let current = NetworkMetadata {
            reverse_path: Some(new_handle),
            ..original
        };
        mover
            .incoming
            .insert(key, delivered_request(current, replacement, key.round, NOW))
            .unwrap();
        assert!(mover.incoming.resolve(handle).is_none());
        assert_eq!(mover.incoming.resolve(new_handle).unwrap().0, &key);
        assert!(mover.relay_ingress_present(current));
        assert_eq!(
            mover.authenticated_forward_round(current).unwrap().number,
            key.round
        );

        let wrong_request = NetworkMetadata {
            request: RequestToken {
                id: RequestId([0x91; 32]),
                ..current.request
            },
            ..current
        };
        assert!(!mover.relay_ingress_present(wrong_request));
        mover.retire_scope_ingress(wrong_request);
        assert!(mover.relay_ingress_present(current));
        assert!(mover.authenticated_forward_round(wrong_request).is_none());
        for wrong in [
            original,
            wrong_request,
            NetworkMetadata {
                origin_validation: OriginValidation::Unvalidated,
                ..current
            },
        ] {
            assert!(matches!(
                mover.finish_request(wrong, true, NOW),
                Err(MoverError::UnknownRequest)
            ));
        }

        mover.retire_scope_ingress(current);
        assert!(mover.incoming.resolve(new_handle).is_none());
        assert!(mover.incoming.get(&key).is_none());
        // Reuse the removed handle at the storage boundary to catch even a
        // stale index entry that resolve() would otherwise fail closed on.
        let mut reused = ReversePath::direct(
            original.request,
            original.origin,
            &mover.sessions[&session],
            NOW,
        )
        .unwrap();
        reused.reverse = new_handle;
        mover
            .incoming
            .insert(other, delivered_request(current, reused, other.round, NOW))
            .unwrap();
        mover.incoming.clear();
        assert!(mover.incoming.resolve(new_handle).is_none());
        assert!(mover.incoming.iter().next().is_none());
        let mut after_clear = ReversePath::direct(
            original.request,
            original.origin,
            &mover.sessions[&session],
            NOW,
        )
        .unwrap();
        after_clear.reverse = new_handle;
        mover
            .incoming
            .insert(key, delivered_request(current, after_clear, key.round, NOW))
            .unwrap();
        assert_eq!(mover.incoming.resolve(new_handle).unwrap().0, &key);
    }

    pub(crate) fn response(metadata: NetworkMetadata, response: Response) -> NetworkEnvelope {
        NetworkEnvelope {
            metadata,
            body: BoundedBytes::new(response.encode().unwrap(), ByteLimit(64)).unwrap(),
        }
    }

    pub(crate) fn queue_undecodable_reply_for_test(
        peer: &mut UdpMover,
        ask: NetworkMetadata,
        now: Duration,
    ) {
        peer.queue(response(ask, Response::Pong), now).unwrap();
        let queued = peer.queued.back_mut().unwrap();
        assert!(queued.wire.reply && queued.metadata.request == ask.request);
        // The sending mover still emits the ordinary authenticated OPEN and
        // parts. Change only the semantic bytes after its local codec check.
        let len = queued.body.len();
        queued.body = BoundedBytes::new(vec![0xff; len], ByteLimit(len)).unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn pending_transfer_admits_only_one_owner() {
        let (mut mover, ask, _) = transfer_pair();
        mover.peers.remove(&ask.origin.pointer);
        let original = Producer::Core {
            input: CoreInput::Network(ask.request),
            step: 10,
            effect: 1,
        };
        assert!(matches!(
            mover
                .queue_effect(response(ask, Response::Pong), NOW, original)
                .unwrap(),
            QueueAdmission::Queued
        ));
        let reserved = mover.queued_bytes;
        let competing = Producer::Core {
            input: CoreInput::Durable(TransactionId(42)),
            step: 11,
            effect: 2,
        };
        for (body, outcome) in [
            (Response::Pong, AdmissionOutcome::Duplicate),
            (Response::Accepted, AdmissionOutcome::Conflict),
        ] {
            let QueueAdmission::Reused(fact) = mover
                .queue_effect(response(ask, body), NOW, competing)
                .unwrap()
            else {
                panic!("must reuse pending key")
            };
            assert_eq!(fact.outcome, outcome);
            assert!(fact.key.is_none());
            assert_eq!(fact.original.producer, original);
            assert_eq!(fact.competing.producer, competing);
            assert_eq!(fact.original.verb, "PONG");
        }
        assert_eq!(
            mover.queued.len(),
            1,
            "same pending key must not allocate twice"
        );
        assert_eq!(mover.queued_bytes, reserved);
        assert!(mover.attempt_owners.is_empty() && mover.rounds.is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn r1_hop_handoff_returns_only_the_complete_relay_send_slot() {
        let (mut mover, upstream, inbound_session) = transfer_pair();
        let recipient = Peer {
            id: [4; 32],
            pointer: "127.0.0.2:1700".parse().unwrap(),
        };
        let session = [4; 16];
        mover
            .install_responder_session(Session::slot_fixture(session, recipient.pointer, NOW), NOW);
        let carried = NetworkMetadata {
            recipient,
            path: NetworkPath::Carried {
                carrier: upstream.recipient,
            },
            origin_validation: OriginValidation::Unvalidated,
            ..upstream
        };
        let requester_originated = NetworkMetadata {
            request: RequestToken {
                id: RequestId([2; 32]),
                ..upstream.request
            },
            origin: upstream.recipient,
            path: NetworkPath::Direct,
            reverse_path: None,
            ..carried
        };
        let queue = |mover: &mut UdpMover, metadata, verb: Verb| {
            let bytes = verb.encode().unwrap();
            let limit = ByteLimit(bytes.len());
            mover
                .queue(
                    NetworkEnvelope {
                        metadata,
                        body: BoundedBytes::new(bytes, limit).unwrap(),
                    },
                    NOW,
                )
                .unwrap();
        };
        let shelf = airgraph_core::tenant::Shelf::cut(0, [0; 32]).unwrap();
        let heartbeat =
            airgraph_core::census::make_heartbeat(0, 1, &mut crate::driver::OsEntropy).unwrap();
        queue(
            &mut mover,
            carried,
            Verb::Deposit {
                shelf: shelf.placement(),
                snapshot: [0; 16],
                epoch: 0,
                boxes: vec![heartbeat.bytes().to_vec()],
            },
        );
        queue(&mut mover, requester_originated, Verb::Ping);
        mover.progress_sends(NOW).unwrap();
        let relay = MessageKey {
            session,
            token: carried.request.id.0,
            reply: false,
            round: 7,
        };
        let ordinary = MessageKey {
            token: requester_originated.request.id.0,
            round: 0,
            ..relay
        };
        let upstream_key = MessageKey {
            session: inbound_session,
            ..relay
        };
        let open = &mover.outgoing[&relay].open;
        assert_eq!(open.forwarded_for, Some(upstream.origin.pointer));
        assert_eq!(open.carrier_id, Some(upstream.recipient.id));
        let parts = open.body_bytes.div_ceil(PART_PAYLOAD_BYTES);
        assert!((2..MOVER_WINDOW).contains(&parts));
        let reserved = mover.outgoing_bytes;
        let ordinary_bytes = mover.outgoing[&ordinary].open.body_bytes;
        for key in [relay, ordinary] {
            mover
                .outgoing
                .get_mut(&key)
                .unwrap()
                .send
                .as_mut()
                .unwrap()
                .admitted = true;
        }
        mover.progress_sends(NOW).unwrap();
        let ack = |mover: &mut UdpMover, key, bits| {
            mover
                .outgoing
                .get_mut(&key)
                .unwrap()
                .send
                .as_mut()
                .unwrap()
                .window
                .acknowledge(SelectiveAck { base: 0, bits })
                .unwrap();
        };
        ack(&mut mover, relay, 1);
        ack(&mut mover, ordinary, 1);
        let partial = mover.progress_sends(NOW).unwrap();
        assert!(partial.events.is_empty() && partial.datagrams.is_empty());
        assert_eq!(mover.outgoing_bytes, reserved);
        assert_eq!(mover.session_sent[&session], 2);

        ack(&mut mover, relay, (1 << parts) - 1);
        let done = mover.progress_sends(NOW).unwrap();
        assert!(
            mover.outgoing[&relay].send.is_none(),
            "the fully ACKed helper send still occupies its slot"
        );
        assert!(
            mover.outgoing[&relay].relay.is_some(),
            "the semantic reply still needs its exact owner"
        );
        assert!(
            matches!(done.events.as_slice(), [MoverEvent::Completion(completion)]
            if completion.metadata == carried && completion.outcome == NetworkOutcome::RelayHopHandedOff)
        );
        assert!(done.datagrams.is_empty());
        assert_eq!(mover.outbound_transfers(), 1);
        assert_eq!(mover.outgoing_bytes, ordinary_bytes);
        assert_eq!(mover.session_sent[&session], 1);
        assert_eq!(
            mover.outgoing[&ordinary]
                .send
                .as_ref()
                .unwrap()
                .open_attempts,
            1
        );
        assert!(
            mover
                .attempt_owners
                .contains_key(&requester_originated.request)
        );
        assert!(mover.incoming.get(&upstream_key).unwrap().body_delivered);
        assert!(mover.progress_sends(NOW).unwrap().events.is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn active_transfer_preserves_acknowledged_bytes_and_owner() {
        let (mut mover, ask, session) = transfer_pair();
        mover.queue(response(ask, Response::Pong), NOW).unwrap();
        mover.tick(NOW).unwrap();
        let key = MessageKey {
            session,
            token: ask.request.id.0,
            reply: true,
            round: 7,
        };
        let original = mover.outgoing.get_mut(&key).unwrap();
        let send = original.send.as_mut().unwrap();
        send.window.poll(NOW).unwrap();
        send.window
            .acknowledge(SelectiveAck { base: 0, bits: 1 })
            .unwrap();
        let header = original.open.clone();
        for token in 2..=MAX_SESSION_MESSAGES {
            mover
                .queue(
                    NetworkEnvelope {
                        metadata: NetworkMetadata {
                            request: RequestToken {
                                id: RequestId([token as u8; 32]),
                                ..ask.request
                            },
                            origin: ask.recipient,
                            recipient: ask.origin,
                            reverse_path: None,
                            ..ask
                        },
                        body: BoundedBytes::new(Verb::Ping.encode().unwrap(), ByteLimit(64))
                            .unwrap(),
                    },
                    NOW,
                )
                .unwrap();
        }
        mover.tick(NOW).unwrap();
        let reserved = mover.outgoing_bytes;
        assert_eq!(mover.session_sent[&session], MAX_SESSION_MESSAGES);
        mover.queue(response(ask, Response::Pong), NOW).unwrap();
        assert!(matches!(
            mover.queue(response(ask, Response::Accepted), NOW),
            Err(MoverError::Conflict)
        ));
        assert!(
            mover.queued.is_empty(),
            "same active key must not allocate in pending"
        );
        assert!(
            mover.outgoing[&key]
                .send
                .as_ref()
                .unwrap()
                .window
                .complete()
        );
        assert_eq!(mover.outgoing[&key].open, header);
        assert_eq!(mover.outgoing_bytes, reserved);
        assert_eq!(mover.session_sent[&session], MAX_SESSION_MESSAGES);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn promotion_conflict_does_not_drop_waiters_or_following_transfer() {
        let (mut mover, ask, session) = transfer_pair();
        mover.queue(response(ask, Response::Pong), NOW).unwrap();
        mover.tick(NOW).unwrap();
        let winner = MessageKey {
            session,
            token: ask.request.id.0,
            reply: true,
            round: 7,
        };
        mover.peers.remove(&ask.origin.pointer);
        let other = Peer {
            pointer: "127.0.0.2:19000".parse().unwrap(),
            ..ask.origin
        };
        let local_request = |recipient, token| NetworkEnvelope {
            metadata: NetworkMetadata {
                request: RequestToken {
                    id: RequestId([token; 32]),
                    ..ask.request
                },
                origin: ask.recipient,
                recipient,
                reverse_path: None,
                ..ask
            },
            body: BoundedBytes::new(Verb::Ping.encode().unwrap(), ByteLimit(64)).unwrap(),
        };
        mover.queue(local_request(other, 8), NOW).unwrap();
        mover.queue(response(ask, Response::Accepted), NOW).unwrap();
        mover.queue(local_request(ask.origin, 9), NOW).unwrap();
        mover.peers.insert(ask.origin.pointer, session);
        let output = mover
            .tick(NOW)
            .expect("promotion collision is local, never fatal");
        assert!(
            output
                .events
                .iter()
                .all(|event| !matches!(event, MoverEvent::Completion(_)))
        );
        assert!(output.events.iter().any(
            |event| matches!(event, MoverEvent::TransferAdmission(event)
            if event.outcome == AdmissionOutcome::Conflict && event.key == Some(winner)
                && event.original.verb == "PONG" && event.competing.verb == "ACCEPTED")
        ));
        assert_eq!(mover.queued.len(), 1);
        assert_eq!(mover.queued_bytes, mover.queued[0].body.len());
        assert_eq!(mover.outgoing.len(), 2);
        assert_eq!(
            mover.outgoing[&winner].send.as_ref().unwrap().open_attempts,
            1
        );
        assert_eq!(mover.session_sent[&session], 2);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn same_token_keeps_independent_locally_assigned_rounds() {
        let (mut mover, ask, session) = transfer_pair();
        let metadata = NetworkMetadata {
            origin: ask.recipient,
            recipient: ask.origin,
            reverse_path: None,
            ..ask
        };
        for _ in 0..2 {
            mover
                .queue(
                    NetworkEnvelope {
                        metadata,
                        body: BoundedBytes::new(Verb::Ping.encode().unwrap(), ByteLimit(64))
                            .unwrap(),
                    },
                    NOW,
                )
                .unwrap();
        }
        let output = mover.tick(NOW).unwrap();
        assert!(output.events.is_empty());
        for round in 0..2 {
            assert!(mover.outgoing.contains_key(&MessageKey {
                session,
                token: ask.request.id.0,
                reply: false,
                round
            }));
        }
        assert_eq!(mover.rounds[&ask.request].0, 2);
        assert_eq!(mover.attempt_owners[&ask.request].metadata, metadata);
        assert_eq!(mover.session_sent[&session], 2);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn equal_body_with_incompatible_wire_header_cannot_redirect_winner() {
        let (mut mover, ask, session) = transfer_pair();
        mover.queue(response(ask, Response::Pong), NOW).unwrap();
        mover.tick(NOW).unwrap();
        let inbound = mover
            .incoming
            .get_mut(&MessageKey {
                session,
                token: ask.request.id.0,
                reply: false,
                round: 7,
            })
            .unwrap();
        // Simulate a competing origin identity on the same validated target.
        inbound.path.origin.id = [0x55; 32];
        let QueueAdmission::Reused(fact) = mover
            .queue_effect(response(ask, Response::Pong), NOW, Producer::MoverApi)
            .unwrap()
        else {
            panic!("must reuse concrete key")
        };
        assert_eq!(fact.outcome, AdmissionOutcome::Conflict);
        assert_eq!(fact.original.open.recipient_id, ask.origin.id);
        assert_eq!(fact.competing.open.recipient_id, [0x55; 32]);
        assert_eq!(mover.outgoing[&fact.key.unwrap()].open, fact.original.open);
        assert_eq!(mover.session_sent[&session], 1);
        assert!(mover.queued.is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn queue_refusal_leaves_request_tracking_unchanged() {
        let mut mover = UdpMover::offline("127.0.0.1:0".parse().unwrap()).unwrap();
        let local = mover.start().unwrap();
        let metadata = NetworkMetadata {
            request: RequestToken {
                context: GenerationContext {
                    ring: RingKey {
                        connection: ConnectionId(1),
                        family: AddressFamily::Ipv4,
                    },
                    generation: Generation(1),
                },
                id: RequestId([1; 32]),
            },
            origin: Peer {
                id: [2; 32],
                pointer: local,
            },
            recipient: Peer {
                id: [3; 32],
                pointer: "127.0.0.2:19000".parse().unwrap(),
            },
            path: NetworkPath::Direct,
            origin_validation: OriginValidation::Unvalidated,
            reverse_path: None,
        };
        mover
            .activate(metadata.request.context, metadata.origin.id)
            .unwrap();
        mover.fill_queue_byte_budget_for_test();
        let ping = |metadata| NetworkEnvelope {
            metadata,
            body: BoundedBytes::new(Verb::Ping.encode().unwrap(), ByteLimit(64)).unwrap(),
        };
        let now = Duration::from_secs(1);
        let refused = NetworkCompletion {
            metadata,
            outcome: NetworkOutcome::GaveUp,
        };
        assert!(matches!(
            mover.queue_effect(ping(metadata), now, Producer::MoverApi).unwrap(),
            QueueAdmission::AtCapacity(Some(completion)) if *completion == refused
        ));
        assert!(mover.rounds.is_empty());
        assert!(mover.attempt_owners.is_empty());
        assert!(mover.handshakes.is_empty());
        assert!(mover.queued.is_empty());

        let previous = Duration::ZERO;
        mover.rounds.insert(metadata.request, (1, previous));
        mover.attempt_owners.insert(
            metadata.request,
            AttemptOwner {
                metadata,
                last: previous,
                get: None,
                reach: None,
                failed: None,
                recovery_born: None,
            },
        );
        assert!(matches!(
            mover.queue(ping(metadata), now),
            Err(MoverError::Limit)
        ));
        let carrier = Peer {
            id: [4; 32],
            pointer: "127.0.0.3:19000".parse().unwrap(),
        };
        let forward = NetworkEnvelope {
            metadata: NetworkMetadata {
                recipient: carrier,
                ..metadata
            },
            body: BoundedBytes::new(
                Verb::Forward {
                    to: metadata.recipient.pointer,
                    hops_left: 6,
                    message: Box::new(Verb::Ping),
                }
                .encode()
                .unwrap(),
                ByteLimit(128),
            )
            .unwrap(),
        };
        let carried = NetworkMetadata {
            path: NetworkPath::Carried { carrier },
            ..metadata
        };
        assert!(matches!(
            mover.queue_effect(forward, now, Producer::MoverApi).unwrap(),
            QueueAdmission::AtCapacity(Some(completion)) if completion.metadata == carried
                && completion.outcome == NetworkOutcome::GaveUp
        ));
        assert_eq!(mover.rounds[&metadata.request], (1, previous));
        assert_eq!(mover.attempt_owners[&metadata.request].last, previous);
        let wrong_family = NetworkMetadata {
            recipient: Peer {
                pointer: "[::1]:19000".parse().unwrap(),
                ..metadata.recipient
            },
            ..metadata
        };
        assert!(matches!(
            mover.queue_effect(ping(wrong_family), now, Producer::MoverApi),
            Err(MoverError::WrongPeer)
        ));
    }
}
