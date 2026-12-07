//! Opt-in diagnostic facts without protocol secrets or plaintext.
use crate::udp::Datagram;
use airgraph_core::contract::{GenerationContext, Peer, RequestToken};
use airgraph_core::recovery::Snapshot;
use airgraph_crypto::digest::hash_raw;
use airgraph_wire::mover_frame::{FrameKind, decode_frame};
use std::net::SocketAddr;

pub use airgraph_core::{events::PolicyObservation, pull::AskKind};

#[derive(Debug)]
pub enum Trace {
    Policy(PolicyObservation),
    UdpSent {
        token: [u8; 32],
        to: SocketAddr,
        reply: bool,
    },
    UdpReceived {
        token: RequestToken,
        from: SocketAddr,
    },
    State {
        airplane: bool,
        conversation: Option<[u8; 32]>,
        author: Option<([u8; 32], [u8; 32])>,
    },
    Ring {
        context: GenerationContext,
        epoch: u64,
        own: Peer,
    },
    Exact {
        entry: [u8; 32],
        blob: [u8; 32],
        digest: [u8; 32],
        epoch: u64,
        counter: u64,
    },
}

pub(crate) fn sent_trace(datagram: &Datagram) -> Option<Trace> {
    let frame = decode_frame(&datagram.bytes).ok()?;
    let reply = match frame.kind {
        FrameKind::RequestPart => false,
        FrameKind::ReplyPart => true,
        _ => return None,
    };
    (frame.part_index == 0).then_some(Trace::UdpSent {
        token: frame.token,
        to: datagram.to,
        reply,
    })
}

pub(crate) fn state_trace(snapshot: &Snapshot) -> impl Iterator<Item = Trace> + '_ {
    let state = Trace::State {
        airplane: snapshot.airplane,
        conversation: snapshot
            .knowledge
            .as_ref()
            .map(|knowledge| knowledge.conv_id),
        author: snapshot.author.as_ref().map(|author| {
            let cert = &author.identity.cert;
            (cert.persona_pub, cert.device_pub)
        }),
    };
    std::iter::once(state)
        .chain(snapshot.rings.iter().map(|ring| Trace::Ring {
            context: ring.context,
            epoch: ring.epoch,
            own: ring.peer,
        }))
        .chain(snapshot.outbox.iter().map(|entry| Trace::Exact {
            entry: entry.entry_id,
            blob: entry.boxed.id(),
            digest: hash_raw(entry.boxed.bytes()),
            epoch: entry.position.epoch,
            counter: entry.position.counter,
        }))
}
