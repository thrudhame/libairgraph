//! Mover mechanics and effect execution, not membership or reader policy.

pub mod activity;
pub mod blocking;
pub mod driver;
pub mod parts;
pub mod path_health;
pub mod provenance;
pub mod provision;
pub mod session;
pub mod trace;
pub mod udp;

pub use airgraph_core::events::{
    ContactLink, ContactOriginInfo, ContactRole, ContactStatus, ConversationCapability,
    ConversationState, KnockDisposition, KnockInfo, Knocks, WaitingContact,
};
pub use airgraph_core::first_contact::KnockTerms;
pub use driver::{
    ConversationInfo, DriverError, EmissionPolicy, Node, NodeConfig, NodeEvent, NodeStatus,
    OpenOptions, OwnedEvent, RingConfig,
};

use airgraph_crypto::CryptoError;
use airgraph_wire::WireError;
use std::{error::Error, fmt, io};

/// Format the original I/O cause, including nested I/O errors whose kind or
/// OS code would be lost by formatting the outer error's Display alone.
struct IoDetail<'a>(&'a io::Error);

impl fmt::Display for IoDetail<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let error = self.0;
        write!(f, "{:?}", error.kind())?;
        if let Some(code) = error.raw_os_error() {
            write!(f, " (OS code {code})")?;
        }
        if let Some(inner) = error
            .get_ref()
            .and_then(|err| err.downcast_ref::<io::Error>())
        {
            write!(f, ": {}", IoDetail(inner))
        } else {
            write!(f, ": {error}")
        }
    }
}

#[derive(Debug)]
pub enum MoverError {
    Socket(udp::SocketError),
    Wire(WireError),
    Crypto(CryptoError),
    Unvalidated,
    WrongPeer,
    Replay,
    Expired,
    Limit,
    Conflict,
    UnknownRequest,
    Exhausted,
    Offline,
    InvalidState,
}

impl fmt::Display for MoverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Socket(error) => error.fmt(f),
            Self::Wire(error) => write!(f, "mover: {error}"),
            Self::Crypto(error) => write!(f, "mover: {error}"),
            _ => write!(f, "mover: {self:?}"),
        }
    }
}
impl Error for MoverError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Socket(error) => Some(error),
            Self::Wire(error) => Some(error),
            Self::Crypto(error) => Some(error),
            _ => None,
        }
    }
}
impl From<WireError> for MoverError {
    fn from(error: WireError) -> Self {
        Self::Wire(error)
    }
}
impl From<CryptoError> for MoverError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}
