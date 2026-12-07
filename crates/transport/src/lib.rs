//! Mover mechanics and effect execution, not membership or reader policy.

pub mod blocking;
pub mod driver;
pub mod parts;
pub mod session;
pub mod trace;
pub mod udp;

pub use driver::{
    DriverError, Node, NodeConfig, NodeEvent, NodeStatus, OpenOptions, OwnedEvent, RingConfig,
};

use airgraph_crypto::CryptoError;
use airgraph_wire::WireError;
use std::{fmt, io};

#[derive(Debug)]
pub enum MoverError {
    Io(io::Error),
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
        write!(f, "mover: {self:?}")
    }
}
impl std::error::Error for MoverError {}
impl From<io::Error> for MoverError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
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
