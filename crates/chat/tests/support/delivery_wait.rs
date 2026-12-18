use airgraph_wire::v0::{PULL_SECS, REQUEST_LIFETIME_SECS};
use std::time::Duration;

// Startup can miss a useful wake. Allow two cadence intervals and time for
// the read itself.
pub(super) const DELIVERY_WAIT: Duration =
    Duration::from_secs(2 * PULL_SECS + REQUEST_LIFETIME_SECS);
