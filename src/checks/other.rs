//! Platforms without dedicated probes: every platform check is SKIP.

use super::parse::Listener;
use crate::model::Outcome;

fn unsupported() -> Outcome {
    Outcome::skip("no probe for this operating system")
}

pub fn disk_encryption() -> Outcome {
    unsupported()
}
pub fn firewall() -> Outcome {
    unsupported()
}
pub fn auto_updates() -> Outcome {
    unsupported()
}
pub fn platform_integrity() -> Outcome {
    unsupported()
}
pub fn listeners() -> Result<Vec<Listener>, String> {
    Err("no probe for this operating system".into())
}
pub fn fips_mode() -> Outcome {
    unsupported()
}
pub fn os_tls_pq() -> Outcome {
    unsupported()
}
