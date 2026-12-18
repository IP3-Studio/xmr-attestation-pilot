//! JSON shared by the alpha's off-chain services (observers, coordinator,
//! and later the Basecamp backend): the addendum's strict JSON rules
//! (section 7), an agreement's public fields, and a deployment's observer set.

pub mod agreement;
pub mod daemon_endpoint;
pub mod deployment;
pub mod strict_json;

pub use agreement::{differing_fields, statement_json, Agreement, PROTOCOL_VERSION};
pub use daemon_endpoint::{https_host_port, loopback_http_port, parse_daemon, parse_daemon_tls, Daemon, DaemonEndpoint, EndpointTls, TlsRoots};
pub use deployment::{parse_registry, registry_json};
pub use strict_json::BadJson;

impl From<BadJson> for String {
    fn from(e: BadJson) -> String {
        e.0
    }
}
