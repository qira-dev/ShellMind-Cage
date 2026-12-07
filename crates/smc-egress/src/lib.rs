#![forbid(unsafe_code)]

pub mod phantom;
pub mod proxy;
pub mod redactor;
pub mod store;
pub mod tls_mitm;

pub use phantom::{PhantomBinding, PhantomRegistry, SwapOutcome};
pub use proxy::{
    is_private_or_special_ip, EgressAuditEvent, EgressEventCallback, EgressProxy, ProxyConfig,
    ProxyHandle, TripwireCallback,
};
pub use redactor::{LeakRedactor, REDACTED_MARKER};
pub use store::EncryptedVault;
pub use tls_mitm::{CaInfo, LocalMitmCa};
