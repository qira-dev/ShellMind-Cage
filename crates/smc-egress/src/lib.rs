#![forbid(unsafe_code)]

pub mod phantom;
pub mod proxy;
pub mod redactor;
pub mod store;
pub mod tls_mitm;

pub use phantom::{PhantomBinding, PhantomRegistry, SwapOutcome};
pub use proxy::{EgressProxy, ProxyConfig, ProxyHandle, TripwireCallback};
pub use redactor::{LeakRedactor, REDACTED_MARKER};
pub use store::EncryptedVault;
pub use tls_mitm::LocalMitmCa;
