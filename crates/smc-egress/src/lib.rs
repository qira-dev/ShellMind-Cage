#![forbid(unsafe_code)]

pub mod phantom;
pub mod proxy;
pub mod redactor;
pub mod store;

pub use phantom::{PhantomBinding, PhantomRegistry, SwapOutcome};
pub use proxy::{EgressProxy, ProxyConfig, ProxyHandle};
pub use redactor::{LeakRedactor, REDACTED_MARKER};
pub use store::EncryptedVault;
