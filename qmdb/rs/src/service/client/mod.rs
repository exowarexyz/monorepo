//! Verifying ConnectRPC clients.
//!
//! [`Ordered`], [`Unordered`], [`Immutable`], and [`Keyless`] each cover every
//! service the matching server stack mounts. [`rpc`] holds the per-service
//! clients they are built from.

mod immutable;
mod keyless;
mod ordered;
pub mod rpc;
mod unordered;

use connectrpc::client::ClientConfig;
use exoware_sdk::limits::{MAX_RESPONSE_ELEMENT_MEMORY_BYTES, MAX_RESPONSE_MESSAGE_BYTES};
pub use immutable::Immutable;
pub use keyless::Keyless;
pub use ordered::Ordered;
pub use unordered::Unordered;

/// Default ConnectRPC client config for plaintext QMDB endpoints, configured with the Store SDK's
/// response decode budgets so proofs carrying large operations do not hit the 4 MiB default cap.
pub(crate) fn plaintext_client_config(base: &str) -> ClientConfig {
    ClientConfig::new(base.parse().expect("qmdb uri"))
        .with_default_max_message_size(MAX_RESPONSE_MESSAGE_BYTES)
        .with_default_element_memory_limit(MAX_RESPONSE_ELEMENT_MEMORY_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_client_config_uses_store_response_decode_budgets() {
        let config = plaintext_client_config("http://localhost:8081");
        assert_eq!(
            config.default_max_message_size(),
            Some(MAX_RESPONSE_MESSAGE_BYTES)
        );
        assert_eq!(
            config.default_element_memory_limit(),
            Some(MAX_RESPONSE_ELEMENT_MEMORY_BYTES)
        );
    }
}
