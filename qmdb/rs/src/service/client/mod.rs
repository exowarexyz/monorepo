//! Verifying ConnectRPC clients.
//!
//! [`Ordered`], [`Unordered`], [`Immutable`], and [`Keyless`] each cover every
//! service the matching server stack mounts. [`rpc`] holds the per-service
//! clients they are built from.
//!
//! Client `new` constructors fill in the Store SDK's response decode budgets
//! when a caller's `ClientConfig` leaves them unset, so proofs carrying large
//! operations do not hit ConnectRPC's 4 MiB default.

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

/// Apply the Store SDK's response decode budgets whenever the caller did not set them.
pub(crate) fn with_default_response_limits(mut config: ClientConfig) -> ClientConfig {
    if config.default_max_message_size().is_none() {
        config = config.with_default_max_message_size(MAX_RESPONSE_MESSAGE_BYTES);
    }
    if config.default_element_memory_limit().is_none() {
        config = config.with_default_element_memory_limit(MAX_RESPONSE_ELEMENT_MEMORY_BYTES);
    }
    config
}

/// Default ConnectRPC client config for plaintext QMDB endpoints.
pub(crate) fn plaintext_client_config(base: &str) -> ClientConfig {
    with_default_response_limits(ClientConfig::new(base.parse().expect("qmdb uri")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_response_limits_fill_unset_budgets_and_preserve_overrides() {
        let config = plaintext_client_config("http://localhost:8081");
        assert_eq!(
            config.default_max_message_size(),
            Some(MAX_RESPONSE_MESSAGE_BYTES)
        );
        assert_eq!(
            config.default_element_memory_limit(),
            Some(MAX_RESPONSE_ELEMENT_MEMORY_BYTES)
        );

        let custom = with_default_response_limits(
            ClientConfig::new("http://localhost:8081".parse().unwrap())
                .with_default_max_message_size(1024),
        );
        assert_eq!(custom.default_max_message_size(), Some(1024));
        assert_eq!(
            custom.default_element_memory_limit(),
            Some(MAX_RESPONSE_ELEMENT_MEMORY_BYTES)
        );
    }
}
