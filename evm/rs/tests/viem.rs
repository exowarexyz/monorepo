//! Run the published JavaScript entry points against the Rust HTTP server.

mod common;

use alloy_primitives::{keccak256, Bytes, B256};
use common::{config, rules, space, Chain, CONTRACT_ADDR};
use exoware_evm::{ExtensionError, Reader, RpcExtensions, RpcServer};
use exoware_sdk::StoreClient;
use futures::future::BoxFuture;
use std::{net::Ipv4Addr, time::Duration};
use tokio::{process::Command, time::timeout};

/// Return the hash of the bytes that reached the submission hook. Only a
/// validator can authorize the transaction and include it in a block.
struct Submission;

impl RpcExtensions for Submission {
    fn supports_submit(&self) -> bool {
        true
    }

    fn submit_raw_transaction(&self, raw: Bytes) -> BoxFuture<'_, Result<B256, ExtensionError>> {
        Box::pin(async move {
            if raw.first() != Some(&0x7a) {
                return Err(ExtensionError::Rejected(
                    "expected a native transaction".into(),
                ));
            }
            Ok(keccak256(raw))
        })
    }
}

#[tokio::test]
#[ignore = "requires the built viem client, run npm run test:rpc in evm/ts"]
async fn viem_reads_state_and_submits_native_transactions() {
    // Publish the counter at two different heights.
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    let store = space(&StoreClient::new(&url), "viem/");
    chain.write(&store, 3).await;
    let reader = Reader::from_store(store, chain.id);
    let server = RpcServer::with_extensions(reader, rules(), Submission, config());
    let (addr, serve) = server.bind((Ipv4Addr::LOCALHOST, 0).into()).await.unwrap();
    let serving = tokio::spawn(serve);

    // Run the client in a separate process over the same HTTP path as a wallet.
    let status = timeout(
        Duration::from_secs(60),
        Command::new("node")
            .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../ts"))
            .args([
                "tests/rpc.mjs",
                &format!("http://{addr}"),
                &format!("{CONTRACT_ADDR:#x}"),
            ])
            .kill_on_drop(true)
            .status(),
    )
    .await
    .expect("viem client timed out")
    .expect("start Node.js");
    serving.abort();
    assert!(status.success(), "viem client exited with {status}");
}
