//! Each RPC submission goes once to the live Simplex leader's relay.
//! A new election affects only subsequent submissions.
//!
//! ```text
//! publisher -- roster, view, leader --> RPC
//!                                        |
//! wallet ---- signed transaction ------->+-- HTTPS --> leader's relay
//!        <--- matching hash -------------+
//! ```

use super::{ExtensionError, RpcExtensions};
use crate::ChainIdentity;
use alloy_primitives::{keccak256, Bytes, B256};
use commonware_utils::{Hostname, IpAddrExt};
use futures::future::BoxFuture;
use reqwest::{
    dns::{Addrs, Name, Resolve, Resolving},
    Client, Response, StatusCode,
};
use serde::Deserialize;
use std::{io, net::IpAddr, num::NonZeroU64, sync::Arc, time::Duration};
use tokio::{
    net::lookup_host,
    sync::{watch, Semaphore},
    time::{self, Instant},
};
use url::{Host, Url};

const POLL: Duration = Duration::from_millis(100);
const TIMEOUT: Duration = Duration::from_secs(2);
const MAX_ROSTER: usize = 256;
// At most 256 pairs of a 253-byte host and a port, plus routing fields.
const MAX_FEED_BYTES: usize = 96 * 1024;
// Maximum Commonware transaction size on the relay wire.
const MAX_TRANSACTION_BYTES: usize = 256 * 1024;
const MAX_IN_FLIGHT: usize = 256;

#[cfg(test)]
mod tests;

/// Optional server-side routing for `eth_sendRawTransaction` and its synchronous variant.
/// Construct one per RPC server. Dropping the last handle stops discovery.
#[derive(Clone)]
pub struct Submission {
    target: watch::Receiver<Option<Target>>,
    client: Client,
    capacity: Arc<Semaphore>,
}

impl Submission {
    /// Poll a trusted chain publisher for the live Simplex leader and ordered roster.
    /// The source must use HTTPS or an explicit loopback HTTP address.
    ///
    /// # Panics
    ///
    /// Panics outside a Tokio runtime.
    pub fn new(chain: ChainIdentity, source: Url) -> io::Result<Self> {
        let local = match source.host() {
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            _ => false,
        };
        if !(source.scheme() == "https" || (source.scheme() == "http" && local))
            || !source.username().is_empty()
            || source.password().is_some()
            || source.fragment().is_some()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected an HTTPS or loopback HTTP submission source",
            ));
        }

        // Only the operator's configured publisher may use a private address.
        let publisher = transport().build().map_err(io::Error::other)?;
        let client = transport()
            .https_only(true)
            .dns_resolver(Arc::new(PublicDns))
            .build()
            .map_err(io::Error::other)?;
        let (send, target) = watch::channel(None);
        tokio::spawn(follow(publisher, chain, source, send));
        Ok(Self {
            target,
            client,
            capacity: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
        })
    }
}

fn transport() -> reqwest::ClientBuilder {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(TIMEOUT)
}

impl RpcExtensions for Submission {
    fn supports_submit(&self) -> bool {
        true
    }

    fn submit_raw_transaction(&self, raw: Bytes) -> BoxFuture<'_, Result<B256, ExtensionError>> {
        Box::pin(async move {
            if raw.is_empty() || raw.len() > MAX_TRANSACTION_BYTES {
                return Err(ExtensionError::Rejected("invalid transaction size".into()));
            }
            let permit = Arc::clone(&self.capacity)
                .try_acquire_owned()
                .map_err(|_| ExtensionError::Unavailable("submission capacity exhausted".into()))?;
            let leader = fresh(&self.target)
                .ok_or_else(|| ExtensionError::Unavailable("no current leader relay".into()))?;
            let client = self.client.clone();
            let hash = keccak256(&raw);

            // Keep the permit through the single request even if the wallet disconnects.
            tokio::spawn(async move {
                let _permit = permit;
                forward(client, leader, raw, hash).await
            })
            .await
            .unwrap_or(Err(ExtensionError::Uncertain(hash)))
        })
    }
}

#[derive(Deserialize)]
struct Roster {
    chain_id: u64,
    genesis: B256,
    height: u64,
    epoch: u64,
    view: NonZeroU64,
    leader: usize,
    validators: Vec<Option<(String, u16)>>,
}

struct Target {
    observed: Instant,
    url: Url,
}

fn fresh(routes: &watch::Receiver<Option<Target>>) -> Option<Url> {
    routes.has_changed().ok()?;
    let current = routes.borrow();
    let target = current.as_ref()?;
    (target.observed.elapsed() < TIMEOUT).then(|| target.url.clone())
}

async fn follow(
    client: Client,
    chain: ChainIdentity,
    source: Url,
    send: watch::Sender<Option<Target>>,
) {
    let mut latest = (0, 0, 0);
    loop {
        let fetch = async {
            let response = client.get(source.clone()).send().await.ok()?;
            if response.status() != StatusCode::OK {
                return None;
            }
            let bytes = bounded(response, MAX_FEED_BYTES).await?;
            let roster: Roster = serde_json::from_slice(&bytes).ok()?;
            let position = (roster.epoch, roster.view.get(), roster.height);
            if roster.chain_id != chain.chain_id
                || roster.genesis != chain.genesis
                || position < latest
                || roster.height < latest.2
                || roster.validators.len() > MAX_ROSTER
            {
                return None;
            }

            // A leader without a usable relay still supersedes an older view.
            let leader = roster.validators.get(roster.leader)?;
            latest = position;
            let (host, port) = leader.as_ref()?;
            Some(Target {
                observed: Instant::now(),
                url: relay_url(host, *port)?,
            })
        };
        tokio::select! {
            () = send.closed() => return,
            target = fetch => {
                if send.send(target).is_err() {
                    return;
                }
            }
        }
        time::sleep(POLL).await;
    }
}

async fn bounded(mut response: Response, limit: usize) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if chunk.len() > limit - body.len() {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    Some(body)
}

async fn forward(client: Client, url: Url, raw: Bytes, hash: B256) -> Result<B256, ExtensionError> {
    let response = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(raw.0)
        .send()
        .await
        .map_err(|_| ExtensionError::Uncertain(hash))?;

    // Only an acknowledgement for these exact bytes proves admission.
    match response.status() {
        StatusCode::OK if bounded(response, 32).await.as_deref() == Some(hash.as_slice()) => {
            Ok(hash)
        }
        StatusCode::UNPROCESSABLE_ENTITY | StatusCode::CONFLICT => Err(ExtensionError::Rejected(
            "transaction rejected by validator".into(),
        )),
        StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE => {
            Err(ExtensionError::Unavailable("relay unavailable".into()))
        }
        _ => Err(ExtensionError::Uncertain(hash)),
    }
}

// A numeric host bypasses the HTTP client's resolver. Validate literals here
// and check DNS answers in the connector on every new connection.
fn relay_url(host: &str, port: u16) -> Option<Url> {
    if port == 0 {
        return None;
    }
    let mut url = Url::parse("https://relay.invalid/v1/transactions").ok()?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !public(ip) {
            return None;
        }
        url.set_ip_host(ip).ok()?;
    } else {
        let name = Hostname::new(host).ok()?;
        url.set_host(Some(name.as_str())).ok()?;
        // Reject URL normalization into a numeric address or a different origin.
        if !matches!(url.host(), Some(Host::Domain(d)) if d.eq_ignore_ascii_case(host)) {
            return None;
        }
    }
    url.set_port(Some(port)).ok()?;
    Some(url)
}

fn public(ip: IpAddr) -> bool {
    // Limit IPv6 to global unicast, excluding IPv4 embeddings and translation prefixes.
    IpAddrExt::is_global(&ip)
        && !ip.is_multicast()
        && !matches!(ip, IpAddr::V6(v6) if !matches!(v6.segments()[0], 0x2000..=0x3fff))
}

struct PublicDns;

impl Resolve for PublicDns {
    fn resolve(&self, name: Name) -> Resolving {
        // Resolve an absolute name once. Pass the checked sockets directly to
        // the connector, retaining the original host for certificate checks.
        let absolute = format!("{}.", name.as_str());
        Box::pin(async move {
            let addresses = lookup_host((absolute, 0)).await?;
            let public_only = addresses.filter(|addr| public(addr.ip()));
            Ok(Box::new(public_only) as Addrs)
        })
    }
}
