//! Each RPC submission goes once to the live Simplex leader's relay.
//! A new election affects only subsequent submissions.
//!
//! ```text
//! finalized registry --+                 +-- HTTPS --> leader's relay
//!                      v                 |
//! certificates ---> election ---> route -+
//!                                        |
//! wallet ---- signed transaction ------> RPC
//! ```

use super::{ExtensionError, RpcExtensions};
use crate::{ChainIdentity, HeaderRecord, HistoricalDatabase, ReadError, Reader};
use alloy_primitives::{keccak256, Bytes, B256};
use commonware_utils::{Hostname, IpAddrExt};
use futures::future::BoxFuture;
use reqwest::{
    dns::{Addrs, Name, Resolve, Resolving},
    Client, Response, StatusCode,
};
use serde::Deserialize;
use std::{future::Future, io, net::IpAddr, num::NonZeroU64, sync::Arc, time::Duration};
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
    /// Follow certificates with an in-process verifier. Only the returned
    /// [`RouteFollower`] can publish a relay. Dropping it withdraws the route.
    pub fn streamed<R: RelayElection>(
        chain: ChainIdentity,
        election: R,
    ) -> io::Result<(Self, RouteFollower<R>)> {
        let (submit, send) = Self::channel()?;
        let follower = RouteFollower {
            chain,
            election,
            send,
            height: None,
            verified: None,
        };
        Ok((submit, follower))
    }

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
        let (submit, send) = Self::channel()?;
        tokio::spawn(follow(publisher, chain, source, send));
        Ok(submit)
    }

    fn channel() -> io::Result<(Self, watch::Sender<Option<Target>>)> {
        let client = transport()
            .https_only(true)
            .dns_resolver(Arc::new(PublicDns))
            .build()
            .map_err(io::Error::other)?;
        let (send, target) = watch::channel(None);
        let submit = Self {
            target,
            client,
            capacity: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
        };
        Ok((submit, send))
    }
}

/// The chain owns the registry layout, signature scheme and leader election.
/// Only finalized state can install a committee or change a relay address.
pub trait RelayElection: Send {
    /// A failed read or an invalid committee.
    type Error: From<ReadError>;

    /// Resolve the committee for the next block from this exact post-state.
    /// Preserve the highest verified view on a refresh within the same epoch.
    fn install(
        &mut self,
        chain: ChainIdentity,
        header: HeaderRecord,
        state: HistoricalDatabase,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Verify the certificate against the installed committee and signing
    /// domain. Return true only when it advances the predicted proposal view.
    fn advance(&mut self, certificate: &[u8]) -> bool;

    /// Active epoch and its elected relay, if the elected seat has one.
    fn current(&self) -> (u64, Option<(&str, u16)>);
}

/// Feed indexed registry changes and Simplex certificates to a single RPC server.
/// The wallet request path reads only the resulting HTTPS target.
pub struct RouteFollower<R> {
    chain: ChainIdentity,
    election: R,
    send: watch::Sender<Option<Target>>,
    height: Option<u64>,
    verified: Option<(u64, Instant)>,
}

impl<R: RelayElection> RouteFollower<R> {
    /// Call at startup, on epoch changes and after publishing a registry edit.
    /// Use the server's own [`Reader`]. A failed or cancelled refresh
    /// consumes the follower and withdraws its last decision.
    pub async fn refresh(mut self, reader: &Reader) -> Result<Self, R::Error> {
        self.send.send_replace(None);
        let found = reader.chain();
        if found != self.chain {
            return Err(ReadError::ChainMismatch {
                chain: self.chain.chain_id,
                genesis: self.chain.genesis,
                found_chain: found.chain_id,
                found_genesis: found.genesis,
            }
            .into());
        }

        // Never combine the header at one height with storage at another.
        let (header, state) = reader.at_latest().await?.ok_or(ReadError::NotAvailable {
            block: self.height.unwrap_or_default(),
            published: None,
        })?;
        let height = header.number();
        if let Some(block) = self.height.filter(|&block| height < block) {
            return Err(ReadError::NotAvailable {
                block,
                published: Some(height),
            }
            .into());
        }
        self.election.install(self.chain, header, state).await?;
        self.height = Some(height);
        self.publish();
        Ok(self)
    }

    /// Consume a certificate from the tip stream. Invalid or replayed
    /// certificates cannot renew the lifetime of a previous decision.
    pub fn certificate(&mut self, bytes: &[u8]) -> bool {
        if self.height.is_none() || !self.election.advance(bytes) {
            return false;
        }
        self.verified = Some((self.election.current().0, Instant::now()));
        self.publish();
        true
    }

    fn publish(&self) {
        let (epoch, relay) = self.election.current();
        let target = self.verified.and_then(|(verified, observed)| {
            let (host, port) = relay.filter(|_| epoch == verified)?;
            Some(Target {
                observed,
                url: relay_url(host, port)?,
            })
        });
        self.send.send_replace(target);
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
