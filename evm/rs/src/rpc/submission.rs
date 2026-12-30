//! Submit to the current leader's public relay. All attempts carry the
//! same signed bytes. At most one other relay receives the transaction.
//!
//! ```text
//! publisher -- roster, view, leader --> RPC
//!                                       |-- POST --> leader
//! wallet ---- signed transaction ----> RPC -- retry -> next relay
//!        <--- matching hash -----------|
//! ```

use super::{ExtensionError, RpcExtensions};
use crate::ChainIdentity;
use alloy_primitives::{keccak256, Bytes, B256};
use commonware_utils::{Hostname, IpAddrExt};
use futures::{
    future::BoxFuture,
    stream::{self, FuturesUnordered},
    StreamExt,
};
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
    targets: watch::Receiver<Option<Targets>>,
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
        let (send, targets) = watch::channel(None);
        tokio::spawn(follow(publisher, chain, source, send));
        Ok(Self {
            targets,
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
            let routes = self.targets.clone();
            let leader = fresh(&routes)
                .and_then(|t| t.urls.into_iter().next())
                .ok_or_else(|| ExtensionError::Unavailable("no fresh submission routes".into()))?;
            let client = self.client.clone();
            let hash = keccak256(&raw);

            // Keep the permit until the relay attempts finish, including if
            // the wallet disconnects or its RPC deadline expires first.
            tokio::spawn(async move {
                let _permit = permit;
                dispatch(client, routes, leader, raw, hash).await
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

#[derive(Clone)]
struct Targets {
    observed: Instant,
    urls: Vec<Url>,
}

impl Roster {
    fn targets(&self) -> Option<Targets> {
        let n = self.validators.len();
        if !(1..=MAX_ROSTER).contains(&n) || self.leader >= n {
            return None;
        }

        // Start at the elected slot before skipping absent or duplicate relays.
        let mut urls = Vec::with_capacity(2);
        for i in 0..n {
            let Some((host, port)) = &self.validators[(self.leader + i) % n] else {
                continue;
            };
            let Some(url) = relay_url(host, *port) else {
                continue;
            };
            if !urls.contains(&url) {
                urls.push(url);
                if urls.len() == 2 {
                    break;
                }
            }
        }
        Some(Targets {
            observed: Instant::now(),
            urls,
        })
    }
}

fn fresh(routes: &watch::Receiver<Option<Targets>>) -> Option<Targets> {
    routes.has_changed().ok()?;
    routes
        .borrow()
        .clone()
        .filter(|t| !t.urls.is_empty() && t.observed.elapsed() < TIMEOUT)
}

async fn follow(
    client: Client,
    chain: ChainIdentity,
    source: Url,
    send: watch::Sender<Option<Targets>>,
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
            {
                return None;
            }
            let targets = roster.targets()?;
            latest = position;
            Some(targets)
        };
        tokio::select! {
            () = send.closed() => return,
            routes = fetch => {
                if send.send(routes).is_err() {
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

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Accepted,
    Rejected,
    Busy,
    NotReady,
    Uncertain,
}

async fn dispatch(
    client: Client,
    routes: watch::Receiver<Option<Targets>>,
    leader: Url,
    raw: Bytes,
    hash: B256,
) -> Result<B256, ExtensionError> {
    // Keep one copy on the fast path. Give a slow leader one polling
    // interval before starting a second request in parallel.
    let mut attempts = FuturesUnordered::new();
    attempts.push(forward(&client, leader.clone(), raw.clone(), hash));
    let mut first = time::timeout(POLL, attempts.next()).await.ok().flatten();

    // A finalized block can reach the validator before its admission snapshot.
    // Let that snapshot catch up once while the same leader owns the term.
    if first == Some(Verdict::NotReady) {
        time::sleep(POLL).await;
        if fresh(&routes).is_some_and(|t| t.urls.first() == Some(&leader)) {
            attempts.push(forward(&client, leader.clone(), raw.clone(), hash));
            first = time::timeout(POLL, attempts.next()).await.ok().flatten();
        }
    }
    if first == Some(Verdict::Accepted) {
        return Ok(hash);
    }

    // A change of term may have given us a different primary while we waited.
    if let Some(backup) =
        fresh(&routes).and_then(|targets| targets.urls.into_iter().find(|url| *url != leader))
    {
        attempts.push(forward(&client, backup, raw, hash));
    }

    // One acknowledgement suffices. An ambiguous response takes precedence
    // over a refusal because the first validator may have admitted the bytes.
    let mut outcomes = stream::iter(first).chain(attempts);
    let mut uncertain = false;
    let mut busy = false;
    while let Some(verdict) = outcomes.next().await {
        match verdict {
            Verdict::Accepted => return Ok(hash),
            Verdict::Busy | Verdict::NotReady => busy = true,
            Verdict::Uncertain => uncertain = true,
            Verdict::Rejected => {}
        }
    }
    if uncertain {
        Err(ExtensionError::Uncertain(hash))
    } else if busy {
        Err(ExtensionError::Unavailable("relay unavailable".into()))
    } else {
        Err(ExtensionError::Rejected(
            "transaction rejected by validators".into(),
        ))
    }
}

async fn forward(client: &Client, url: Url, raw: Bytes, hash: B256) -> Verdict {
    let Ok(response) = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(raw.0)
        .send()
        .await
    else {
        return Verdict::Uncertain;
    };
    match response.status() {
        StatusCode::OK if bounded(response, 32).await.as_deref() == Some(hash.as_slice()) => {
            Verdict::Accepted
        }
        StatusCode::UNPROCESSABLE_ENTITY | StatusCode::CONFLICT => Verdict::Rejected,
        StatusCode::TOO_MANY_REQUESTS => Verdict::Busy,
        StatusCode::SERVICE_UNAVAILABLE => Verdict::NotReady,
        _ => Verdict::Uncertain,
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
