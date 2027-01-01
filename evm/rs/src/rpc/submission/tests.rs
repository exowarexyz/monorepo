use super::*;
use crate::{
    parse_spec_id, BlockRecord, ForkSchedule, PreparedBlock, Reader, RpcConfig, RpcServer,
    StandardEvmRules, StateDiff, StoreConfig,
};
use alloy_consensus::Header;
use axum::{
    body::Bytes as Body,
    response::{IntoResponse as _, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};
use tokio::{
    net::TcpListener,
    sync::{mpsc, oneshot},
};

const CHAIN: ChainIdentity = ChainIdentity::new(13370, B256::ZERO);

async fn serve(app: Router, path: &str) -> Url {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{address}{path}").parse().unwrap()
}

#[test]
fn only_public_ips_and_plain_dns_names_can_be_relays() {
    for (host, port, expected) in [
        ("8.8.8.8", 443, "https://8.8.8.8/v1/transactions"),
        (
            "2606:4700:4700::1111",
            444,
            "https://[2606:4700:4700::1111]:444/v1/transactions",
        ),
        (
            "Relay.Example",
            9443,
            "https://relay.example:9443/v1/transactions",
        ),
    ] {
        assert_eq!(relay_url(host, port).unwrap().as_str(), expected);
    }

    // URL normalization and the connector must agree about numeric hosts.
    for host in [
        "127.0.0.1",
        "10.0.0.1",
        "100.64.0.2",
        "169.254.169.254",
        "224.0.0.9",
        "0.0.0.0",
        "127.1",
        "2130706433",
        "0x7f000001",
        "0177.0.0.1",
        "::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "64:ff9b::7f00:1",
        "2002:7f00:1::",
        "fc00::1",
        "ff00::1",
        "u@evil",
        "https://evil",
        "evil?q=x",
        "evil:80",
        "evil/path",
        "evil%2ftx",
        "a..b",
    ] {
        assert!(relay_url(host, 443).is_none(), "{host}");
    }
    assert!(relay_url("relay.example", 0).is_none());
    for url in [
        "http://relay.example/feed",
        "http://192.168.0.1/feed",
        "https://user@host/feed",
        "file:///feed",
    ] {
        assert!(Submission::new(CHAIN, url.parse().unwrap()).is_err());
    }
}

#[tokio::test]
async fn discovery_follows_the_active_slot_and_rejects_wrong_or_older_chains() {
    let mut body = json!({
        "chain_id": CHAIN.chain_id, "genesis": CHAIN.genesis, "height": 42, "epoch": 7,
        "view": 3, "leader": 2,
        "validators": [["a.example", 443], null, ["b.example", 443], ["b.example", 443], ["127.0.0.1", 443]]
    });
    let (publisher, data) = watch::channel(body.clone());
    let app = Router::new().route(
        "/v1/validators",
        get(move || async move { Json(data.borrow().clone()) }),
    );
    let router = Submission::new(CHAIN, serve(app, "/v1/validators").await).unwrap();
    let mut routes = router.target.clone();
    let a = relay_url("a.example", 443).unwrap();
    let b = relay_url("b.example", 443).unwrap();
    let wait = async |rx: &mut watch::Receiver<Option<Target>>, expected: Option<Url>| {
        time::timeout(
            Duration::from_secs(5),
            rx.wait_for(|t| t.as_ref().map(|t| &t.url) == expected.as_ref()),
        )
        .await
        .unwrap()
        .unwrap();
    };
    wait(&mut routes, Some(b)).await;

    // A nullification changes the leader before the next block is published.
    body["view"] = json!(17);
    body["leader"] = json!(0);
    publisher.send(body.clone()).unwrap();
    wait(&mut routes, Some(a.clone())).await;

    // A finalized address edit changes the destination without moving the view.
    body["height"] = json!(43);
    body["validators"][0] = json!(["8.8.8.8", 8443]);
    let live = Some(relay_url("8.8.8.8", 8443).unwrap());
    publisher.send(body.clone()).unwrap();
    wait(&mut routes, live.clone()).await;

    // Bad observations withdraw the previous relay. A valid update restores it.
    for (key, bad) in [
        ("genesis", json!(B256::repeat_byte(1))),
        ("chain_id", json!(1)),
        ("epoch", json!(6)),
        ("view", json!(16)),
        ("height", json!(42)),
        ("leader", json!(5)),
        ("validators", json!(vec![Value::Null; MAX_ROSTER + 1])),
    ] {
        let mut invalid = body.clone();
        invalid[key] = bad;
        if key == "leader" {
            invalid["epoch"] = json!(u64::MAX);
        }
        publisher.send(invalid).unwrap();
        wait(&mut routes, None).await;
        assert!(fresh(&routes).is_none());
        publisher.send(body.clone()).unwrap();
        wait(&mut routes, live.clone()).await;
    }

    // A missing or unusable leader endpoint must never route to the next validator.
    body["epoch"] = json!(8);
    body["view"] = json!(1);
    body["validators"] = json!([null, ["a.example", 443]]);
    publisher.send(body.clone()).unwrap();
    wait(&mut routes, None).await;
    body["leader"] = json!(1);
    body["view"] = json!(2);
    publisher.send(body.clone()).unwrap();
    wait(&mut routes, Some(a)).await;
    body["leader"] = json!(0);
    body["view"] = json!(3);
    body["validators"][0] = json!(["127.0.0.1", 443]);
    publisher.send(body).unwrap();
    wait(&mut routes, None).await;
}

type Attempt = (Body, oneshot::Sender<Response>);

async fn relay() -> (Url, mpsc::Receiver<Attempt>) {
    let (tx, rx) = mpsc::channel(4);
    let app = Router::new().route(
        "/v1/transactions",
        post(move |bytes: Body| async move {
            let (reply, received) = oneshot::channel();
            tx.send((bytes, reply)).await.unwrap();
            received.await.unwrap()
        }),
    );
    (serve(app, "/v1/transactions").await, rx)
}

fn target(url: Url) -> Option<Target> {
    Some(Target {
        observed: Instant::now(),
        url,
    })
}

#[tokio::test(start_paused = true)]
async fn stale_or_closed_discovery_withdraws_the_last_known_leader() {
    let relay = relay_url("relay.example", 443).unwrap();
    let (publisher, routes) = watch::channel(target(relay.clone()));
    assert!(fresh(&routes).is_some());
    time::advance(TIMEOUT).await;
    assert!(fresh(&routes).is_none());
    publisher.send(target(relay)).unwrap();
    assert!(fresh(&routes).is_some());
    drop(publisher);
    assert!(fresh(&routes).is_none());
}

// Inject loopback sockets after destination validation. Only the test owns these URLs.
fn submission(target: watch::Receiver<Option<Target>>) -> Submission {
    Submission {
        target,
        client: transport().build().unwrap(),
        capacity: Arc::new(Semaphore::new(1)),
    }
}

fn server(submit: Submission) -> RpcServer<StandardEvmRules, Submission> {
    let reader = Reader::connect(
        &StoreConfig {
            url: "http://127.0.0.1:1".into(),
            prefix: None,
        },
        CHAIN,
    )
    .unwrap();
    let rules = StandardEvmRules::new(
        CHAIN.chain_id,
        ForkSchedule::fixed(parse_spec_id("osaka").unwrap()),
    );
    RpcServer::with_extensions(reader, rules, submit, RpcConfig::default())
}

async fn send(server: &RpcServer<StandardEvmRules, Submission>, raw: &Bytes) -> Value {
    let payload = json!({"jsonrpc":"2.0","id":1,"method":"eth_sendRawTransaction","params":[raw]});
    let reply = server.handle(payload.to_string().as_bytes()).await.unwrap();
    serde_json::from_str(&reply).unwrap()
}

#[tokio::test]
async fn a_change_of_leader_only_affects_new_submissions() {
    let (a, mut first) = relay().await;
    let (b, mut next) = relay().await;
    let (update, routes) = watch::channel(target(a));
    let submit = submission(routes);
    let rpc = server(submit.clone());
    let raw = Bytes::from_static(&[0x7a, 0x80, 0x01]);
    let hash = keccak256(&raw);

    // Hold the request across an election. It still owns the one available permit.
    let change = async {
        let (original, pending) = first.recv().await.unwrap();
        assert_eq!(original, raw.0);
        update.send(target(b)).unwrap();
        assert!(matches!(
            submit.submit_raw_transaction(raw.clone()).await,
            Err(ExtensionError::Unavailable(_))
        ));
        time::sleep(POLL * 2).await;
        pending
            .send(StatusCode::SERVICE_UNAVAILABLE.into_response())
            .unwrap();
    };
    let (reply, ()) = time::timeout(Duration::from_secs(5), async {
        tokio::join!(send(&rpc, &raw), change)
    })
    .await
    .unwrap();
    assert_eq!(reply["error"]["code"], -32000);
    assert!(first.try_recv().is_err());
    assert!(next.try_recv().is_err());

    // Only another wallet request may send the bytes to the new leader.
    let accept = async {
        let (request, reply) = next.recv().await.unwrap();
        assert_eq!(request, raw.0);
        reply.send(hash.to_vec().into_response()).unwrap();
    };
    let (reply, ()) = time::timeout(Duration::from_secs(5), async {
        tokio::join!(send(&rpc, &raw), accept)
    })
    .await
    .unwrap();
    assert_eq!(reply["result"], json!(hash));
    assert!(first.try_recv().is_err());
    assert!(next.try_recv().is_err());
}

#[tokio::test]
async fn a_lost_or_wrong_acknowledgement_cannot_become_a_definite_rejection() {
    let (a, mut first) = relay().await;
    let (trap, mut redirected) = relay().await;
    let (_publish, routes) = watch::channel(target(a));
    let rpc = server(submission(routes));
    let raw = Bytes::from_static(&[0x7a, 0x81]);
    let hash = keccak256(&raw);

    // A lost or malformed reply can follow a successful admission.
    for (response, code) in [
        (StatusCode::UNPROCESSABLE_ENTITY.into_response(), -32000),
        (StatusCode::CONFLICT.into_response(), -32000),
        (StatusCode::TOO_MANY_REQUESTS.into_response(), -32000),
        (StatusCode::SERVICE_UNAVAILABLE.into_response(), -32000),
        (vec![0u8; 32].into_response(), -32603),
        ([hash.as_slice(), &[0]].concat().into_response(), -32603),
        (StatusCode::BAD_GATEWAY.into_response(), -32603),
        (
            axum::response::Redirect::temporary(trap.as_str()).into_response(),
            -32603,
        ),
    ] {
        let respond = async {
            let (_, reply) = first.recv().await.unwrap();
            reply.send(response).unwrap();
        };
        let (reply, ()) = time::timeout(Duration::from_secs(5), async {
            tokio::join!(send(&rpc, &raw), respond)
        })
        .await
        .unwrap();
        assert_eq!(reply["error"]["code"], code);
        assert!(first.try_recv().is_err());
        assert!(redirected.try_recv().is_err());
        if code == -32603 {
            assert_eq!(reply["error"]["data"], json!(hash));
        }
    }
}

#[tokio::test]
async fn only_a_matching_hash_acknowledges_a_submission() {
    let (a, mut first) = relay().await;
    let (publish, routes) = watch::channel(target(a));
    let submit = submission(routes);
    let raw = Bytes::from_static(&[2, 1]);
    let hash = keccak256(&raw);
    let accept = async {
        let (request, reply) = first.recv().await.unwrap();
        assert_eq!(request, raw.0);
        reply.send(hash.to_vec().into_response()).unwrap();
    };
    let (result, ()) = time::timeout(Duration::from_secs(5), async {
        tokio::join!(submit.submit_raw_transaction(raw.clone()), accept)
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap(), hash);
    assert!(first.try_recv().is_err());

    // Neither missing routes nor an oversized request can reach a validator.
    publish.send(None).unwrap();
    assert!(matches!(
        submit.submit_raw_transaction(raw).await,
        Err(ExtensionError::Unavailable(_))
    ));
    assert!(matches!(
        submit
            .submit_raw_transaction(vec![0; MAX_TRANSACTION_BYTES + 1].into())
            .await,
        Err(ExtensionError::Rejected(_))
    ));
    assert!(first.try_recv().is_err());
}

/// The first two blocks belong to one committee. Block one edits a
/// relay, and block two installs the next committee.
#[derive(Default)]
struct Election {
    height: u64,
    view: u8,
}

impl RelayElection for Election {
    type Error = ReadError;

    async fn install(
        &mut self,
        chain: ChainIdentity,
        header: HeaderRecord,
        state: HistoricalDatabase,
    ) -> Result<(), ReadError> {
        assert_eq!(chain, CHAIN);
        assert_eq!(header.number(), state.block());
        if self.height / 2 != header.number() / 2 {
            self.view = 0;
        }
        self.height = header.number();
        Ok(())
    }

    fn advance(&mut self, certificate: &[u8]) -> bool {
        let [0xc0, epoch, view] = *certificate else {
            return false;
        };
        if u64::from(epoch) != self.height / 2 || view <= self.view {
            return false;
        }
        self.view = view;
        true
    }

    fn current(&self) -> (u64, Option<(&str, u16)>) {
        let relay = match self.view {
            1 if self.height == 0 => Some(("a.example", 443)),
            1 => Some(("edited.example", 9443)),
            2 => Some(("b.example", 443)),
            3 => Some(("127.0.0.1", 443)),
            _ => None,
        };
        (self.height / 2, relay)
    }
}

fn publish(rpc: &RpcServer<StandardEvmRules, Submission>, number: u64) {
    let header = Header {
        number,
        ..Default::default()
    };
    let record = BlockRecord::new(header, vec![], vec![], vec![]);
    let block = PreparedBlock::ethereum(
        &record,
        &StateDiff::default(),
        &StandardEvmRules::new(CHAIN.chain_id, ForkSchedule::osaka()),
    )
    .unwrap();
    rpc.notify_block(&block, number + 1);
}

#[tokio::test(start_paused = true)]
async fn certificates_and_indexed_relay_edits_update_one_in_memory_route() {
    // Only the held head is available. The Store endpoint has no listener.
    let (submit, mut routes) = Submission::streamed(CHAIN, Election::default()).unwrap();
    let rpc = server(submit.clone());
    rpc.start_head_task();
    publish(&rpc, 0);
    assert!(!routes.certificate(&[0xc0, 0, 1]));
    routes = routes.refresh(rpc.reader()).await.unwrap();
    assert!(fresh(&submit.target).is_none());
    assert!(routes.certificate(&[0xc0, 0, 1]));
    assert_eq!(fresh(&submit.target), relay_url("a.example", 443));

    // An edit at the same view takes effect without refreshing proof age.
    time::advance(TIMEOUT / 2).await;
    publish(&rpc, 1);
    routes = routes.refresh(rpc.reader()).await.unwrap();
    assert_eq!(fresh(&submit.target), relay_url("edited.example", 9443));
    assert!(!routes.certificate(&[0xc0, 0, 1]));
    assert!(!routes.certificate(&[0xff, 0, 90]));
    time::advance(TIMEOUT / 2).await;
    assert!(fresh(&submit.target).is_none());

    // A skipped view changes the destination without another block.
    assert!(routes.certificate(&[0xc0, 0, 2]));
    assert_eq!(fresh(&submit.target), relay_url("b.example", 443));
    assert!(routes.certificate(&[0xc0, 0, 3]));
    assert!(fresh(&submit.target).is_none());
    assert!(!routes.certificate(&[0xc0, 0, 2]));
    assert!(routes.certificate(&[0xc0, 0, 4]));
    assert!(fresh(&submit.target).is_none());

    // A new epoch needs its own certificate. Disconnecting closes the route.
    publish(&rpc, 2);
    routes = routes.refresh(rpc.reader()).await.unwrap();
    assert!(!routes.certificate(&[0xc0, 0, 5]));
    assert!(fresh(&submit.target).is_none());
    assert!(routes.certificate(&[0xc0, 1, 1]));
    assert_eq!(fresh(&submit.target), relay_url("edited.example", 9443));
    drop(routes);
    assert!(fresh(&submit.target).is_none());
}
