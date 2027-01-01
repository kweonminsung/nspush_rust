#![cfg(feature = "server")]

#[path = "support/tls.rs"]
mod tls;
use nspush::{
    Change, DnsPushError, DnsPushServer, DnsRecord, RData, Rtype,
    rdata::A,
    server::{DnsMessage, Handler, Question, Reject, Subscription},
};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::timeout,
};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs},
};

const NAME: &[u8] = b"\x03api\x04test\x00";
type Feed = mpsc::Sender<Vec<Change>>;

struct Zone(mpsc::Sender<Feed>);
fn record(ip: u8) -> DnsRecord {
    (
        "api.test".parse().unwrap(),
        60,
        RData::A(A::from_octets(192, 0, 2, ip)),
    )
        .into()
}

impl Handler for Zone {
    async fn subscribe(&self, q: &Question) -> Result<Subscription, Reject> {
        if q.qname().as_slice() != NAME {
            return Err(Reject::NotAuth);
        }
        let initial = if q.qtype() == Rtype::A {
            vec![record(10)]
        } else {
            Vec::new()
        };
        let (tx, rx) = mpsc::channel(4);
        self.0.send(tx).await.unwrap();
        Ok(Subscription::new(initial, rx))
    }

    async fn query(&self, mut request: DnsMessage) -> DnsMessage {
        request.header_mut().set_qr(true);
        request.header_mut().set_aa(true);
        request
    }
}

struct Peer {
    tls: TlsStream<TcpStream>,
    feeds: mpsc::Receiver<Feed>,
    task: tokio::task::JoinHandle<Result<(), DnsPushError>>,
}

impl Peer {
    async fn new() -> Self {
        let (acceptor, cert) = tls::identity();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (tx, feeds) = mpsc::channel(8);
        let task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let stream = acceptor.accept(socket).await.unwrap();
            DnsPushServer {
                max_subscriptions: 2,
                ..Default::default()
            }
            .serve(stream, Zone(tx))
            .await
        });
        let mut roots = RootCertStore::empty();
        roots.add(cert).unwrap();
        let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let socket = TcpStream::connect(address).await.unwrap();
        socket.set_nodelay(true).unwrap();
        let tls = TlsConnector::from(Arc::new(config))
            .connect("push.test".try_into().unwrap(), socket)
            .await
            .unwrap();
        Self { tls, feeds, task }
    }

    async fn send(&mut self, msg: &[u8]) {
        self.tls.write_u16(msg.len() as u16).await.unwrap();
        self.tls.write_all(msg).await.unwrap();
        self.tls.flush().await.unwrap();
    }

    async fn read(&mut self) -> Vec<u8> {
        timeout(Duration::from_secs(3), async {
            let mut frame = vec![0u8; self.tls.read_u16().await.unwrap() as usize];
            self.tls.read_exact(&mut frame).await.unwrap();
            frame
        })
        .await
        .unwrap()
    }

    async fn finish(self) -> Result<(), DnsPushError> {
        timeout(Duration::from_secs(3), self.task)
            .await
            .unwrap()
            .unwrap()
    }
}

// Independent wire fixtures. These tests also run with no client feature.
fn request(id: u16, kind: u16, body: &[u8]) -> Vec<u8> {
    let mut msg = vec![0; 12];
    msg[..2].copy_from_slice(&id.to_be_bytes());
    msg[2] = 0x30;
    msg.extend(kind.to_be_bytes());
    msg.extend((body.len() as u16).to_be_bytes());
    msg.extend(body);
    msg
}

fn subscribe(id: u16, ty: u8) -> Vec<u8> {
    request(id, 0x40, &[NAME, &[0, ty, 0, 1]].concat())
}

#[tokio::test]
async fn ordinary_query_keepalive_and_subscriptions_share_tls() {
    let mut peer = Peer::new().await;
    peer.send(&request(7, 1, &[0; 8])).await;
    let mut answer = request(7, 1, &[0, 0, 58, 152, 0, 0, 58, 152]);
    answer[2] = 0xb0;
    assert_eq!(peer.read().await, answer);

    // A name without AAAA records succeeds without an empty PUSH.
    peer.send(&subscribe(1, 28)).await;
    assert_eq!(peer.read().await, [0, 1, 0xb0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let ipv6 = peer.feeds.recv().await.unwrap();
    peer.send(&subscribe(2, 1)).await;
    assert_eq!(peer.read().await, [0, 2, 0xb0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let ipv4 = peer.feeds.recv().await.unwrap();
    let rr = [NAME, &[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 10]].concat();
    assert_eq!(peer.read().await, request(0, 0x41, &rr));

    let mut query = [
        b"\x00\x09\0\0\0\x01\0\0\0\0\0\0".as_slice(),
        NAME,
        &[0, 28, 0, 1],
    ]
    .concat();
    peer.send(&query).await;
    query[2] = 0x84;
    assert_eq!(peer.read().await, query);
    peer.send(&subscribe(3, 16)).await;
    assert_eq!(&peer.read().await[..4], &[0, 3, 0xb0, 5]);
    peer.send(&request(0, 0x42, &[0, 3])).await;
    peer.send(&request(0, 0x42, &[0, 1])).await;
    timeout(Duration::from_secs(2), ipv6.closed())
        .await
        .unwrap();
    assert!(!ipv4.is_closed());
    peer.send(&request(1, 0x8888, &[])).await;
    assert_eq!(&peer.read().await[..4], &[0, 1, 0xb0, 11]);

    ipv4.send(vec![Change::RemoveName {
        owner: "api.test".parse().unwrap(),
    }])
    .await
    .unwrap();
    let remove = [NAME, &[0, 0, 0, 255, 255, 255, 255, 254, 0, 0]].concat();
    assert_eq!(peer.read().await, request(0, 0x41, &remove));
    peer.tls.shutdown().await.unwrap();
    peer.finish().await.unwrap();
    assert!(ipv4.is_closed());
}

#[tokio::test]
async fn fatal_duplicate_questions_ignore_case() {
    let mut peer = Peer::new().await;
    peer.send(&subscribe(3, 28)).await;
    peer.read().await;
    let mut duplicate = subscribe(4, 28);
    duplicate[17] = b'A';
    peer.send(&duplicate).await;
    assert!(matches!(
        peer.finish().await,
        Err(DnsPushError::DuplicateSubscription)
    ));
}

#[tokio::test]
async fn fatal_active_id_reuse() {
    let mut peer = Peer::new().await;
    peer.send(&subscribe(42, 28)).await;
    peer.read().await;
    peer.send(&subscribe(42, 1)).await;
    assert!(matches!(
        peer.finish().await,
        Err(DnsPushError::Parse(nspush::ParseError::UnexpectedId(42)))
    ));
}

#[tokio::test]
async fn rejects_unrelated_records_from_a_handler() {
    let mut peer = Peer::new().await;
    peer.send(&subscribe(1, 28)).await;
    peer.read().await;
    peer.feeds
        .recv()
        .await
        .unwrap()
        .send(vec![Change::Add(record(10))])
        .await
        .unwrap();
    assert!(matches!(
        peer.finish().await,
        Err(DnsPushError::InvalidChange(_))
    ));
}

#[tokio::test]
async fn lost_feed_sends_retry_delay() {
    let mut peer = Peer::new().await;
    peer.send(&subscribe(1, 28)).await;
    peer.read().await;
    drop(peer.feeds.recv().await.unwrap());
    assert_eq!(peer.read().await, request(0, 2, &5000u32.to_be_bytes()));
    peer.tls.shutdown().await.unwrap();
    peer.finish().await.unwrap();
}

#[tokio::test]
async fn idle_keepalives_cannot_keep_an_empty_session_alive() {
    let mut peer = Peer::new().await;
    peer.send(&request(3, 1, &[0; 8])).await;
    peer.read().await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    assert!(matches!(peer.finish().await, Err(DnsPushError::Timeout)));
}

#[cfg(feature = "client")]
#[tokio::test]
async fn client_server_lifecycle() {
    timeout(Duration::from_secs(5), exercise_client())
        .await
        .unwrap()
}

#[cfg(feature = "client")]
async fn exercise_client() {
    use domain::base::Ttl;
    use nspush::{DnsPushClient, Rcode};
    use tokio::sync::oneshot;

    let (acceptor, cert) = tls::identity();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = DnsPushClient::new(listener.local_addr().unwrap().to_string())
        .with_server_name("push.test")
        .with_root_certificate(cert)
        .unwrap();
    let (tx, mut feeds) = mpsc::channel(4);
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let stream = acceptor.accept(socket).await.unwrap();
        DnsPushServer::default()
            .serve_until(stream, Zone(tx), async {
                stopped.await.unwrap();
                Duration::from_secs(7)
            })
            .await
    });
    let session = client.connect().await.unwrap();
    let mut a = session.subscribe("api.test", Rtype::A).await.unwrap();
    let ip = feeds.recv().await.unwrap();
    assert_eq!(a.recv().await.unwrap().unwrap(), [Change::Add(record(10))]);
    assert!(matches!(
        session.subscribe("other.test", Rtype::A).await,
        Err(DnsPushError::SubscriptionRejected {
            rcode: Rcode::NOTAUTH,
            ..
        })
    ));
    let mut soa = session.subscribe("api.test", Rtype::SOA).await.unwrap();
    let serial = feeds.recv().await.unwrap();
    let mut ds = session.subscribe("api.test", Rtype::DS).await.unwrap();
    let delegation = feeds.recv().await.unwrap();
    let owner = record(10).owner().clone();
    let first = Change::Add(
        (
            owner.clone(),
            60,
            RData::Soa(nspush::rdata::Soa::new(
                "ns.api.test".parse().unwrap(),
                "admin.api.test".parse().unwrap(),
                1042u32.into(),
                Ttl::from_secs(3600),
                Ttl::from_secs(600),
                Ttl::from_secs(86400),
                Ttl::from_secs(300),
            )),
        )
            .into(),
    );
    let key = RData::Ds(nspush::rdata::Ds::new(123, 13u8.into(), 2u8.into(), vec![7; 32]).unwrap());
    let ds_changes = vec![
        Change::Add((owner.clone(), 60, key.clone()).into()),
        Change::Remove {
            owner: owner.clone(),
            class: nspush::Class::IN,
            data: key,
        },
    ];
    serial.send(vec![first.clone()]).await.unwrap();
    delegation.send(ds_changes.clone()).await.unwrap();
    assert_eq!(soa.recv().await.unwrap().unwrap(), [first]);
    assert_eq!(ds.recv().await.unwrap().unwrap(), ds_changes);
    soa.unsubscribe().await.unwrap();
    serial.closed().await;
    assert!(!ip.is_closed());

    // Check that every new frame starts a fresh compression dictionary.
    let many: Vec<_> = (0..1400u32)
        .map(|i| {
            Change::Add(
                (
                    owner.clone(),
                    10,
                    RData::A(A::from_octets(10, 0, (i >> 8) as u8, i as u8)),
                )
                    .into(),
            )
        })
        .collect();
    ip.send(many.clone()).await.unwrap();
    let mut observed = a.recv().await.unwrap().unwrap();
    assert!(observed.len() < many.len());
    while observed.len() < many.len() {
        observed.extend(a.recv().await.unwrap().unwrap());
    }
    assert_eq!(observed, many);
    let removals = vec![
        Change::RemoveRrset {
            owner: owner.clone(),
            class: nspush::Class::IN,
            rtype: Rtype::A,
        },
        Change::RemoveClass {
            owner: owner.clone(),
            class: nspush::Class::IN,
        },
        Change::RemoveName { owner },
    ];
    ip.send(removals.clone()).await.unwrap();
    assert_eq!(a.recv().await.unwrap().unwrap(), removals);
    stop.send(()).unwrap();
    assert!(
        matches!(session.closed().await, Err(DnsPushError::RetryDelay { retry_delay, .. }) if retry_delay == Duration::from_secs(7))
    );
    assert!(matches!(
        client.connect().await,
        Err(DnsPushError::RetryLater { .. })
    ));
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn padded_request_gets_padded_reply_and_edns_keepalive_is_fatal() {
    let mut peer = Peer::new().await;
    let mut request = subscribe(1, 28);
    request.extend([0, 3, 0, 2, 0xaa, 0xbb]);
    peer.send(&request).await;
    let response = peer.read().await;
    assert_eq!(response.len(), 128);
    assert_eq!(&response[12..16], &[0, 3, 0, 112]);
    assert!(response[16..].iter().all(|byte| *byte == 0));

    let query = [
        b"\x00\x09\0\0\0\x01\0\0\0\0\0\x01".as_slice(),
        NAME,
        &[0, 28, 0, 1],
        &[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 4, 0, 11, 0, 0],
    ]
    .concat();
    peer.send(&query).await;
    assert!(matches!(peer.finish().await, Err(DnsPushError::Parse(_))));
}
