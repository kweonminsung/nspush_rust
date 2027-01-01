use super::*;
use tokio::time::{advance, pause, resume};

async fn elapse(seconds: u64) {
    pause();
    advance(Duration::from_secs(seconds)).await;
    tokio::task::yield_now().await;
    resume();
}

#[tokio::test]
async fn timeout_includes_tls_handshake() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = DnsPushClient::new(listener.local_addr().unwrap().to_string())
        .with_timeout(Duration::from_millis(100))
        .unwrap();
    let (connection, _pending) = tokio::join!(client.connect(), listener.accept());
    assert!(matches!(connection, Err(Error::Timeout)));
}

#[tokio::test]
async fn partial_bytes_do_not_reset_deadlines() {
    let (session, mut peer) = Server::new().await.connect().await;
    let (mut active, _) = peer.subscribe(&session, Rtype::A).await;
    let (pending, ()) = tokio::join!(session.subscribe("api.test", Rtype::AAAA), async {
        let msg = peer.read().await;
        let id = check_query(&msg, 28);
        peer.write(&response(id, 0)[..4]).await;
        elapse(2).await;
        peer.write(&response(id, 0)[4..8]).await;
        elapse(2).await;
    });
    assert!(matches!(pending, Err(Error::Timeout)));
    assert!(matches!(active.recv().await, Err(Error::Timeout)));
}

#[tokio::test]
async fn keepalive_negotiates_interval_and_does_not_expire_a_quiet_subscription() {
    let (session, mut peer) = Server::new().await.connect().await;
    let (mut sub, id) = peer.subscribe(&session, Rtype::A).await;
    elapse(16).await;
    let msg = peer.read().await;
    let kid = u16::from_be_bytes([msg[0], msg[1]]);
    assert_ne!(kid, id);
    assert_ne!(kid, 0);
    assert_eq!(&msg[2..], &keepalive(0, 15000, 15000)[4..]);
    peer.write(
        &[
            keepalive(kid, 1_000, 30_000),
            push(&change(1, 1, &[1, 2, 3, 4])),
        ]
        .concat(),
    )
    .await;
    assert!(sub.recv().await.unwrap().is_some());
    elapse(17).await;
    assert!(
        timeout(Duration::from_millis(40), sub.recv())
            .await
            .is_err()
    );
    elapse(14).await;
    assert_eq!(&peer.read().await[12..16], &[0, 1, 0, 8]);
    elapse(4).await;
    assert!(matches!(sub.recv().await, Err(Error::KeepaliveTimeout)));
}

#[tokio::test]
async fn server_keepalive_infinity_and_idle_close_after_last_unsubscribe() {
    let (session, mut peer) = Server::new().await.connect().await;
    let (mut sub, id) = peer.subscribe(&session, Rtype::A).await;
    peer.write(
        &[
            keepalive(0, 2_000, u32::MAX),
            push(&change(1, 1, &[1, 2, 3, 4])),
        ]
        .concat(),
    )
    .await;
    sub.recv().await.unwrap().unwrap();
    elapse(60).await;
    sub.unsubscribe().await.unwrap();
    check_unsubscribe(&peer.read().await, id);
    elapse(3).await;
    timeout(Duration::from_secs(1), session.closed())
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn request_rejection_and_session_retry_delay_are_distinct() {
    let server = Server::new().await;
    let (session, mut peer) = server.connect().await;
    let (mut sub, _) = peer.subscribe(&session, Rtype::A).await;
    let (pending, ()) = tokio::join!(session.subscribe("api.test", Rtype::AAAA), async {
        let id = check_query(&peer.read().await, 28);
        peer.write(&frame(id, 0xb005, Some((2, &5000u32.to_be_bytes()))))
            .await;
    });
    assert!(
        matches!(pending,Err(Error::SubscriptionRejected{rcode:Rcode::REFUSED,retry_delay}) if retry_delay.as_secs()==5)
    );
    assert!(matches!(
        session.subscribe("other.test", Rtype::A).await,
        Err(Error::RetryLater { .. })
    ));
    peer.write(&push(&change(1, 1, &[1, 2, 3, 4]))).await;
    assert!(sub.recv().await.unwrap().is_some());
    elapse(6).await;
    let (mut second, _) = peer.subscribe(&session, Rtype::AAAA).await;
    peer.write(&frame(0, 0x3002, Some((2, &20000u32.to_be_bytes()))))
        .await;
    assert!(
        matches!(sub.recv().await,Err(Error::RetryDelay{rcode:Rcode::SERVFAIL, retry_delay}) if retry_delay.as_secs()==20)
    );
    assert!(matches!(second.recv().await, Err(Error::RetryDelay { .. })));
    assert!(matches!(
        server.client.clone().connect().await,
        Err(Error::RetryLater { .. })
    ));
    elapse(21).await;
    let (new_session, _peer) = server.connect().await;
    new_session.close().await.unwrap();
}

#[tokio::test]
async fn notauth_with_explicit_zone_only_limits_that_zone() {
    let (session, mut peer) = Server::new().await.connect().await;
    let (_active, _) = peer.subscribe(&session, Rtype::A).await;
    let (result, ()) = tokio::join!(
        session.subscribe_in_zone("api.test", Rtype::AAAA, Class::IN, "test."),
        async {
            let id = check_query(&peer.read().await, 28);
            peer.write(&response(id, 9)).await;
        }
    );
    assert!(
        matches!(result,Err(Error::SubscriptionRejected{rcode:Rcode::NOTAUTH,retry_delay}) if retry_delay.as_secs()==300)
    );
    assert!(matches!(
        session.subscribe("www.TEST", Rtype::A).await,
        Err(Error::RetryLater { .. })
    ));
    let (result, ()) = tokio::join!(session.subscribe("api.other", Rtype::A), async {
        let m = peer.read().await;
        peer.write(&response(u16::from_be_bytes([m[0], m[1]]), 0))
            .await;
    });
    assert!(result.is_ok());
    session.close().await.unwrap();
}

#[tokio::test]
async fn initial_notimp_stops_dso_and_sets_a_default_retry_limit() {
    let server = Server::new().await;
    let (session, mut peer) = server.connect().await;
    let (result, ()) = tokio::join!(session.subscribe("api.test", Rtype::A), async {
        let id = check_query(&peer.read().await, 1);
        peer.write(&response(id, 4)).await;
    });
    assert!(
        matches!(result, Err(Error::SubscriptionRejected{rcode:Rcode::NOTIMP,retry_delay}) if retry_delay==Duration::from_secs(3600))
    );
    assert!(matches!(
        session.closed().await,
        Err(Error::SubscriptionRejected {
            rcode: Rcode::NOTIMP,
            ..
        })
    ));
    assert!(matches!(
        server.client.connect().await,
        Err(Error::RetryLater { .. })
    ));
}
