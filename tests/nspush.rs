#![cfg(feature = "client")]

mod support;
use nspush::{Change, Class, DnsPushClient, DnsPushError as Error, ParseError, Rcode, Rtype};
use support::*;
use tokio::{
    io::AsyncReadExt,
    time::{Duration, timeout},
};

#[path = "session/push.rs"]
mod push_tests;
#[path = "session/timeout.rs"]
mod timeout_tests;

#[tokio::test]
async fn validates_certificate_and_server_identity() {
    let server = Server::new().await;
    for client in [
        server.client.clone().with_server_name("wrong.test"),
        DnsPushClient::new(&server.address).with_server_name("push.test"),
    ] {
        let (result, peer) = tokio::join!(client.connect(), server.accept());
        assert!(matches!(result, Err(Error::Handshake(_))));
        assert!(peer.is_err());
    }
    let (session, mut peer) = server.connect().await;
    session.close().await.unwrap();
    assert_eq!(peer.0.read(&mut [0]).await.unwrap(), 0);
}

#[tokio::test]
async fn invalid_configuration_is_rejected_locally() {
    for address in [
        "",
        ":123",
        "::1:853",
        "x:0",
        "host",
        "[host]:853",
        "host:65536",
    ] {
        assert!(matches!(
            DnsPushClient::new(address).connect().await,
            Err(Error::InvalidAddress)
        ));
    }
    for timeout in [Duration::ZERO, Duration::MAX] {
        assert!(matches!(
            DnsPushClient::new("localhost:853").with_timeout(timeout),
            Err(Error::InvalidTimeout)
        ));
    }
    assert!(
        DnsPushClient::new("localhost:853")
            .with_timeout(None)
            .is_ok()
    );
    assert!(
        DnsPushClient::new("localhost:853")
            .with_root_certificate([1, 2, 3])
            .is_err()
    );
}

#[tokio::test]
async fn handles_fragmented_prefix_and_coalesced_answer_and_push() {
    let (session, mut peer) = Server::new().await.connect().await;
    let (sub, id) = tokio::join!(session.subscribe("api.test", Rtype::A), async {
        let id = check_query(&peer.read().await, 1);
        let msg = [response(id, 0), push(&change(1, 0, &[192, 0, 2, 10]))].concat();
        for part in [&msg[..1], &msg[1..6], &msg[6..]] {
            peer.write(part).await;
            tokio::task::yield_now().await;
        }
        id
    });
    let mut sub = sub.unwrap();
    let batch = sub.recv().await.unwrap().unwrap();
    assert!(matches!(&batch[..],[Change::Add(rr)] if rr.ttl().as_secs()==0));
    sub.unsubscribe().await.unwrap();
    check_unsubscribe(&peer.read().await, id);
    session.close().await.unwrap();
}

#[tokio::test]
async fn preserves_partial_frame_while_processing_another_command() {
    let (session, mut peer) = Server::new().await.connect().await;
    let (mut first, _) = peer.subscribe(&session, Rtype::A).await;
    let msg = push(&change(1, 60, &[1, 2, 3, 4]));
    peer.write(&msg[..10]).await;
    let (second, ()) = tokio::join!(session.subscribe("api.test", Rtype::AAAA), async {
        let id = check_query(&peer.read().await, 28);
        peer.write(&[msg[10..].to_vec(), response(id, 0)].concat())
            .await;
    });
    let mut second = second.unwrap();
    assert_eq!(first.recv().await.unwrap().unwrap().len(), 1);
    session.close().await.unwrap();
    assert_eq!(second.recv().await.unwrap(), None);
    assert_eq!(first.recv().await.unwrap(), None);
}

#[tokio::test]
async fn dropping_or_cancelling_unsubscribes_even_after_a_late_response() {
    let (session, mut peer) = Server::new().await.connect().await;
    let pending = tokio::spawn({
        let session = session.clone();
        async move { session.subscribe("api.test", Rtype::A).await }
    });
    let id = check_query(&peer.read().await, 1);
    assert!(matches!(
        session.subscribe("API.test.", Rtype::A).await,
        Err(Error::DuplicateSubscription)
    ));
    pending.abort();
    assert!(pending.await.unwrap_err().is_cancelled());
    peer.write(&response(id, 0)).await;
    check_unsubscribe(&peer.read().await, id);
    let (active, id) = peer.subscribe(&session, Rtype::A).await;
    assert!(matches!(
        session.subscribe("API.TEST", Rtype::A).await,
        Err(Error::DuplicateSubscription)
    ));
    drop(active);
    check_unsubscribe(&peer.read().await, id);
    session.close().await.unwrap();
}

#[tokio::test]
async fn unknown_request_gets_dsotypeni_but_malformed_frames_fail_the_session() {
    let (session, mut peer) = Server::new().await.connect().await;
    let (mut sub, _) = peer.subscribe(&session, Rtype::A).await;
    peer.write(&frame(42, 0x3000, Some((0xf011, &[])))).await;
    assert_eq!(peer.read().await, response(42, 11)[2..]);
    peer.write(&[0, 11]).await;
    assert!(matches!(sub.recv().await, Err(Error::Parse(_))));
    assert_eq!(sub.recv().await.unwrap(), None);
    assert!(matches!(session.closed().await, Err(Error::Parse(_))));
}

#[tokio::test]
async fn unknown_response_id_fails_pending_and_active_subscriptions() {
    let (session, mut peer) = Server::new().await.connect().await;
    let (mut sub, id) = peer.subscribe(&session, Rtype::A).await;
    let (second, ()) = tokio::join!(session.subscribe("api.test", Rtype::AAAA), async {
        peer.read().await;
        peer.write(&response(id, 0)).await;
    });
    assert!(matches!(second,Err(Error::Parse(ParseError::UnexpectedId(n))) if n==id));
    assert!(matches!(sub.recv().await,Err(Error::Parse(ParseError::UnexpectedId(n))) if n==id));
}

#[tokio::test]
async fn disconnection_is_not_a_graceful_end() {
    let (session, mut peer) = Server::new().await.connect().await;
    let (mut active, _) = peer.subscribe(&session, Rtype::A).await;
    peer.write(&[0, 18, 0]).await;
    drop(peer);
    assert!(matches!(active.recv().await, Err(Error::Disconnected)));
    assert!(matches!(session.closed().await, Err(Error::Disconnected)));
}

#[tokio::test]
async fn immediate_resubscribe_sends_unsubscribe_first() {
    let (session, mut peer) = Server::new().await.connect().await;
    let (old, id) = peer.subscribe(&session, Rtype::A).await;
    drop(old);
    let (next, ()) = tokio::join!(session.subscribe("api.test", Rtype::A), async {
        check_unsubscribe(&peer.read().await, id);
        let id = check_query(&peer.read().await, 1);
        peer.write(&response(id, 0)).await;
    });
    let mut next = next.unwrap();
    drop(session);
    // A live handle retains the session even after the initial owner drops it.
    peer.write(&push(&change(1, 1, &[192, 0, 2, 7]))).await;
    assert!(next.recv().await.unwrap().is_some());
}

#[tokio::test]
async fn explicit_close_releases_pending_and_active_handles() {
    let (session, mut peer) = Server::new().await.connect().await;
    let (mut sub, _) = peer.subscribe(&session, Rtype::A).await;
    let (pending, ()) = tokio::join!(session.subscribe("api.test", Rtype::AAAA), async {
        check_query(&peer.read().await, 28);
        session.clone().close().await.unwrap();
    });
    assert!(matches!(pending, Err(Error::Closed)));
    assert_eq!(sub.recv().await.unwrap(), None);
    assert_eq!(peer.0.read(&mut [0]).await.unwrap(), 0);
    assert!(matches!(
        session.subscribe("api.test", Rtype::A).await,
        Err(Error::Closed)
    ));
}

#[tokio::test]
async fn empty_question_can_receive_later_changes_and_ignores_stale_pushes() {
    let (session, mut peer) = Server::new().await.connect().await;
    let (mut a, _) = peer.subscribe(&session, Rtype::A).await;
    assert!(timeout(Duration::from_millis(10), a.recv()).await.is_err());
    peer.write(&push(&change(28, 30, &[0; 16]))).await;
    peer.write(&push(&change(1, 0x8000_0000, &[]))).await;
    peer.write(&push(&change(1, 60, &[1, 2, 3, 4]))).await;
    let batch = a.recv().await.unwrap().unwrap();
    assert!(matches!(&batch[..],[Change::Add(rr)] if rr.rtype()==Rtype::A));
    session.close().await.unwrap();
}
