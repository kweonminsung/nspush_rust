use super::*;

#[tokio::test]
async fn out_of_order_responses_and_interleaved_rrsets() {
    let (session, mut peer) = Server::new().await.connect().await;
    let (a, aaaa, (id4, id6)) = tokio::join!(
        session.subscribe("api.test", Rtype::A),
        session.subscribe("api.test", Rtype::AAAA),
        async {
            let mut m1 = peer.read().await;
            let mut m2 = peer.read().await;
            if m1[27] == 28 {
                std::mem::swap(&mut m1, &mut m2);
            }
            let (a, b) = (check_query(&m1, 1), check_query(&m2, 28));
            assert_ne!(a, b);
            peer.write(&[response(b, 0), response(a, 0)].concat()).await;
            (a, b)
        }
    );
    let mut a = a.unwrap();
    let mut aaaa = aaaa.unwrap();
    let (mut any, _) = peer.subscribe(&session, Rtype::ANY).await;
    let mut wrong = change(1, 60, &[1, 2, 3, 4]);
    wrong[1] = b'x';
    let batch = [
        change(1, 1, &[192, 0, 2, 1]),
        wrong,
        change(28, 2, &[0; 16]),
        change(5, 3, b"\x03srv\xc0\x14"),
        change(1, u32::MAX - 1, &[]),
    ]
    .concat();
    peer.write(&push(&batch)).await;
    let four = a.recv().await.unwrap().unwrap();
    let six = aaaa.recv().await.unwrap().unwrap();
    let all = any.recv().await.unwrap().unwrap();
    assert!(
        matches!(&four[..],[Change::Add(rr),Change::Add(alias),Change::RemoveRrset{..}] if rr.rtype()==Rtype::A && alias.rtype()==Rtype::CNAME)
    );
    assert!(
        matches!(&six[..],[Change::Add(rr),Change::Add(alias)] if rr.rtype()==Rtype::AAAA && alias.rtype()==Rtype::CNAME)
    );
    assert_eq!(all.len(), 4);
    a.unsubscribe().await.unwrap();
    check_unsubscribe(&peer.read().await, id4);
    peer.write(&push(
        &[change(1, 3, &[1, 2, 3, 4]), change(28, u32::MAX, &[0; 16])].concat(),
    ))
    .await;
    assert!(matches!(
        &aaaa.recv().await.unwrap().unwrap()[..],
        [Change::Remove { .. }]
    ));
    aaaa.unsubscribe().await.unwrap();
    check_unsubscribe(&peer.read().await, id6);
    session.close().await.unwrap();
}

#[tokio::test]
async fn lagging_receiver_does_not_block_other_questions() {
    let (session, mut peer) = Server::new().await.connect().await;
    let (mut slow, id) = peer.subscribe(&session, Rtype::A).await;
    let (mut fast, _) = peer.subscribe(&session, Rtype::AAAA).await;
    let mut frames = push(&change(1, 20, &[1, 2, 3, 4])).repeat(34);
    frames.extend(push(&change(28, 20, &[0; 16])));
    peer.write(&frames).await;
    check_unsubscribe(&peer.read().await, id);
    assert!(fast.recv().await.unwrap().is_some());
    for _ in 0..32 {
        assert!(slow.recv().await.unwrap().is_some());
    }
    assert!(matches!(slow.recv().await, Err(Error::Lagged)));
    assert_eq!(slow.recv().await.unwrap(), None);
    session.close().await.unwrap();
}

#[tokio::test]
async fn class_filter_and_name_removal() {
    let (session, mut peer) = Server::new().await.connect().await;
    let (mut inet, _) = peer.subscribe(&session, Rtype::A).await;
    let (other, ()) = tokio::join!(
        session.subscribe_class("api.test", Rtype::A, Class::ANY),
        async {
            let msg = peer.read().await;
            assert_eq!(&msg[28..], &[0, 255]);
            peer.write(&response(u16::from_be_bytes([msg[0], msg[1]]), 0))
                .await;
        }
    );
    let mut other = other.unwrap();
    let mut ch = change(1, 5, &[1, 2, 3, 4]);
    ch[13] = 3;
    let mut all = change(0, u32::MAX - 1, &[]);
    all[13] = 255;
    peer.write(&push(&[ch, all].concat())).await;
    assert_eq!(other.recv().await.unwrap().unwrap().len(), 2);
    assert!(matches!(
        &inet.recv().await.unwrap().unwrap()[..],
        [Change::RemoveName { .. }]
    ));
    session.close().await.unwrap();
}
