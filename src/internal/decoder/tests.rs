use super::*;
use crate::{
    Class, DnsName, RData, Rtype,
    internal::{encoder, protocol::question},
};

fn push(body: &[u8]) -> Vec<u8> {
    let mut frame = vec![0; 12];
    frame[2] = 0x30;
    frame.extend([0, 0x41]);
    frame.extend((body.len() as u16).to_be_bytes());
    frame.extend(body);
    frame
}

fn records(body: &[u8]) -> Vec<Change> {
    let Message::Push(batch) = decode(&push(body)).unwrap() else {
        panic!()
    };
    batch
}

fn record(owner: &[u8], ty: u16, class: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
    let mut rr = owner.to_vec();
    rr.extend(ty.to_be_bytes());
    rr.extend(class.to_be_bytes());
    rr.extend(ttl.to_be_bytes());
    rr.extend((data.len() as u16).to_be_bytes());
    rr.extend(data);
    rr
}

#[test]
fn subscribe_and_unsubscribe_wire_format() {
    let q = question("api.example.com.", Rtype::A, Class::IN).unwrap();
    let msg = encoder::subscribe(42, &q);
    assert_eq!(msg.len(), 0x25);
    assert_eq!(
        msg,
        b"\0\x2a\x30\0\0\0\0\0\0\0\0\0\0\x40\0\x15\x03api\x07example\x03com\0\0\x01\0\x01"
    );
    assert_eq!(
        encoder::unsubscribe(42),
        b"\0\0\x30\0\0\0\0\0\0\0\0\0\0\x42\0\x02\0\x2a"
    );
    assert!(matches!(
        decode(b"\0\x2a\xb0\0\0\0\0\0\0\0\0\0"),
        Ok(Message::Response {
            id: 42,
            rcode: Rcode::NOERROR,
            ..
        })
    ));
}

#[test]
fn adds_and_all_removal_scopes_keep_their_order() {
    let mut bytes = record(b"\x01a\0", 1, 1, 0, &[1, 2, 3, 4]);
    let ptr = b"\xc0\x10";
    for (ty, class, ttl, data) in [
        (1, 1, 0x8000_0000, &[][..]),
        (1, 1, u32::MAX, &[1, 2, 3, 4]),
        (1, 1, u32::MAX - 1, &[]),
        (255, 1, u32::MAX - 1, &[]),
        (123, 255, u32::MAX - 1, &[]),
    ] {
        bytes.extend(record(ptr, ty, class, ttl, data));
    }
    let batch = records(&bytes);
    let [
        Change::Add(add),
        Change::Remove { owner, class, data },
        Change::RemoveRrset { rtype, .. },
        Change::RemoveClass { .. },
        Change::RemoveName { .. },
    ] = &batch[..]
    else {
        panic!("{batch:?}")
    };
    assert_eq!(add.ttl().as_secs(), 0);
    assert_eq!(owner, add.owner());
    assert_eq!(*class, Class::IN);
    assert_eq!(data, add.data());
    assert_eq!(*rtype, Rtype::A);
    let other = question("A.", Rtype::AAAA, Class::IN).unwrap();
    assert_eq!(
        batch.iter().map(|c| c.matches(&other)).collect::<Vec<_>>(),
        [false, false, false, true, true]
    );
    let any = question("a", Rtype::ANY, Class::ANY).unwrap();
    assert!(batch.iter().all(|c| c.matches(&any)));
}

#[test]
fn compressed_name_rdata_and_unknown_data_are_owned() {
    let owner = b"\x03www\x04test\0";
    let mut bytes = record(owner, 5, 1, 60, b"\x03api\xc0\x14");
    let ptr = b"\xc0\x10";
    bytes.extend(record(ptr, 12, 1, 60, b"\xc0\x10"));
    bytes.extend(record(ptr, 33, 1, 60, b"\0\x01\0\x02\x01\xbb\xc0\x14"));
    bytes.extend(record(ptr, 16, 1, 60, b"\x01a\x02bc"));
    bytes.extend(record(ptr, 65280, 1, 0x7fff_ffff, b"\0\xff"));
    bytes.extend(record(ptr, 65280, 1, u32::MAX, b""));
    let mut changes = records(&bytes).into_iter();
    drop(bytes);
    let mut next = || match changes.next().unwrap() {
        Change::Add(rr) => rr.into_owner_and_data().1,
        _ => panic!(),
    };
    let RData::Cname(target) = next() else {
        panic!()
    };
    assert_eq!(target.cname(), &"api.test".parse::<DnsName>().unwrap());
    let RData::Ptr(target) = next() else { panic!() };
    assert_eq!(target.ptrdname(), &"www.test".parse::<DnsName>().unwrap());
    let RData::Srv(srv) = next() else { panic!() };
    assert_eq!(srv.target(), &"test".parse::<DnsName>().unwrap());
    let RData::Txt(txt) = next() else { panic!() };
    assert_eq!(txt.iter().collect::<Vec<_>>(), [&b"a"[..], &b"bc"[..]]);
    let RData::Unknown(raw) = next() else {
        panic!()
    };
    assert_eq!(raw.rtype(), Rtype::from_int(65280));
    assert_eq!(raw.data(), b"\0\xff");
    assert!(matches!(
        changes.next(),
        Some(Change::Remove {
            data: RData::Unknown(_),
            ..
        })
    ));
}

#[test]
fn frame_limits_include_tlvs_and_exclude_the_tcp_prefix() {
    let mut body = record(&[0], 65280, 1, 1, &vec![0; MAX_PUSH - 16 - 11]);
    let frame = push(&body);
    assert_eq!(frame.len(), MAX_PUSH);
    assert!(decode(&frame).is_ok());
    body.push(0);
    body[10] += 1;
    assert!(decode(&push(&body)).is_err());
    assert!(decode(&push(&[])).is_err());
}

#[test]
fn rejects_truncation_pointers_into_header_and_malformed_changes() {
    for rr in [
        record(&[0], 1, 1, 60, &[1, 2, 3]),
        record(&[0], 1, 255, 60, &[1, 2, 3, 4]),
        record(&[0], 255, 1, u32::MAX, b""),
        record(&[0], 1, 1, u32::MAX - 1, b"x"),
        record(b"\xc0\x10", 1, 1, 1, &[1, 2, 3, 4]),
        record(b"\xc0\x0c", 1, 1, 1, &[1, 2, 3, 4]),
        record(b"\xc0\x12", 1, 1, 1, &[1, 2, 3, 4]),
        record(b"\0", 5, 1, 60, b"\xc0\x02"),
        record(b"\0", 33, 1, 60, b"\0\x01\0\x02\0\x03\xc0\x09"),
    ] {
        assert!(decode(&push(&rr)).is_err(), "{rr:?}");
    }
    let mut frame = push(&record(b"\0", 1, 1, 10, &[1, 2, 3, 4]));
    for end in 0..frame.len() {
        assert!(decode(&frame[..end]).is_err());
    }
    // RDLEN extends into the following padding TLV.
    frame[15] -= 1;
    frame.pop();
    frame.extend([0, 3, 0, 0]);
    assert!(decode(&frame).is_err());
}

#[test]
fn validates_dso_direction_ids_and_control_lengths() {
    let mut frame = push(&[0, 0, 0, 1]);
    for code in [0x40, 0x41, 0x42, 0x43, 1, 2, 3] {
        frame[1] = 1;
        frame[13] = code;
        assert!(decode(&frame).is_err());
    }
    frame[13] = 90;
    assert!(matches!(decode(&frame), Ok(Message::Unsupported(1))));
    frame[1] = 0;
    assert!(decode(&frame).is_err());
    frame[2] = 0xb0;
    assert!(decode(&frame).is_err());
    frame[1] = 1;
    frame[13] = 0x40;
    assert!(decode(&frame).is_ok());
    frame[13] = 0x41;
    assert!(decode(&frame).is_err());
    frame[13] = 1;
    assert!(decode(&frame).is_err());
    frame[13] = 2;
    frame[3] = 5;
    assert!(matches!(decode(&frame),Ok(Message::Response{retry:Some(d),..}) if d.as_millis()==1));
    frame[11] = 1;
    assert!(decode(&frame).is_err());
    let mut keepalive = encoder::keepalive(0);
    keepalive[20..24].copy_from_slice(&9_999_u32.to_be_bytes());
    assert!(decode(&keepalive).is_err());
    keepalive[20..24].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(decode(&keepalive).is_ok());
}

#[test]
fn question_validation_and_case_folding() {
    assert_eq!(
        question(r"API\.v1.example.", Rtype::A, Class::IN).unwrap(),
        question(r"api\046v1.EXAMPLE", Rtype::A, Class::IN).unwrap()
    );
    for name in ["", "bad..name", "white space", "한글", &"a".repeat(64)] {
        assert!(question(name, Rtype::A, Class::IN).is_err());
    }
    for ty in [0, 41, 252, 65535] {
        assert!(question(".", Rtype::from_int(ty), Class::IN).is_err());
    }
}

#[test]
fn ignores_unknown_additional_tlvs_without_reading_them_as_data() {
    let mut frame = push(&record(b"\0", 1, 1, 60, &[1, 2, 3, 4]));
    frame.extend([0x80, 0x81, 0, 2, 0x55, 0xaa, 0, 3, 0, 1, 0]);
    assert!(matches!(decode(&frame),Ok(Message::Push(batch)) if batch.len()==1));
    frame.pop();
    assert!(decode(&frame).is_err());
}
