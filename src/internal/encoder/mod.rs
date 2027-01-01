use super::constants::*;
#[cfg(feature = "client")]
use super::protocol::Query;

pub(crate) fn header(id: u16, flags: u16) -> Vec<u8> {
    let mut msg = vec![0; HEADER_LEN];
    msg[..2].copy_from_slice(&id.to_be_bytes());
    msg[2..4].copy_from_slice(&flags.to_be_bytes());
    msg
}

pub(crate) fn request(id: u16, kind: u16, length: u16) -> Vec<u8> {
    let mut msg = header(id, 0x3000);
    msg.extend(kind.to_be_bytes());
    msg.extend(length.to_be_bytes());
    msg
}

#[cfg(feature = "client")]
pub(super) fn subscribe(id: u16, q: &Query) -> Vec<u8> {
    // An absolute wire name is at most 255 bytes, followed by TYPE and CLASS.
    let mut msg = request(id, SUBSCRIBE, q.qname().as_slice().len() as u16 + 4);
    q.compose(&mut msg).expect("Vec can grow");
    msg
}

#[cfg(feature = "client")]
pub(super) fn unsubscribe(id: u16) -> Vec<u8> {
    let mut msg = request(0, UNSUBSCRIBE, 2);
    msg.extend(id.to_be_bytes());
    msg
}

pub(crate) fn keepalive(id: u16) -> Vec<u8> {
    let mut msg = request(id, KEEPALIVE, 8);
    msg.extend(DEFAULT_MS.to_be_bytes());
    msg.extend(DEFAULT_MS.to_be_bytes());
    msg
}

pub(crate) fn unsupported(id: u16) -> Vec<u8> {
    header(id, 0xb00b)
}
