//! Server-side DSO operations. Offsets in a PUSH start at the DNS header.

use super::{Question, Reject};
use crate::internal::{constants::*, decoder, encoder, protocol};
use crate::{Change, Class, DnsPushError, ParseError, Rcode, Rtype};
use domain::base::{
    Name, RecordData, ToName, TreeCompressor,
    rdata::ComposeRecordData,
    wire::{Compose, Composer},
};
use std::time::Duration;

pub(super) enum Request {
    Subscribe(Question),
    Unsubscribe(u16),
    Keepalive,
    Reconfirm,
    Unsupported,
}

pub(super) fn decode(msg: &[u8], id: u16) -> Result<(Request, bool), ParseError> {
    let mut p = decoder::body(msg)?;
    let (kind, mut data) = decoder::tlv(&mut p)?;
    let padded = decoder::additional(p)?;
    let request = match (kind, id, data.remaining()) {
        (SUBSCRIBE, 1.., _) => {
            // The first name has no earlier label to point to.
            let name = Name::parse(&mut data)?.to_name();
            let ty = Rtype::parse(&mut data)?;
            let class = Class::parse(&mut data)?;
            if data.remaining() != 0 || !protocol::valid_question(ty, class) {
                return Err(ParseError::Invalid("invalid subscription question"));
            }
            Ok(Request::Subscribe(Question::new(name, ty, class)))
        }
        (UNSUBSCRIBE, 0, 2) => {
            Ok(Request::Unsubscribe(data.parse_u16_be().map_err(|_| {
                ParseError::Invalid("missing subscription ID")
            })?))
        }
        // Requested timer values are hints. We use the RFC 8490 defaults.
        (KEEPALIVE, 1.., 8) => Ok(Request::Keepalive),
        // A general DNS server ignores this one-way operation (erratum 8560).
        (RECONFIRM, 0, _) => Ok(Request::Reconfirm),
        (SUBSCRIBE | UNSUBSCRIBE | KEEPALIVE | RECONFIRM | PUSH | RETRY_DELAY | PADDING, _, _) => {
            Err(ParseError::Invalid(
                "invalid client operation, length or message ID",
            ))
        }
        (_, 0, _) => Err(ParseError::Invalid("unknown unidirectional operation")),
        _ => Ok(Request::Unsupported),
    }?;
    Ok((request, padded))
}

/// RFC 8490 §7.3. Pad the response to a block boundary with fresh zeroes.
fn pad(mut msg: Vec<u8>, padded: bool) -> Vec<u8> {
    if padded {
        let size = (msg.len() + 4).next_multiple_of(128);
        let len = size - msg.len() - 4;
        msg.extend(PADDING.to_be_bytes());
        msg.extend((len as u16).to_be_bytes());
        msg.resize(size, 0);
    }
    msg
}

pub(super) fn subscription_reply(id: u16, rejection: Option<Reject>, padded: bool) -> Vec<u8> {
    let Some(rejection) = rejection else {
        return pad(encoder::header(id, 0xb000), padded);
    };
    let (code, seconds) = match rejection {
        Reject::Refused => (Rcode::REFUSED, 300),
        Reject::NotAuth => (Rcode::NOTAUTH, 300),
        Reject::ServFail => (Rcode::SERVFAIL, 60),
    };
    let mut msg = encoder::header(id, 0xb000 | u16::from(code.to_int()));
    retry_tlv(&mut msg, Duration::from_secs(seconds));
    pad(msg, padded)
}

fn retry_tlv(msg: &mut Vec<u8>, delay: Duration) {
    msg.extend(RETRY_DELAY.to_be_bytes());
    msg.extend(4u16.to_be_bytes());
    msg.extend(
        u32::try_from(delay.as_millis())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
}

pub(super) fn retry(delay: Duration) -> Vec<u8> {
    let mut msg = encoder::header(0, 0x3000);
    retry_tlv(&mut msg, delay);
    msg
}

pub(super) fn keepalive(id: u16, padded: bool) -> Vec<u8> {
    let mut msg = encoder::keepalive(id);
    msg[2] |= 0x80;
    pad(msg, padded)
}

pub(super) fn unsupported(id: u16, padded: bool) -> Vec<u8> {
    pad(encoder::unsupported(id), padded)
}

const PREFIX: usize = HEADER_LEN + 4;
type Packet = TreeCompressor<Vec<u8>>;

fn compose(packet: &mut Packet, change: &Change) -> Result<(), DnsPushError> {
    let (name, ty, class, ttl, data) = match change {
        Change::Add(rr) => {
            if rr.ttl().as_secs() > 0x7fff_ffff {
                return Err(DnsPushError::InvalidChange("reserved TTL"));
            }
            (
                rr.owner(),
                rr.rtype(),
                rr.class(),
                rr.ttl().as_secs(),
                Some(rr.data()),
            )
        }
        Change::Remove { owner, class, data } => {
            (owner, data.rtype(), *class, u32::MAX, Some(data))
        }
        Change::RemoveRrset {
            owner,
            rtype,
            class,
        } => (owner, *rtype, *class, u32::MAX - 1, None),
        Change::RemoveClass { owner, class } => (owner, Rtype::ANY, *class, u32::MAX - 1, None),
        Change::RemoveName { owner } => (owner, Rtype::from_int(0), Class::ANY, u32::MAX - 1, None),
    };
    if !matches!(change, Change::RemoveName { .. })
        && (class == Class::ANY
            || !protocol::valid_question(ty, class)
            || (ty == Rtype::ANY && !matches!(change, Change::RemoveClass { .. })))
    {
        return Err(DnsPushError::InvalidChange("invalid record type or class"));
    }
    packet.append_compressed_name(name).expect("Vec can grow");
    ty.compose(packet).expect("Vec can grow");
    class.compose(packet).expect("Vec can grow");
    ttl.compose(packet).expect("Vec can grow");
    let offset = packet.as_slice().len();
    0u16.compose(packet).expect("Vec can grow");
    if let Some(data) = data {
        data.compose_rdata(packet).expect("Vec can grow");
        let size = u16::try_from(packet.as_slice().len() - offset - 2)
            .map_err(|_| DnsPushError::InvalidChange("oversized record"))?;
        packet.as_slice_mut()[offset..offset + 2].copy_from_slice(&size.to_be_bytes());
    }
    Ok(())
}

/// Fill one frame without splitting a record. Retry the overflowing record
/// in a fresh compressor so its pointers never reference the previous frame.
pub(super) fn push(changes: &mut &[Change]) -> Result<Vec<u8>, DnsPushError> {
    let mut packet = Packet::new(encoder::request(0, PUSH, 0));
    let mut len = PREFIX;
    while let Some((first, rest)) = changes.split_first() {
        compose(&mut packet, first)?;
        if packet.as_slice().len() > MAX_PUSH {
            break;
        }
        len = packet.as_slice().len();
        *changes = rest;
    }
    if len == PREFIX {
        return Err(DnsPushError::InvalidChange("no record fits in a PUSH"));
    }
    let mut msg = packet.into_target();
    msg.truncate(len);
    msg[PREFIX - 2..PREFIX].copy_from_slice(&((len - PREFIX) as u16).to_be_bytes());
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DnsRecord, RData};
    use domain::base::rdata::UnknownRecordData;

    #[test]
    fn rejects_malformed_client_operations() {
        for (id, kind, data) in [
            (0, SUBSCRIBE, &[0, 0, 1, 0, 1][..]),
            (1, SUBSCRIBE, &[0, 0, 1, 0, 1, 0]),
            (1, SUBSCRIBE, &[0, 0, 252, 0, 1]),
            (1, SUBSCRIBE, &[0xc0, 0x10, 0, 1, 0, 1]),
            (1, UNSUBSCRIBE, &[0, 1]),
            (0, UNSUBSCRIBE, &[1]),
            (1, KEEPALIVE, &[0; 7]),
            (0, KEEPALIVE, &[0; 8]),
            (0, RETRY_DELAY, &[0; 4]),
            (0, PUSH, &[]),
            (0, 0x8888, &[]),
            (1, PADDING, &[]),
        ] {
            let mut msg = encoder::request(id, kind, data.len() as u16);
            msg.extend(data);
            assert!(decode(&msg, id).is_err(), "{msg:?}");
        }
    }

    #[test]
    fn validates_tlv_bounds_and_padding() {
        let mut msg = encoder::request(1, SUBSCRIBE, 5);
        msg.extend([0, 0, 255, 0, 255, 0, 3, 0, 1, 0]);
        assert!(
            matches!(decode(&msg,1), Ok((Request::Subscribe(q), true)) if q.qclass() == Class::ANY && q.qtype() == Rtype::ANY)
        );
        msg.pop();
        assert!(decode(&msg, 1).is_err());
    }

    fn opaque(len: usize, ttl: u32) -> Change {
        let data = UnknownRecordData::from_octets(Rtype::from_int(65280), vec![0; len]).unwrap();
        Change::Add(DnsRecord::from((
            ".".parse().unwrap(),
            ttl,
            RData::Unknown(data),
        )))
    }

    #[test]
    fn single_record_cannot_exceed_limit_or_use_a_removal_ttl() {
        let max = MAX_PUSH - PREFIX - 11;
        assert_eq!(push(&mut &[opaque(max, 0)][..]).unwrap().len(), MAX_PUSH);
        assert!(push(&mut &[opaque(max + 1, 0)][..]).is_err());
        assert!(push(&mut &[opaque(1, u32::MAX)][..]).is_err());
    }
}
