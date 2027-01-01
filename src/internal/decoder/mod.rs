use super::constants::*;
use crate::ParseError;
#[cfg(feature = "client")]
use crate::{Change, Rcode};
use domain::dep::octseq::parse::Parser;
#[cfg(feature = "client")]
use std::time::Duration;

#[cfg(feature = "client")]
mod reader;
#[cfg(all(test, feature = "client"))]
mod tests;

#[cfg(feature = "client")]
#[derive(Debug, Clone, Copy)]
pub(super) struct Intervals {
    pub idle_ms: u32,
    pub keepalive_ms: u32,
}

#[cfg(feature = "client")]
#[derive(Debug)]
pub(super) enum Message {
    Response {
        id: u16,
        rcode: Rcode,
        retry: Option<Duration>,
        intervals: Option<Intervals>,
    },
    Push(Vec<Change>),
    Keepalive(Intervals),
    Retry {
        rcode: Rcode,
        delay: Duration,
    },
    Unsupported(u16),
}

pub(crate) fn tlv<'a>(p: &mut Parser<'a, [u8]>) -> Result<(u16, Parser<'a, [u8]>), ParseError> {
    let short = |_| ParseError::Invalid("truncated TLV");
    let kind = p.parse_u16_be().map_err(short)?;
    let len = p.parse_u16_be().map_err(short)?;
    // parse_parser preserves absolute DNS offsets but limits sequential reads.
    Ok((kind, p.parse_parser(len.into()).map_err(short)?))
}

#[cfg(feature = "client")]
fn delay(mut data: Parser<'_, [u8]>) -> Result<Duration, ParseError> {
    if data.remaining() != 4 {
        return Err(ParseError::Invalid("invalid Retry Delay length"));
    }
    let ms = data
        .parse_u32_be()
        .map_err(|_| ParseError::Invalid("truncated Retry Delay"))?;
    Ok(Duration::from_millis(ms.into()))
}

#[cfg(feature = "client")]
fn intervals(mut data: Parser<'_, [u8]>) -> Result<Intervals, ParseError> {
    if data.remaining() != 8 {
        return Err(ParseError::Invalid("invalid Keepalive length"));
    }
    let truncated = |_| ParseError::Invalid("truncated Keepalive");
    let idle_ms = data.parse_u32_be().map_err(truncated)?;
    let keepalive_ms = data.parse_u32_be().map_err(truncated)?;
    if keepalive_ms < MIN_KEEPALIVE_MS {
        return Err(ParseError::Invalid("Keepalive interval below ten seconds"));
    }
    Ok(Intervals {
        idle_ms,
        keepalive_ms,
    })
}

#[cfg(feature = "client")]
pub(super) fn decode(msg: &[u8]) -> Result<Message, ParseError> {
    let mut p = body(msg)?;
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    let rcode = Rcode::masked_from_int(msg[3]);
    if msg[2] & 0x80 != 0 {
        if id == 0 {
            return Err(ParseError::UnexpectedId(0));
        }
        let mut retry = None;
        let mut times = None;
        while p.remaining() != 0 {
            let first = p.pos() == HEADER_LEN;
            let (kind, body) = tlv(&mut p)?;
            match kind {
                KEEPALIVE if first => times = Some(intervals(body)?),
                RETRY_DELAY if retry.is_none() => retry = Some(delay(body)?),
                KEEPALIVE | RETRY_DELAY | PUSH | UNSUBSCRIBE | RECONFIRM => {
                    return Err(ParseError::Invalid("invalid response TLV"));
                }
                // RFC 8765 section 6.2.2 explicitly ignores an echoed SUBSCRIBE.
                _ => {}
            }
        }
        return Ok(Message::Response {
            id,
            rcode,
            retry,
            intervals: times,
        });
    }
    let (kind, data) = tlv(&mut p)?;
    let primary = match (kind, id) {
        (PUSH, 0) => {
            if msg.len() > MAX_PUSH || data.remaining() == 0 {
                return Err(ParseError::Invalid("empty or oversized PUSH"));
            }
            Message::Push(reader::changes(data)?)
        }
        (KEEPALIVE, 0) => Message::Keepalive(intervals(data)?),
        (RETRY_DELAY, 0) => Message::Retry {
            rcode,
            delay: delay(data)?,
        },
        (SUBSCRIBE | PUSH | UNSUBSCRIBE | RECONFIRM | KEEPALIVE | RETRY_DELAY | PADDING, _) => {
            return Err(ParseError::Invalid(
                "invalid server operation or message ID",
            ));
        }
        (_, 0) => return Err(ParseError::Invalid("unknown unidirectional operation")),
        _ => Message::Unsupported(id),
    };
    additional(p)?;
    Ok(primary)
}

pub(crate) fn body(msg: &[u8]) -> Result<Parser<'_, [u8]>, ParseError> {
    if msg.len() < HEADER_LEN || msg[2] & 0x78 != 0x30 || msg[4..HEADER_LEN] != [0; 8] {
        return Err(ParseError::Invalid("invalid DSO header"));
    }
    let mut p = Parser::from_ref(msg);
    p.advance(HEADER_LEN)
        .map_err(|_| ParseError::Invalid("truncated header"))?;
    Ok(p)
}

/// Validate additional TLVs and remember a request for response padding.
pub(crate) fn additional(mut p: Parser<'_, [u8]>) -> Result<bool, ParseError> {
    let mut padded = false;
    while p.remaining() != 0 {
        match tlv(&mut p)?.0 {
            KEEPALIVE | RETRY_DELAY | SUBSCRIBE | PUSH | UNSUBSCRIBE | RECONFIRM => {
                return Err(ParseError::Invalid("invalid additional TLV"));
            }
            PADDING => padded = true,
            _ => {}
        }
    }
    Ok(padded)
}
