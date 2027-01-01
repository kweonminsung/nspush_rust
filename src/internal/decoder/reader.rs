use crate::{Change, ParseError, Rtype};
use domain::base::{
    ParsedRecord,
    name::{Label, SplitLabelError},
};
use domain::dep::octseq::parse::Parser;

// domain checks the DNS name syntax and expands pointers. Also check that a
// pointer actually targets a prior label, never the DSO header or arbitrary data.
fn labels(msg: &[u8], mut pos: usize, end: usize, seen: &mut [bool]) -> Result<usize, ParseError> {
    let start = pos;
    while pos < end {
        match Label::split_from(&msg[pos..end]) {
            Ok((label, rest)) => {
                seen[pos] = true;
                pos = end - rest.len();
                if label.is_empty() {
                    return Ok(pos);
                }
            }
            Err(SplitLabelError::Pointer(offset)) => {
                let target = usize::from(offset);
                if target >= start || !seen[target] {
                    return Err(ParseError::Invalid("invalid compression target"));
                }
                seen[pos] = true;
                return Ok(pos + 2);
            }
            Err(_) => break,
        }
    }
    Err(ParseError::Invalid("invalid name in PUSH"))
}

pub(super) fn changes(mut p: Parser<'_, [u8]>) -> Result<Vec<Change>, ParseError> {
    let mut changes = Vec::new();
    let mut seen = vec![false; p.len()];
    let msg = p.octets_ref();
    while p.remaining() != 0 {
        let start = p.pos();
        let rr = ParsedRecord::parse(&mut p)?;
        let data = p.pos() - usize::from(rr.rdlen());
        labels(msg, start, data - 10, &mut seen)?;
        if matches!(rr.ttl().as_secs(), 0..=0x7fff_ffff | u32::MAX) {
            // Compressed name fields permitted by RFC 8765 section 6.3.1.
            let (skip, count) = match rr.rtype() {
                Rtype::NS | Rtype::CNAME | Rtype::PTR | Rtype::DNAME | Rtype::NSEC => (0, 1),
                Rtype::SOA | Rtype::RP => (0, 2),
                Rtype::MX | Rtype::AFSDB | Rtype::RT | Rtype::KX => (2, 1),
                Rtype::PX => (2, 2),
                Rtype::SRV => (6, 1),
                _ => (0, 0),
            };
            let mut pos = data + skip;
            for _ in 0..count {
                pos = labels(msg, pos, p.pos(), &mut seen)?;
            }
        }
        if let Some(change) = Change::from_record(rr)? {
            changes.push(change);
        }
    }
    Ok(changes)
}
