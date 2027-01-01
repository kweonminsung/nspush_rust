#[cfg(feature = "client")]
use crate::EncodeError;
#[cfg(any(feature = "client", feature = "server"))]
use crate::{Class, Rtype};
use domain::base::{Name, Record};
use domain::rdata::ZoneRecordData;

mod change;
pub use change::Change;
/// Absolute, uncompressed DNS name.
pub type DnsName = Name<Vec<u8>>;
/// Owned record data compatible with nsupdate 0.2.
pub type RData = ZoneRecordData<Vec<u8>, DnsName>;
/// An owned DNS record. Its TTL is available through `ttl().as_secs()`.
pub type DnsRecord = Record<DnsName, RData>;
#[cfg(any(feature = "client", feature = "server"))]
pub(crate) type Query = domain::base::Question<DnsName>;

#[cfg(feature = "client")]
pub(crate) fn name(value: &str) -> Result<DnsName, EncodeError> {
    if value.is_empty() || !value.is_ascii() {
        return Err(EncodeError::InvalidName(
            "expected a nonempty ASCII name".into(),
        ));
    }
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'\\' {
            bytes.next();
        } else if !byte.is_ascii_graphic() {
            return Err(EncodeError::InvalidName(
                "escape spaces and control characters".into(),
            ));
        }
    }
    value
        .parse::<DnsName>()
        .map_err(|err| EncodeError::InvalidName(err.to_string()))
}

#[cfg(feature = "client")]
pub(crate) fn question(owner: &str, rtype: Rtype, class: Class) -> Result<Query, EncodeError> {
    if !valid_question(rtype, class) {
        return Err(EncodeError::InvalidQuestion);
    }
    Ok(Query::new(name(owner)?, rtype, class))
}

#[cfg(any(feature = "client", feature = "server"))]
pub(crate) fn valid_question(rtype: Rtype, class: Class) -> bool {
    !matches!(rtype.to_int(), 0 | 41 | 128..=254 | 65535)
        && !matches!(class.to_int(), 0 | 254 | 65535)
}
