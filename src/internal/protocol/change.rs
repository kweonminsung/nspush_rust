#[cfg(any(feature = "client", feature = "server"))]
use super::Query;
use super::{DnsName, DnsRecord, RData};
#[cfg(feature = "client")]
use crate::ParseError;
use crate::{Class, Rtype};
#[cfg(any(feature = "client", feature = "server"))]
use domain::base::RecordData;
#[cfg(feature = "client")]
use domain::base::{ParsedRecord, ToName, name::FlattenInto};
#[cfg(feature = "client")]
use domain::rdata::ZoneRecordData;

/// Changes in the order supplied by the server. A zero TTL is an addition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Change {
    Add(DnsRecord),
    Remove {
        owner: DnsName,
        class: Class,
        data: RData,
    },
    RemoveRrset {
        owner: DnsName,
        class: Class,
        rtype: Rtype,
    },
    RemoveClass {
        owner: DnsName,
        class: Class,
    },
    RemoveName {
        owner: DnsName,
    },
}

impl Change {
    #[cfg(feature = "client")]
    pub(crate) fn from_record(rr: ParsedRecord<'_, [u8]>) -> Result<Option<Self>, ParseError> {
        let (class, rtype, ttl) = (rr.class(), rr.rtype(), rr.ttl().as_secs());
        // Collective removals have no value, even when TYPE ordinarily needs one.
        match ttl {
            0xffff_fffe => {
                if rr.rdlen() != 0 {
                    return Err(ParseError::Invalid("collective removal carries data"));
                }
                let owner = rr.owner().to_name();
                return Ok(Some(if class == Class::ANY {
                    Self::RemoveName { owner }
                } else if rtype == Rtype::ANY {
                    Self::RemoveClass { owner, class }
                } else {
                    Self::RemoveRrset {
                        owner,
                        class,
                        rtype,
                    }
                }));
            }
            0x8000_0000..=0xffff_fffd => return Ok(None),
            _ => {}
        }
        if class == Class::ANY || rtype == Rtype::ANY {
            return Err(ParseError::Invalid("individual change uses ANY"));
        }
        let record: DnsRecord = rr
            .into_record::<ZoneRecordData<_, _>>()?
            .ok_or(ParseError::Invalid("unavailable record data"))?
            .try_flatten_into()
            .map_err(|_| ParseError::Invalid("cannot expand DNS name"))?;
        if ttl == u32::MAX {
            let (owner, data) = record.into_owner_and_data();
            Ok(Some(Self::Remove { owner, class, data }))
        } else {
            Ok(Some(Self::Add(record)))
        }
    }

    #[cfg(any(feature = "client", feature = "server"))]
    pub(crate) fn matches(&self, q: &Query) -> bool {
        let (owner, class, rtype) = match self {
            Self::Add(rr) => (rr.owner(), rr.class(), rr.rtype()),
            Self::Remove { owner, class, data } => (owner, *class, data.rtype()),
            Self::RemoveRrset {
                owner,
                class,
                rtype,
            } => (owner, *class, *rtype),
            Self::RemoveClass { owner, class } => (owner, *class, Rtype::ANY),
            Self::RemoveName { owner } => (owner, Class::ANY, Rtype::ANY),
        };
        owner == q.qname()
            && (class == Class::ANY || q.qclass() == Class::ANY || class == q.qclass())
            && (rtype == Rtype::ANY
                || q.qtype() == Rtype::ANY
                || rtype == Rtype::CNAME
                || rtype == q.qtype())
    }
}
