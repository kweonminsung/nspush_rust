#[cfg(any(feature = "client", feature = "server"))]
use crate::Rcode;
#[cfg(any(feature = "client", feature = "server"))]
use std::{io, sync::Arc, time::Duration};
use thiserror::Error;

/// A failure to construct a subscription question.
#[derive(Debug, Clone, Error)]
pub enum EncodeError {
    #[error("invalid DNS name: {0}")]
    InvalidName(String),
    #[error("invalid subscription type or class")]
    InvalidQuestion,
    #[error("subscription name is outside the supplied zone")]
    OutsideZone,
}

/// A malformed or unexpected DNS Stateful Operations message.
#[derive(Debug, Clone, Error)]
pub enum ParseError {
    #[error("invalid DSO message: {0}")]
    Invalid(&'static str),
    #[error("invalid DNS record: {0}")]
    Record(#[from] domain::base::wire::ParseError),
    #[error("unexpected message ID {0}")]
    UnexpectedId(u16),
}

#[cfg(any(feature = "client", feature = "server"))]
/// A terminal session error is shared by all subscribers on the connection.
#[derive(Debug, Clone, Error)]
#[non_exhaustive]
pub enum DnsPushError {
    #[error(transparent)]
    Encode(#[from] EncodeError),
    #[error(transparent)]
    Parse(#[from] ParseError),
    #[cfg(feature = "server")]
    #[error("invalid server change: {0}")]
    InvalidChange(&'static str),
    #[cfg(feature = "server")]
    #[error("invalid DNS response from query handler")]
    InvalidResponse,
    #[error("expected host:port or [IPv6]:port")]
    InvalidAddress,
    #[error("invalid TLS server name")]
    InvalidServerName,
    #[error("invalid TLS configuration: {0}")]
    Tls(#[from] tokio_rustls::rustls::Error),
    #[error("TLS handshake failed: {0}")]
    Handshake(#[source] Arc<io::Error>),
    #[error("DNS Push I/O failed: {0}")]
    Io(#[source] Arc<io::Error>),
    #[error("timeout must be positive and fit the monotonic clock")]
    InvalidTimeout,
    #[error("DNS Push operation timed out")]
    Timeout,
    #[error("server did not answer Keepalive")]
    KeepaliveTimeout,
    #[error("session closed")]
    Closed,
    #[error("peer disconnected")]
    Disconnected,
    #[error("this question is already pending or active")]
    DuplicateSubscription,
    #[error("no free DSO message IDs")]
    IdExhausted,
    #[error("subscription rejected ({rcode}), retry after {retry_delay:?}")]
    SubscriptionRejected { rcode: Rcode, retry_delay: Duration },
    #[error("server requested disconnection ({rcode}), retry after {retry_delay:?}")]
    RetryDelay { rcode: Rcode, retry_delay: Duration },
    #[error("retry after {retry_delay:?}")]
    RetryLater { retry_delay: Duration },
    #[error("change queue overflowed, subscribe again to refresh the records")]
    Lagged,
}

#[cfg(any(feature = "client", feature = "server"))]
impl From<io::Error> for DnsPushError {
    fn from(err: io::Error) -> Self {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            Self::Disconnected
        } else {
            Self::Io(Arc::new(err))
        }
    }
}
