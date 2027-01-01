#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

#[cfg(feature = "client")]
mod client;
mod error;
mod internal;
#[cfg(feature = "server")]
pub mod server;
#[cfg(feature = "client")]
mod subscription;

#[cfg(feature = "client")]
pub use client::DnsPushClient;
pub use domain::base::{
    Rtype,
    iana::{Class, Rcode},
};
pub use domain::rdata;
#[cfg(any(feature = "client", feature = "server"))]
pub use error::DnsPushError;
pub use error::{EncodeError, ParseError};
pub use internal::protocol::{Change, DnsName, DnsRecord, RData};
#[cfg(feature = "client")]
pub use internal::session::Session;
#[cfg(feature = "client")]
pub use subscription::Subscription;

#[cfg(feature = "server")]
pub use server::DnsPushServer;
