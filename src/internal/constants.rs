pub(crate) const KEEPALIVE: u16 = 1;
pub(crate) const RETRY_DELAY: u16 = 2;
pub(crate) const PADDING: u16 = 3;
pub(crate) const SUBSCRIBE: u16 = 0x40;
pub(crate) const PUSH: u16 = 0x41;
pub(crate) const UNSUBSCRIBE: u16 = 0x42;
pub(crate) const RECONFIRM: u16 = 0x43;

pub(crate) const HEADER_LEN: usize = 12;
pub(crate) const MAX_PUSH: usize = 16_382;
pub(crate) const DEFAULT_MS: u32 = 15_000;
#[cfg(feature = "client")]
pub(crate) const MIN_KEEPALIVE_MS: u32 = 10_000;
#[cfg(feature = "client")]
pub(crate) const QUEUE_SIZE: usize = 32;
