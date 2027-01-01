use super::super::{constants::DEFAULT_MS, decoder::Intervals};
use crate::{DnsName, DnsPushError, Rcode};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::{Instant, sleep_until};

/// The server endpoint is fixed for the lifetime of a DnsPushClient.
#[derive(Clone, Default)]
pub(crate) struct RetryState(Arc<Mutex<Limits>>);

#[derive(Default)]
struct Limits {
    server: Option<Instant>,
    zones: HashMap<DnsName, Instant>,
}

impl RetryState {
    pub(crate) fn check(&self, name: Option<&DnsName>) -> Result<(), DnsPushError> {
        let now = Instant::now();
        let mut limits = self.0.lock().unwrap();
        limits.zones.retain(|_, until| *until > now);
        let until = limits
            .zones
            .iter()
            .filter(|(zone, _)| name.is_some_and(|owner| owner.ends_with(*zone)))
            .map(|(_, until)| *until)
            .chain(limits.server)
            .max();
        if let Some(until) = until
            && until > now
        {
            return Err(DnsPushError::RetryLater {
                retry_delay: until - now,
            });
        }
        Ok(())
    }

    pub(super) fn defer(&self, zone: Option<DnsName>, delay: Duration) {
        let until = Instant::now() + delay;
        let mut limits = self.0.lock().unwrap();
        if let Some(zone) = zone {
            let entry = limits.zones.entry(zone).or_insert(until);
            *entry = (*entry).max(until);
        } else {
            limits.server = Some(limits.server.map_or(until, |old| old.max(until)));
        }
    }
}

pub(super) fn default_delay(code: Rcode) -> Duration {
    Duration::from_secs(match code.to_int() {
        2 => 60,
        4 | 11 => 3600,
        _ => 300,
    })
}

pub(super) async fn wait(deadline: Option<Instant>) {
    match deadline {
        Some(time) => sleep_until(time).await,
        None => std::future::pending().await,
    }
}

pub(super) struct Timers {
    pub intervals: Intervals,
    last_traffic: Instant,
    last_activity: Instant,
    pub keepalive: Option<(u16, Instant)>,
}

impl Timers {
    pub fn new() -> Self {
        let now = Instant::now();
        Self {
            intervals: Intervals {
                idle_ms: DEFAULT_MS,
                keepalive_ms: DEFAULT_MS,
            },
            last_traffic: now,
            last_activity: now,
            keepalive: None,
        }
    }

    // Keepalive traffic cannot extend the useful lifetime of an idle session.
    pub fn traffic(&mut self, useful: bool) {
        self.last_traffic = Instant::now();
        if useful {
            self.last_activity = self.last_traffic;
        }
    }

    pub fn idle(&self) -> Option<Instant> {
        let ms = self.intervals.idle_ms;
        (ms != u32::MAX).then(|| self.last_activity + Duration::from_millis(ms.into()))
    }

    pub fn next_keepalive(&self) -> Option<Instant> {
        let ms = self.intervals.keepalive_ms;
        (ms != u32::MAX && self.keepalive.is_none())
            .then(|| self.last_traffic + Duration::from_millis(ms.into()))
    }

    pub fn sent_keepalive(&mut self, id: u16, timeout: Option<Duration>) {
        let interval = Duration::from_millis(self.intervals.keepalive_ms.into());
        self.keepalive = Some((
            id,
            self.last_traffic + timeout.map_or(interval, |t| t.min(interval)),
        ));
    }
}
