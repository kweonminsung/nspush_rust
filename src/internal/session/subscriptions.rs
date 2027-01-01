use super::{DnsPushError, Query};
use crate::{Change, DnsName};
use std::collections::HashMap;
use tokio::{
    sync::{mpsc, oneshot},
    time::Instant,
};

pub(crate) type Batch = Result<Vec<Change>, DnsPushError>;
pub(super) struct Entry {
    pub question: Query,
    pub events: mpsc::Sender<Batch>,
}

pub(super) struct Request {
    pub entry: Entry,
    pub zone: Option<DnsName>,
    pub reply: oneshot::Sender<Result<u16, DnsPushError>>,
}

pub(super) struct Pending {
    pub request: Request,
    pub deadline: Option<Instant>,
}

#[derive(Default)]
pub(super) struct Subscriptions {
    next_id: u16,
    pub pending: HashMap<u16, Pending>,
    pub active: HashMap<u16, Entry>,
}

impl Subscriptions {
    pub fn allocate(&mut self, keepalive: Option<u16>) -> Result<u16, DnsPushError> {
        for _ in 0..u16::MAX {
            let id = self.next_id.wrapping_add(1).max(1);
            self.next_id = id;
            if Some(id) != keepalive
                && !self.active.contains_key(&id)
                && !self.pending.contains_key(&id)
            {
                return Ok(id);
            }
        }
        Err(DnsPushError::IdExhausted)
    }

    pub fn contains(&self, question: &Query) -> bool {
        self.active
            .values()
            .chain(self.pending.values().map(|p| &p.request.entry))
            .any(|s| s.question == *question)
    }

    pub fn empty(&self) -> bool {
        self.pending.is_empty() && self.active.is_empty()
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.pending.values().filter_map(|p| p.deadline).min()
    }

    pub fn dropped(&self) -> Vec<u16> {
        self.active
            .iter()
            .filter_map(|(&id, e)| e.events.is_closed().then_some(id))
            .collect()
    }

    /// Reserve the last channel slot for a loss notice. A slow consumer
    /// must never hold up another subscriber or the session's timers.
    pub fn deliver(&self, changes: &[Change]) -> Vec<u16> {
        let mut remove = Vec::new();
        for (&id, entry) in &self.active {
            let batch: Vec<_> = changes
                .iter()
                .filter(|c| c.matches(&entry.question))
                .cloned()
                .collect();
            if batch.is_empty() {
                continue;
            }
            if entry.events.capacity() <= 1 {
                let _ = entry.events.try_send(Err(DnsPushError::Lagged));
                remove.push(id);
            } else if entry.events.try_send(Ok(batch)).is_err() {
                remove.push(id);
            }
        }
        remove
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Class, Rtype, internal::protocol::question};

    #[test]
    fn id_wrap_skips_zero_pending_active_and_keepalive() {
        let entry = |ty| Entry {
            question: question("example.test", ty, Class::IN).unwrap(),
            events: mpsc::channel(2).0,
        };
        let mut state = Subscriptions {
            next_id: u16::MAX - 1,
            ..Default::default()
        };
        state.active.insert(u16::MAX, entry(Rtype::A));
        state.pending.insert(
            1,
            Pending {
                request: Request {
                    entry: entry(Rtype::AAAA),
                    zone: None,
                    reply: oneshot::channel().0,
                },
                deadline: None,
            },
        );
        assert_eq!(state.allocate(Some(2)).unwrap(), 3);
    }
}
