use crate::internal::session::Batch;
use crate::{Change, DnsPushError, Session};
use tokio::sync::mpsc;

/// One active DNS question. Dropping the handle schedules an UNSUBSCRIBE.
#[derive(Debug)]
pub struct Subscription {
    pub(crate) session: Session,
    pub(crate) id: u16,
    pub(crate) identity: mpsc::WeakSender<Batch>,
    pub(crate) events: mpsc::Receiver<Batch>,
    pub(crate) finished: bool,
}

impl Subscription {
    /// Receive the matching changes from one PUSH, in wire order.
    /// After a terminal error or graceful close, subsequent calls return None.
    pub async fn recv(&mut self) -> Result<Option<Vec<Change>>, DnsPushError> {
        if self.finished {
            return Ok(None);
        }
        match self.events.recv().await {
            Some(Ok(batch)) => Ok(Some(batch)),
            Some(Err(error)) => {
                self.finished = true;
                Err(error)
            }
            None => {
                let result = self.session.closed().await;
                self.finished = true;
                result.map(|_| None)
            }
        }
    }

    /// Wait for the one-way UNSUBSCRIBE to be flushed to the connection.
    pub async fn unsubscribe(mut self) -> Result<(), DnsPushError> {
        if !self.finished {
            self.session.stop(self.id, self.identity.clone()).await?;
            self.finished = true;
        }
        Ok(())
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        if !self.finished {
            self.events.close();
            self.session.dropped.notify_one();
        }
    }
}
