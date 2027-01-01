use super::{
    constants::QUEUE_SIZE,
    decoder::{self, Message},
    encoder,
    protocol::{self, Query},
    transport::{self, Connection},
};
use crate::{Class, DnsName, DnsPushError, EncodeError, ParseError, Rcode, Rtype, Subscription};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::AsyncWriteExt,
    sync::{Notify, mpsc, oneshot, watch},
    time::Instant,
};

mod subscriptions;
mod timers;
pub(crate) use subscriptions::Batch;
use subscriptions::{Entry, Pending, Request, Subscriptions};
pub(crate) use timers::RetryState;
use timers::Timers;

type Outcome = Result<(), DnsPushError>;

enum Command {
    Start(Request),
    Stop(u16, mpsc::WeakSender<Batch>, oneshot::Sender<Outcome>),
    Close,
}

/// A shared, authenticated connection. Clones refer to the same session.
#[derive(Debug, Clone)]
pub struct Session {
    commands: mpsc::Sender<Command>,
    status: watch::Receiver<Option<Outcome>>,
    pub(crate) dropped: Arc<Notify>,
}

impl Session {
    pub(crate) fn start(stream: Connection, timeout: Option<Duration>, retry: RetryState) -> Self {
        let (commands, rx) = mpsc::channel(QUEUE_SIZE);
        let (tx, status) = watch::channel(None);
        let dropped = Arc::new(Notify::new());
        let mut driver = Driver {
            stream,
            commands: rx,
            dropped: dropped.clone(),
            timeout,
            retry,
            subscriptions: Subscriptions::default(),
            timers: Timers::new(),
            established: false,
        };
        tokio::spawn(async move {
            let result = driver.run().await;
            driver.commands.close();
            let result = match result {
                Ok(()) => driver.shutdown().await,
                Err(error @ DnsPushError::RetryDelay { .. }) => {
                    // A failed TLS close must not hide the server's retry limit.
                    let _ = driver.shutdown().await;
                    Err(error)
                }
                Err(error) => Err(error),
            };
            // Publish the reason before dropping response and event senders.
            tx.send_replace(Some(result));
        });
        Self {
            commands,
            status,
            dropped,
        }
    }

    /// Subscribe in class IN. Success does not require an existing record.
    pub async fn subscribe(
        &self,
        name: impl AsRef<str>,
        rtype: Rtype,
    ) -> Result<Subscription, DnsPushError> {
        self.subscribe_class(name, rtype, Class::IN).await
    }

    /// Subscribe to a specific class, or all classes with Class::ANY.
    pub async fn subscribe_class(
        &self,
        name: impl AsRef<str>,
        rtype: Rtype,
        class: Class,
    ) -> Result<Subscription, DnsPushError> {
        self.start_question(protocol::question(name.as_ref(), rtype, class)?, None)
            .await
    }

    /// Supply the authoritative zone used to scope a NOTAUTH retry delay.
    pub async fn subscribe_in_zone(
        &self,
        name: impl AsRef<str>,
        rtype: Rtype,
        class: Class,
        zone: impl AsRef<str>,
    ) -> Result<Subscription, DnsPushError> {
        let zone = protocol::name(zone.as_ref())?;
        let question = protocol::question(name.as_ref(), rtype, class)?;
        if !question.qname().ends_with(&zone) {
            return Err(EncodeError::OutsideZone.into());
        }
        self.start_question(question, Some(zone)).await
    }

    async fn start_question(
        &self,
        question: Query,
        zone: Option<DnsName>,
    ) -> Result<Subscription, DnsPushError> {
        let (events, rx) = mpsc::channel(QUEUE_SIZE + 1);
        let (reply, ready) = oneshot::channel();
        // Construct before the first await. Cancellation closes the event
        // receiver even if the server has just accepted the subscription.
        let mut handle = Subscription {
            session: self.clone(),
            id: 0,
            identity: events.downgrade(),
            events: rx,
            finished: false,
        };
        let request = Request {
            entry: Entry { question, events },
            zone,
            reply,
        };
        if self.commands.send(Command::Start(request)).await.is_err() {
            return Err(self.reason().await);
        }
        handle.id = match ready.await {
            Ok(result) => result?,
            Err(_) => return Err(self.reason().await),
        };
        Ok(handle)
    }

    pub(crate) async fn stop(&self, id: u16, identity: mpsc::WeakSender<Batch>) -> Outcome {
        let (tx, rx) = oneshot::channel();
        if self
            .commands
            .send(Command::Stop(id, identity, tx))
            .await
            .is_ok()
            && let Ok(result) = rx.await
        {
            return result;
        }
        Err(self.reason().await)
    }

    async fn reason(&self) -> DnsPushError {
        self.closed().await.err().unwrap_or(DnsPushError::Closed)
    }

    /// Wait for the connection to finish and report the terminal cause.
    pub async fn closed(&self) -> Outcome {
        let mut status = self.status.clone();
        match status.wait_for(Option::is_some).await {
            Ok(result) => result.clone().unwrap(),
            Err(_) => Err(DnsPushError::Closed),
        }
    }

    /// Close the TLS session and all subscriptions, including those on clones.
    pub async fn close(self) -> Outcome {
        let _ = self.commands.send(Command::Close).await;
        self.closed().await
    }
}

struct Driver {
    stream: Connection,
    commands: mpsc::Receiver<Command>,
    dropped: Arc<Notify>,
    subscriptions: Subscriptions,
    timers: Timers,
    timeout: Option<Duration>,
    retry: RetryState,
    established: bool,
}

impl Driver {
    async fn shutdown(&mut self) -> Outcome {
        tokio::time::timeout(Duration::from_secs(5), self.stream.shutdown())
            .await
            .map_err(|_| DnsPushError::Timeout)??;
        Ok(())
    }

    fn response_deadline(&self) -> Option<Instant> {
        self.subscriptions
            .deadline()
            .into_iter()
            .chain(self.timers.keepalive.map(|(_, t)| t))
            .min()
    }

    fn next_deadline(&self) -> Option<Instant> {
        let idle = if self.subscriptions.empty() {
            self.timers.idle()
        } else {
            None
        };
        let heartbeat = if self.established {
            self.timers.next_keepalive()
        } else {
            None
        };
        self.response_deadline()
            .into_iter()
            .chain(idle)
            .chain(heartbeat)
            .min()
    }

    async fn run(&mut self) -> Outcome {
        let mut reader = transport::Reader::default();
        loop {
            let deadline = self.next_deadline();
            if deadline.is_some_and(|d| d <= Instant::now()) {
                if self.subscriptions.empty()
                    && self.timers.idle().is_some_and(|t| t <= Instant::now())
                {
                    return Ok(());
                }
                self.on_timer().await?;
                continue;
            }
            tokio::select! {
                _ = timers::wait(deadline) => continue,
                _ = self.dropped.notified() => self.cancel(self.subscriptions.dropped()).await?,
                cmd = self.commands.recv() => match cmd {
                    Some(Command::Start(request)) => self.start(request).await?,
                    Some(Command::Stop(id,identity,reply)) => {
                        // A lagged handle can outlive the reservation of its ID.
                        let active = self.subscriptions.active.get(&id)
                            .is_some_and(|entry| identity.upgrade().is_some_and(|s| s.same_channel(&entry.events)));
                        if active {
                            self.cancel(vec![id]).await?;
                            let _ = reply.send(Ok(()));
                        } else {
                            let _ = reply.send(Err(DnsPushError::Lagged));
                        }
                    }
                    None | Some(Command::Close) => return Ok(()),
                },
                frame = reader.read(&mut self.stream) => self.receive(decoder::decode(&frame?)?).await?,
            }
        }
    }

    async fn send(&mut self, msg: &[u8], useful: bool) -> Outcome {
        let deadline = self.timeout.and_then(|d| Instant::now().checked_add(d));
        let deadline = self.response_deadline().into_iter().chain(deadline).min();
        tokio::select! {
            result = transport::send(&mut self.stream,msg) => result?,
            _ = timers::wait(deadline) => return Err(DnsPushError::Timeout),
        }
        self.timers.traffic(useful);
        Ok(())
    }

    fn next_id(&mut self) -> Result<u16, DnsPushError> {
        self.subscriptions
            .allocate(self.timers.keepalive.map(|(id, _)| id))
    }

    async fn on_timer(&mut self) -> Outcome {
        let now = Instant::now();
        if self.timers.keepalive.is_some_and(|(_, d)| d <= now) {
            return Err(DnsPushError::KeepaliveTimeout);
        }
        if self.subscriptions.deadline().is_some_and(|d| d <= now) {
            return Err(DnsPushError::Timeout);
        }
        let id = self.next_id()?;
        self.send(&encoder::keepalive(id), false).await?;
        self.timers.sent_keepalive(id, self.timeout);
        Ok(())
    }

    async fn start(&mut self, req: Request) -> Outcome {
        if req.reply.is_closed() {
            return Ok(());
        }
        // If Drop and a new subscribe race in select!, release the old
        // subscription on the wire before checking for duplicate questions.
        self.cancel(self.subscriptions.dropped()).await?;
        let q = &req.entry.question;
        let result = if self.subscriptions.contains(q) {
            Err(DnsPushError::DuplicateSubscription)
        } else {
            self.retry
                .check(Some(q.qname()))
                .and_then(|_| self.next_id())
        };
        let id = match result {
            Ok(id) => id,
            Err(error) => {
                let _ = req.reply.send(Err(error));
                return Ok(());
            }
        };
        let msg = encoder::subscribe(id, q);
        let deadline = self
            .timeout
            .and_then(|timeout| Instant::now().checked_add(timeout));
        self.subscriptions.pending.insert(
            id,
            Pending {
                request: req,
                deadline,
            },
        );
        self.send(&msg, true).await
    }

    async fn cancel(&mut self, ids: Vec<u16>) -> Outcome {
        for id in ids {
            if self.subscriptions.active.remove(&id).is_some() {
                self.send(&encoder::unsubscribe(id), true).await?;
            }
        }
        Ok(())
    }

    async fn receive(&mut self, msg: Message) -> Outcome {
        match msg {
            Message::Response {
                id,
                rcode,
                retry,
                intervals,
            } => {
                if self
                    .timers
                    .keepalive
                    .is_some_and(|(expected, _)| id == expected)
                {
                    if rcode != Rcode::NOERROR {
                        return Err(ParseError::Invalid("unsuccessful Keepalive").into());
                    }
                    self.timers.intervals =
                        intervals.ok_or(ParseError::Invalid("missing Keepalive TLV"))?;
                    self.timers.keepalive = None;
                    self.timers.traffic(false);
                } else {
                    if intervals.is_some() {
                        return Err(ParseError::Invalid("unexpected Keepalive TLV").into());
                    }
                    self.timers.traffic(true);
                    self.answer(id, rcode, retry).await?;
                }
            }
            Message::Retry { rcode, delay } => {
                self.retry.defer(None, delay);
                return Err(DnsPushError::RetryDelay {
                    rcode,
                    retry_delay: delay,
                });
            }
            Message::Keepalive(intervals) => {
                self.timers.intervals = intervals;
                self.timers.traffic(false);
            }
            Message::Push(changes) => {
                self.timers.traffic(true);
                self.cancel(self.subscriptions.deliver(&changes)).await?;
            }
            Message::Unsupported(id) => {
                self.send(&encoder::unsupported(id), true).await?;
            }
        }
        Ok(())
    }

    async fn answer(&mut self, id: u16, rcode: Rcode, retry: Option<Duration>) -> Outcome {
        let pending = self
            .subscriptions
            .pending
            .remove(&id)
            .ok_or(ParseError::UnexpectedId(id))?;
        let Request { entry, zone, reply } = pending.request;
        if rcode != Rcode::NOERROR {
            let retry_delay = retry.unwrap_or_else(|| timers::default_delay(rcode));
            let scope = (rcode == Rcode::NOTAUTH)
                .then(|| zone.unwrap_or_else(|| entry.question.into_qname()));
            self.retry.defer(scope, retry_delay);
            let error = DnsPushError::SubscriptionRejected { rcode, retry_delay };
            let _ = reply.send(Err(error.clone()));
            // NOTIMP on the initial operation means this connection cannot
            // carry further DSO messages (RFC 8490 section 5.1.1).
            if !self.established && rcode == Rcode::NOTIMP {
                return Err(error);
            }
        } else {
            self.established = true;
            self.subscriptions.active.insert(id, entry);
            if reply.send(Ok(id)).is_err() {
                self.cancel(vec![id]).await?;
            }
        }
        Ok(())
    }
}
