//! DNS Push over an accepted TLS connection.
//!
//! The caller owns the TLS listener, authorization and zone data. Use a separate
//! handler per connection when access depends on the authenticated peer. The
//! session owns wire framing, timers, subscription IDs and change delivery.

mod wire;

use crate::internal::{constants::DEFAULT_MS, transport};
use crate::{Change, DnsPushError, DnsRecord, ParseError};
use domain::base::{Message, header::HeaderSection, iana::Opcode};
use std::{
    collections::VecDeque,
    future::{Future, pending, poll_fn},
    task::Poll,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
    time::{Instant, sleep_until, timeout},
};
use tokio_rustls::server::TlsStream;
use wire::Request;

/// An owned DNS Push question, including the exact name, type and class.
pub type Question = domain::base::Question<crate::DnsName>;
/// A standard DNS message without a TCP length prefix.
pub type DnsMessage = Message<Vec<u8>>;

/// Reasons to decline an individual subscription (RFC 8765 section 6.2.2).
#[derive(Clone, Copy, Debug)]
pub enum Reject {
    /// The name is outside the zones served by this handler.
    NotAuth,
    /// Subscription policy or a resource limit prevents acceptance.
    Refused,
    /// The record source is temporarily unavailable.
    ServFail,
}

/// A consistent initial answer and an ordered feed of subsequent changes.
///
/// Register the feed and take the snapshot atomically at the data source.
/// An empty snapshot is valid. Keep the sender alive until cancellation.
/// A lost source closes the session with Retry Delay so clients resubscribe.
pub struct Subscription {
    initial: Vec<DnsRecord>,
    updates: mpsc::Receiver<Vec<Change>>,
}

impl Subscription {
    pub fn new(initial: Vec<DnsRecord>, updates: mpsc::Receiver<Vec<Change>>) -> Self {
        Self { initial, updates }
    }
}

/// Application callbacks, invoked in request order. Do not block the runtime.
/// The server may cancel a callback at the operation timeout.
pub trait Handler: Send + Sync {
    /// Return only authorized matching records, including CNAMEs. Accept an
    /// absent name in a served zone with an empty snapshot. Unsubscription
    /// drops the receiver, observable through the sender's closed() future.
    fn subscribe(
        &self,
        question: &Question,
    ) -> impl Future<Output = Result<Subscription, Reject>> + Send;

    /// Answer ordinary queries on this connection using the same zone data.
    /// Preserve the request ID and opcode and set the response bit.
    fn query(&self, request: DnsMessage) -> impl Future<Output = DnsMessage> + Send;
}

/// Limits for running a DNS Push session on an already authenticated stream.
#[derive(Clone, Debug)]
pub struct DnsPushServer {
    /// Maximum number of active questions per connection (default 256).
    pub max_subscriptions: usize,
    /// Bound for a handler call or a single frame write (default 10 seconds).
    pub timeout: Duration,
}

impl Default for DnsPushServer {
    fn default() -> Self {
        Self {
            max_subscriptions: 256,
            timeout: Duration::from_secs(10),
        }
    }
}

impl DnsPushServer {
    /// Run until the peer closes the session or an error occurs.
    pub async fn serve(
        &self,
        stream: TlsStream<TcpStream>,
        handler: impl Handler,
    ) -> Result<(), DnsPushError> {
        self.serve_until(stream, handler, pending()).await
    }

    /// Run until shutdown resolves to the desired reconnect delay.
    /// A DSO session receives Retry Delay before TLS shutdown.
    pub async fn serve_until(
        &self,
        stream: TlsStream<TcpStream>,
        handler: impl Handler,
        shutdown: impl Future<Output = Duration> + Send,
    ) -> Result<(), DnsPushError> {
        if self.timeout.is_zero() || Instant::now().checked_add(self.timeout).is_none() {
            return Err(DnsPushError::InvalidTimeout);
        }
        let mut session = Session {
            stream,
            active: VecDeque::new(),
            limits: self,
            established: false,
        };
        let result = session.run(handler, shutdown).await;
        session.active.clear();
        if result.is_err() {
            // RFC 8490 section 5.3 and RFC 8765 section 1.2.
            let _ = session.stream.get_ref().0.set_zero_linger();
        } else {
            let _ = timeout(self.timeout, session.stream.shutdown()).await;
        }
        result
    }
}

struct Active {
    id: u16,
    question: Question,
    updates: mpsc::Receiver<Vec<Change>>,
}

struct Session<'a> {
    stream: TlsStream<TcpStream>,
    active: VecDeque<Active>,
    limits: &'a DnsPushServer,
    established: bool,
}

// Rotate after each ready channel so a busy name cannot starve another.
// No per-subscription tasks survive an UNSUBSCRIBE or a disconnected peer.
async fn next_batch(active: &mut VecDeque<Active>) -> Option<(Question, Vec<Change>)> {
    poll_fn(|cx| {
        for _ in 0..active.len() {
            let entry = active.front_mut().expect("nonempty queue");
            let result = entry
                .updates
                .poll_recv(cx)
                .map(|changes| changes.map(|values| (entry.question.clone(), values)));
            active.rotate_left(1);
            if result.is_ready() {
                return result;
            }
        }
        Poll::Pending
    })
    .await
}

impl Session<'_> {
    async fn run(
        &mut self,
        handler: impl Handler,
        shutdown: impl Future<Output = Duration> + Send,
    ) -> Result<(), DnsPushError> {
        let mut reader = transport::Reader::default();
        tokio::pin!(shutdown);
        // Both server deadlines are twice the 15s default. Keepalives alone
        // cannot extend the lifetime of an idle connection (RFC 8490 §6).
        let grace = Duration::from_millis(2 * u64::from(DEFAULT_MS));
        let mut idle = Instant::now() + grace;
        let mut heartbeat = idle;
        let delay = loop {
            let deadline = if self.active.is_empty() {
                idle.min(heartbeat)
            } else {
                heartbeat
            };
            if Instant::now() >= deadline {
                return Err(DnsPushError::Timeout);
            }
            let useful = tokio::select! {
                delay = &mut shutdown => break delay,
                _ = sleep_until(deadline) => return Err(DnsPushError::Timeout),
                frame = reader.read(&mut self.stream) => {
                    match frame {
                        Ok(msg) => self.process(&handler, msg).await?,
                        Err(DnsPushError::Disconnected) if reader.is_empty() => return Ok(()),
                        Err(err) => return Err(err),
                    }
                }
                batch = next_batch(&mut self.active) => {
                    let Some((question, changes)) = batch else { break Duration::from_secs(5) };
                    if changes.is_empty() {
                        continue;
                    }
                    if !changes.iter().all(|change| change.matches(&question)) {
                        return Err(DnsPushError::InvalidChange("record outside subscription"));
                    }
                    self.push(&changes).await?;
                    true
                }
            };
            heartbeat = Instant::now() + grace;
            if useful {
                idle = heartbeat;
            }
        };
        self.active.clear();
        if self.established {
            self.write(&wire::retry(delay)).await?;
            // RFC 8490 §6.6.1. No further responses, even to in-flight requests.
            let drain = async {
                let mut buffer = [0; 1024];
                while self.stream.read(&mut buffer).await? != 0 {}
                Ok::<_, DnsPushError>(())
            };
            timeout(Duration::from_secs(5), drain)
                .await
                .map_err(|_| DnsPushError::Timeout)??;
        }
        Ok(())
    }

    async fn process(
        &mut self,
        handler: &impl Handler,
        frame: Vec<u8>,
    ) -> Result<bool, DnsPushError> {
        let msg =
            Message::from_octets(frame).map_err(|_| ParseError::Invalid("short DNS header"))?;
        let header = msg.header();
        let id = header.id();
        if header.qr() {
            return Err(ParseError::Invalid("unexpected response from client").into());
        }
        if self.active.iter().any(|sub| sub.id == id) {
            return Err(ParseError::UnexpectedId(id).into());
        }
        if header.opcode() != Opcode::DSO && self.established && has_tcp_keepalive(&msg) {
            return Err(ParseError::Invalid("EDNS TCP Keepalive on a DSO session").into());
        }
        if header.opcode() == Opcode::QUERY {
            let response = timeout(self.limits.timeout, handler.query(msg))
                .await
                .map_err(|_| DnsPushError::Timeout)?;
            let h = response.header();
            if !h.qr()
                || (self.established && has_tcp_keepalive(&response))
                || h.id() != id
                || h.opcode() != Opcode::QUERY
                || response.as_slice().len() > u16::MAX as usize
            {
                return Err(DnsPushError::InvalidResponse);
            }
            self.write(response.as_slice()).await?;
            return Ok(true);
        }
        if header.opcode() != Opcode::DSO {
            let mut reply = HeaderSection::new();
            let h = reply.header_mut();
            h.set_id(id);
            h.set_opcode(header.opcode());
            h.set_qr(true);
            h.set_rcode(crate::Rcode::NOTIMP);
            self.write(reply.as_slice()).await?;
            return Ok(true);
        }
        let (request, padded) = wire::decode(msg.as_slice(), id)?;
        match request {
            Request::Subscribe(question) => self.subscribe(handler, id, question, padded).await?,
            Request::Unsubscribe(target) => {
                // Cancellation can race a rejection. Unknown IDs are harmless.
                self.active.retain(|sub| sub.id != target);
            }
            Request::Keepalive => {
                self.write(&wire::keepalive(id, padded)).await?;
                self.established = true;
                return Ok(false);
            }
            Request::Reconfirm => {}
            Request::Unsupported => self.write(&wire::unsupported(id, padded)).await?,
        }
        Ok(true)
    }

    async fn subscribe(
        &mut self,
        handler: &impl Handler,
        id: u16,
        question: Question,
        padded: bool,
    ) -> Result<(), DnsPushError> {
        if self.active.iter().any(|sub| sub.question == question) {
            return Err(DnsPushError::DuplicateSubscription);
        }
        let result = if self.active.len() >= self.limits.max_subscriptions {
            Err(Reject::Refused)
        } else {
            timeout(self.limits.timeout, handler.subscribe(&question))
                .await
                .unwrap_or(Err(Reject::ServFail))
        };
        // Check the initial answer before promising a live subscription.
        let snapshot = result.and_then(|Subscription { initial, updates }| {
            let records: Vec<_> = initial.into_iter().map(Change::Add).collect();
            if !records.iter().all(|change| change.matches(&question)) {
                return Err(Reject::ServFail);
            }
            Ok((records, updates))
        });
        match snapshot {
            Err(reason) => {
                self.write(&wire::subscription_reply(id, Some(reason), padded))
                    .await
            }
            Ok((records, updates)) => {
                self.write(&wire::subscription_reply(id, None, padded))
                    .await?;
                self.established = true;
                self.push(&records).await?;
                self.active.push_back(Active {
                    id,
                    question,
                    updates,
                });
                Ok(())
            }
        }
    }

    async fn push(&mut self, mut changes: &[Change]) -> Result<(), DnsPushError> {
        while !changes.is_empty() {
            self.write(&wire::push(&mut changes)?).await?;
        }
        Ok(())
    }

    async fn write(&mut self, msg: &[u8]) -> Result<(), DnsPushError> {
        timeout(self.limits.timeout, transport::send(&mut self.stream, msg))
            .await
            .map_err(|_| DnsPushError::Timeout)?
    }
}

// DSO Keepalive supersedes the EDNS option on an established session.
fn has_tcp_keepalive(msg: &DnsMessage) -> bool {
    msg.opt()
        .is_some_and(|opt| opt.opt().tcp_keepalive().is_some())
}
