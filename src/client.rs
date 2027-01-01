use crate::internal::session::RetryState;
use crate::{DnsPushError, Session, internal};
use std::time::Duration;
use tokio::time::Instant;
use tokio_rustls::rustls::{RootCertStore, pki_types::CertificateDer};

/// Configuration for connections to a single DNS Push endpoint.
/// Clones share the server's retry limits.
#[derive(Clone)]
pub struct DnsPushClient {
    address: String,
    server_name: Option<String>,
    roots: RootCertStore,
    timeout: Option<Duration>,
    retry: RetryState,
}

impl DnsPushClient {
    /// Connect to a host and explicit port, for example `push.example.com:853`.
    pub fn new(server_url: impl Into<String>) -> Self {
        Self {
            address: server_url.into(),
            server_name: None,
            roots: RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
            timeout: Some(Duration::from_secs(30)),
            retry: RetryState::default(),
        }
    }

    /// Set a separate certificate identity, for example when dialing an IP address.
    #[must_use]
    pub fn with_server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = Some(name.into());
        self
    }

    /// Trust an additional DER-encoded certificate for this client.
    pub fn with_root_certificate(mut self, der: impl AsRef<[u8]>) -> Result<Self, DnsPushError> {
        self.roots
            .add(CertificateDer::from(der.as_ref().to_vec()))?;
        Ok(self)
    }

    /// Set the connection and request timeout. None disables these deadlines.
    /// An idle subscription's recv() has no application-level timeout.
    pub fn with_timeout(
        mut self,
        timeout: impl Into<Option<Duration>>,
    ) -> Result<Self, DnsPushError> {
        let timeout = timeout.into();
        if let Some(d) = timeout
            && (d.is_zero() || Instant::now().checked_add(d).is_none())
        {
            return Err(DnsPushError::InvalidTimeout);
        }
        self.timeout = timeout;
        Ok(self)
    }

    /// Connect using authenticated DNS over TLS. The first SUBSCRIBE initiates DSO.
    pub async fn connect(&self) -> Result<Session, DnsPushError> {
        self.retry.check(None)?;
        let connect = internal::transport::connect(
            &self.address,
            self.server_name.as_deref(),
            self.roots.clone(),
        );
        let stream = match self.timeout {
            Some(timeout) => tokio::time::timeout(timeout, connect)
                .await
                .map_err(|_| DnsPushError::Timeout)??,
            None => connect.await?,
        };
        Ok(Session::start(stream, self.timeout, self.retry.clone()))
    }
}
