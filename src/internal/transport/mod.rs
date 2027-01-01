use super::constants::HEADER_LEN;
use crate::{DnsPushError, ParseError};
#[cfg(feature = "client")]
use std::{net::Ipv6Addr, sync::Arc};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(feature = "client")]
use tokio::net::TcpStream;
#[cfg(feature = "client")]
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs, pki_types::ServerName},
};

#[cfg(feature = "client")]
pub(crate) type Connection = TlsStream<TcpStream>;

#[cfg(feature = "client")]
fn endpoint(address: &str) -> Result<(&str, u16), DnsPushError> {
    let invalid = DnsPushError::InvalidAddress;
    let (host, port) = address.rsplit_once(':').ok_or(invalid.clone())?;
    let port = port.parse::<u16>().map_err(|_| invalid.clone())?;
    if host.is_empty() || port == 0 {
        return Err(invalid);
    }
    if let Some(ip) = host.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
        ip.parse::<Ipv6Addr>().map_err(|_| invalid)?;
        return Ok((ip, port));
    }
    if host.contains(':') || host.contains(['[', ']', '/']) {
        return Err(invalid);
    }
    Ok((host, port))
}

#[cfg(feature = "client")]
pub(crate) async fn connect(
    address: &str,
    server_name: Option<&str>,
    roots: RootCertStore,
) -> Result<Connection, DnsPushError> {
    let (host, port) = endpoint(address)?;
    let identity = server_name.unwrap_or(host);
    let identity = identity.strip_suffix('.').unwrap_or(identity);
    let name =
        ServerName::try_from(identity.to_owned()).map_err(|_| DnsPushError::InvalidServerName)?;
    let mut config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols.push(b"dot".to_vec());
    let socket = TcpStream::connect((host, port)).await?;
    socket.set_nodelay(true)?;
    TlsConnector::from(Arc::new(config))
        .connect(name, socket)
        .await
        .map_err(|err| DnsPushError::Handshake(Arc::new(err)))
}

/// Offsets live outside the read future so select! can cancel it mid-frame.
#[derive(Default)]
pub(crate) struct Reader {
    prefix: [u8; 2],
    body: Vec<u8>,
    received: usize,
}

impl Reader {
    #[cfg(feature = "server")]
    pub(crate) fn is_empty(&self) -> bool {
        self.received == 0
    }

    pub async fn read(
        &mut self,
        stream: &mut (impl AsyncRead + Unpin),
    ) -> Result<Vec<u8>, DnsPushError> {
        loop {
            let dst = if self.received < 2 {
                &mut self.prefix[self.received..]
            } else {
                let len = u16::from_be_bytes(self.prefix) as usize;
                if len < HEADER_LEN {
                    return Err(ParseError::Invalid("frame shorter than DNS header").into());
                }
                if self.received == len + 2 {
                    self.received = 0;
                    return Ok(std::mem::take(&mut self.body));
                }
                self.body.resize(len, 0);
                &mut self.body[self.received - 2..]
            };
            let n = stream.read(dst).await?;
            if n == 0 {
                return Err(DnsPushError::Disconnected);
            }
            self.received += n;
        }
    }
}

pub(crate) async fn send(
    stream: &mut (impl AsyncWrite + Unpin),
    msg: &[u8],
) -> Result<(), DnsPushError> {
    let len = u16::try_from(msg.len()).map_err(|_| ParseError::Invalid("DNS message too long"))?;
    stream.write_u16(len).await?;
    stream.write_all(msg).await?;
    stream.flush().await?;
    Ok(())
}

#[cfg(all(test, feature = "client"))]
mod tests {
    use super::*;

    #[test]
    fn handles_named_ipv4_and_bracketed_ipv6_endpoints() {
        assert_eq!(endpoint("localhost:853").unwrap(), ("localhost", 853));
        assert_eq!(endpoint("192.0.2.1:1234").unwrap(), ("192.0.2.1", 1234));
        assert_eq!(endpoint("[2001:db8::1]:853").unwrap(), ("2001:db8::1", 853));
    }
}
