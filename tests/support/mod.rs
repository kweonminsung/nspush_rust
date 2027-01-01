mod tls;
use nspush::{DnsPushClient, Rtype, Session, Subscription};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

pub struct Server {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    pub address: String,
    pub client: DnsPushClient,
}

impl Server {
    pub async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let (acceptor, cert) = tls::identity();
        let client = DnsPushClient::new(&address)
            .with_server_name("push.test")
            .with_root_certificate(cert)
            .unwrap()
            .with_timeout(Duration::from_secs(3))
            .unwrap();
        Self {
            listener,
            acceptor,
            address,
            client,
        }
    }

    pub async fn accept(&self) -> std::io::Result<Peer> {
        let (socket, _) = self.listener.accept().await?;
        socket.set_nodelay(true)?;
        self.acceptor.accept(socket).await.map(Peer)
    }

    pub async fn connect(&self) -> (Session, Peer) {
        let (session, server) = tokio::join!(self.client.connect(), self.accept());
        (session.unwrap(), server.unwrap())
    }
}

pub struct Peer(pub TlsStream<TcpStream>);

impl Peer {
    pub async fn read(&mut self) -> Vec<u8> {
        timeout(Duration::from_secs(4), async {
            let length = self.0.read_u16().await.unwrap();
            let mut msg = vec![0; length.into()];
            self.0.read_exact(&mut msg).await.unwrap();
            msg
        })
        .await
        .expect("server waiting for client")
    }

    pub async fn write(&mut self, data: &[u8]) {
        self.0.write_all(data).await.unwrap();
        self.0.flush().await.unwrap();
    }

    pub async fn subscribe(&mut self, session: &Session, ty: Rtype) -> (Subscription, u16) {
        let (handle, id) = tokio::join!(session.subscribe("api.test", ty), async {
            let req = self.read().await;
            let id = check_query(&req, ty.to_int());
            self.write(&response(id, 0)).await;
            id
        });
        (handle.unwrap(), id)
    }
}

pub fn check_query(msg: &[u8], ty: u16) -> u16 {
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    assert_ne!(id, 0);
    assert_eq!(
        &msg[2..26],
        b"\x30\0\0\0\0\0\0\0\0\0\0\x40\0\x0e\x03api\x04test\0"
    );
    assert_eq!(&msg[26..28], &ty.to_be_bytes());
    assert_eq!(&msg[28..], &[0, 1]);
    id
}

pub fn check_unsubscribe(msg: &[u8], id: u16) {
    assert_eq!(&msg[..16], b"\0\0\x30\0\0\0\0\0\0\0\0\0\0\x42\0\x02");
    assert_eq!(&msg[16..], id.to_be_bytes());
}

pub fn frame(id: u16, flags: u16, tlv: Option<(u16, &[u8])>) -> Vec<u8> {
    let mut msg = vec![0; 14];
    msg[2..4].copy_from_slice(&id.to_be_bytes());
    msg[4..6].copy_from_slice(&flags.to_be_bytes());
    if let Some((kind, value)) = tlv {
        msg.extend(kind.to_be_bytes());
        msg.extend((value.len() as u16).to_be_bytes());
        msg.extend(value);
    }
    let len = (msg.len() - 2) as u16;
    msg[..2].copy_from_slice(&len.to_be_bytes());
    msg
}

pub fn response(id: u16, rcode: u16) -> Vec<u8> {
    frame(id, 0xb000 | rcode, None)
}
pub fn push(data: &[u8]) -> Vec<u8> {
    frame(0, 0x3000, Some((0x41, data)))
}
pub fn change(ty: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
    let mut bytes = b"\x03API\x04test\0".to_vec();
    bytes.extend(ty.to_be_bytes());
    bytes.extend([0, 1]);
    bytes.extend(ttl.to_be_bytes());
    bytes.extend((data.len() as u16).to_be_bytes());
    bytes.extend(data);
    bytes
}
pub fn keepalive(id: u16, idle: u32, interval: u32) -> Vec<u8> {
    let value = [idle.to_be_bytes(), interval.to_be_bytes()].concat();
    frame(id, if id == 0 { 0x3000 } else { 0xb000 }, Some((1, &value)))
}
