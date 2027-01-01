# nspush

An asynchronous Rust client and server for [DNS Push Notifications](https://www.rfc-editor.org/rfc/rfc8765.html)
using [DNS Stateful Operations](https://www.rfc-editor.org/rfc/rfc8490.html) over TLS.

Requires Rust 1.88 or later and a Tokio runtime.

## Installation

```toml
[dependencies]
nspush = "0.1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

The `client` feature is enabled by default. For both client and server support,
use the dependencies below. For the server alone, add `default-features = false`
to the `nspush` dependency.

```toml
[dependencies]
nspush = { version = "0.1", features = ["server"] }
tokio = { version = "1", features = ["macros", "net", "rt-multi-thread"] }
tokio-rustls = "0.26"
```

## Example usage

This example watches A records. Replace `push.example.test:853` with your
DNS Push server and `api.example.test.` with a name it serves.

```no_run
# #[cfg(feature = "client")]
# mod example {
use nspush::{Change, DnsPushClient, Rtype};
use std::{error::Error, time::Duration};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let client = DnsPushClient::new("push.example.test:853")
        .with_timeout(Duration::from_secs(5))?;
    let session = client.connect().await?;
    let mut subscription = session.subscribe("api.example.test.", Rtype::A).await?;

    while let Some(changes) = subscription.recv().await? {
        for change in changes {
            match change {
                Change::Add(rr) => {
                    println!("{} {} {}", rr.owner(), rr.ttl().as_secs(), rr.data());
                }
                removal => println!("{removal:?}"),
            }
        }
    }
    Ok(())
}
# }
```

A subscription can succeed even if no records match. In that case, `recv()`
waits for the first change. Each batch contains the matching changes from
one PUSH message in wire order. There is no end-of-snapshot marker.

## Subscriptions and changes

Call `subscribe()` on the same session to watch multiple names or record types
over one TLS connection. For example, subscribe to `Rtype::A` and `Rtype::AAAA`
separately to watch both address families. Repeating a pending or active
subscription returns `DuplicateSubscription`.

`subscribe(name, rtype)` uses class IN. Use `subscribe_class(name, rtype, class)`
to specify a class. `Rtype::ANY` selects all types and `Class::ANY` selects all
classes. Names are case-insensitive, with an optional trailing dot. An asterisk
is literal. CNAME changes reach subscriptions for the same name and matching
class. The client does not follow aliases.

| Event | Effect on records at the owner name |
| --- | --- |
| `Add(record)` | Add the value or refresh its TTL, including a TTL of zero |
| `Remove { owner, class, data }` | Remove this specific value |
| `RemoveRrset { owner, class, rtype }` | Remove every value of the specified type and class |
| `RemoveClass { owner, class }` | Remove every type in this class |
| `RemoveName { owner }` | Remove every type in every class |

`DnsName`, `DnsRecord` and `RData` are aliases for owned
[domain](https://docs.rs/domain/0.13.1/domain/) types. Unknown record types
retain their numeric type and data bytes.

`subscription.unsubscribe().await` cancels one subscription. Dropping the
handle schedules the same cleanup. `session.close().await` closes the connection
and all subscriptions, including those created through session clones.
After buffered changes, `recv()` returns `Ok(None)` on a graceful close or
reports the error once on failure.

## Connection and recovery

Use `host:port` or `[IPv6]:port` for the server address. The client verifies
the certificate against the endpoint host and WebPKI roots. When connecting
by IP, use `with_server_name(name)` to verify the DNS name on the certificate.
Use `with_root_certificate(der_bytes)?` to trust a private CA.

The default timeout is 30 seconds for DNS resolution, TCP and TLS combined.
Each subscription request has its own deadline. `with_timeout(None)` disables
these deadlines. Waiting for changes has no application deadline.

| Error | Recovery |
|---|---|
| `SubscriptionRejected` | Check the RCODE and retry delay. Existing subscriptions stay active. |
| `RetryDelay` | Wait for the server's requested delay before reconnecting. |
| `RetryLater` | Wait for the remaining retry delay reported by the client. |
| `Lagged` | The subscription exceeded 32 queued batches. Subscribe again to refresh its state. |

After a disconnect, reconnect and subscribe again. Reuse the client or its
clones to preserve retry limits. For NOTAUTH, use
`subscribe_in_zone(name, rtype, class, zone)` to apply the delay to the
authoritative zone. By default it applies to the rejected name and its descendants.

## Server

The application manages the TLS listener, certificates, authorization and
zone data. Accept the TLS connection with `tokio-rustls` and pass the stream
and a `server::Handler` to `DnsPushServer::serve`.

```no_run
# #[cfg(feature = "server")]
# mod example {
use nspush::{DnsPushServer, server::Handler};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;

async fn serve_one(
    socket: TcpStream,
    tls: &TlsAcceptor,
    handler: impl Handler,
) -> Result<(), Box<dyn std::error::Error>> {
    let stream = tls.accept(socket).await?;
    DnsPushServer::default().serve(stream, handler).await?;
    Ok(())
}
# }
```

Implement both methods on the handler using the same zone data.

- `subscribe` checks access and returns `server::Subscription::new(initial, updates)`
  with the current records and a bounded Tokio MPSC receiver of `Vec<Change>`
  batches. Capture the initial records and register the receiver under the
  same lock or at the same revision to avoid missing changes.
- `query` answers ordinary DNS queries on the same connection. Return a complete
  DNS response with the original message ID and the QR bit set.

For an absent name in a served zone, return an empty initial set and keep the
receiver open. Use `Reject::NotAuth` outside your zones and `Reject::Refused`
when access is denied. Send only matching changes in order. When a subscription
ends, the producer can await `sender.closed()` to release resources.

Each connection defaults to 256 subscriptions and a 10-second timeout per
callback or frame write. Use `serve_until` for graceful shutdown with a retry
delay for clients.

## Tests

Run the unit tests, TLS integration tests and README compile checks.

```sh
cargo test --locked
cargo test --locked --no-default-features --features server
cargo test --locked --all-features
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
```

The CoreDNS interoperability test checks addition, replacement and deletion
of an A record. Run it from a source checkout with Python 3.10+, Go 1.26+
and OpenSSL installed.

```sh
python3 scripts/interop.py
```

The script builds [coredns-dso](https://github.com/kentzo/coredns-dso) in a
temporary directory. To skip the build, set `DNS_PUSH_COREDNS` to a CoreDNS
binary with the `dso`, `tls`, `bind` and `hosts` plugins.

## Publishing

```sh
cargo package --locked --list
cargo publish --locked --dry-run
```

## License

[Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/).
