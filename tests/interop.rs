#![cfg(feature = "client")]

use nspush::{Change, DnsPushClient, RData, Rtype};
use std::{collections::BTreeSet, env, error::Error, fs, io::Write, time::Duration};

/// Exercise an independent DNS Push server. The fixture driver waits for each
/// observed state before changing the zone, so no update depends on a sleep.
#[tokio::test]
#[ignore = "requires a DNS Push test zone, see scripts/interop.py"]
async fn external_a_record_lifecycle() -> Result<(), Box<dyn Error>> {
    let mut client = DnsPushClient::new(env::var("DNS_PUSH_TEST_SERVER")?)
        .with_timeout(Duration::from_secs(5))?;
    if let Ok(name) = env::var("DNS_PUSH_TEST_NAME") {
        client = client.with_server_name(name);
    }
    if let Ok(path) = env::var("DNS_PUSH_TEST_CA_DER") {
        client = client.with_root_certificate(fs::read(path)?)?;
    }
    let session = client.connect().await?;
    let mut sub = session.subscribe("api.example.test.", Rtype::A).await?;
    let mut addresses = BTreeSet::new();
    for (stage, expected) in [
        ("subscribed", Some([192, 0, 2, 10])),
        ("added", Some([192, 0, 2, 20])),
        ("replaced", None),
    ] {
        println!("DNS_PUSH_STAGE={stage}");
        std::io::stdout().flush()?;
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let batch = sub.recv().await?.expect("unexpected graceful shutdown");
                for change in batch {
                    println!("{change:?}");
                    match change {
                        Change::Add(record) => {
                            let RData::A(value) = record.data() else {
                                panic!("expected A")
                            };
                            addresses.insert(value.addr().octets());
                        }
                        Change::Remove {
                            data: RData::A(value),
                            ..
                        } => {
                            addresses.remove(&value.addr().octets());
                        }
                        Change::RemoveRrset {
                            rtype: Rtype::A, ..
                        }
                        | Change::RemoveClass { .. }
                        | Change::RemoveName { .. } => addresses.clear(),
                        other => panic!("unexpected change {other:?}"),
                    }
                }
                if addresses.iter().copied().eq(expected) {
                    break;
                }
            }
            Ok::<(), nspush::DnsPushError>(())
        })
        .await??;
    }
    sub.unsubscribe().await?;
    session.close().await?;
    Ok(())
}
