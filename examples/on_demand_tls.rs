//! Complete two first TLS handshakes using a local certificate source and on-demand issuance.
//!
//! Run with `cargo run --example on_demand_tls`. The example uses loopback TCP,
//! creates test credentials, and adds their certificates to the client trust
//! store. It requires neither public DNS nor an ACME account.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use certon::{
    CertCache, CertManager, Certificate, FileStorage, Manager, OnDemandConfig, TlsListenerLimits,
};
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const EXTERNAL_HOST: &str = "external.example.test";
const ON_DEMAND_HOST: &str = "customer.example.test";

struct ExternalSource(Certificate);

#[async_trait::async_trait]
impl Manager for ExternalSource {
    async fn get_certificate(&self, name: &str) -> certon::Result<Option<Certificate>> {
        Ok((name == EXTERNAL_HOST).then(|| self.0.clone()))
    }
}

fn test_credential(
    name: &str,
) -> Result<(Certificate, CertificateDer<'static>), Box<dyn std::error::Error>> {
    let generated = rcgen::generate_simple_self_signed(vec![name.into()])?;
    let leaf = generated.cert.der().clone();
    let key = generated.signing_key.serialize_der().try_into()?;
    Ok((Certificate::from_der(vec![leaf.clone()], Some(key))?, leaf))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let cache = CertCache::new(Default::default());
    let (external, external_leaf) = test_credential(EXTERNAL_HOST)?;
    let (on_demand, on_demand_leaf) = test_credential(ON_DEMAND_HOST)?;

    let manager = CertManager::builder()
        .storage(Arc::new(FileStorage::new(directory.path())))
        .cache(cache.clone())
        .certificate_managers(vec![Arc::new(ExternalSource(external))])
        .on_demand(Arc::new(OnDemandConfig {
            host_allowlist: Some(HashSet::from([ON_DEMAND_HOST.into()])),
            decision_func: None,
            rate_limit: None,
            // With obtain_func: None and a configured issuer, the manager uses normal ACME
            // issuance. This example publishes a test certificate only when requested.
            obtain_func: Some(Arc::new(move |name| {
                let cache = cache.clone();
                let certificate = on_demand.clone();
                Box::pin(async move {
                    println!("Obtaining a certificate for {name}");
                    cache.add(certificate).await;
                    Ok(())
                })
            })),
        }))
        .try_build()?;

    let limits = TlsListenerLimits {
        handshake_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let listener = manager.bind_tls("127.0.0.1:0", limits).await?;
    let address = listener.listener.local_addr()?;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(external_leaf)?;
    roots.add(on_demand_leaf)?;
    let client = TlsConnector::from(Arc::new(
        certon::crypto::tls_client_builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));

    let serve = async {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await?;
            stream.write_all(b"hello").await?;
            stream.shutdown().await?;
        }
        Ok::<_, std::io::Error>(())
    };
    let connect = async {
        for host in [EXTERNAL_HOST, ON_DEMAND_HOST] {
            let name =
                rustls::pki_types::ServerName::try_from(host).expect("valid example hostname");
            let mut stream = client
                .connect(name, TcpStream::connect(address).await?)
                .await?;
            let mut greeting = [0; 5];
            stream.read_exact(&mut greeting).await?;
            assert_eq!(&greeting, b"hello");
            println!("First handshake succeeded for {host}");
        }
        Ok::<_, std::io::Error>(())
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::try_join!(serve, connect)
    })
    .await??;

    Ok(())
}
