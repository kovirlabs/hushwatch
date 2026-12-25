//! Trusts one certificate and no other. A gateway at home signs its own, often
//! for a name nobody uses, so there is no authority to ask: the owner stores
//! the certificate once, and only whoever holds its key is spoken to.
//!
//! The name and the dates in it are not looked at, because being this very
//! certificate says more. `ureq` has no setting for this, so the encryption is
//! put on its connection here, as in its own `RustlsConnector`.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct};
use rustls::{SignatureScheme, StreamOwned};
use std::io::{Read, Write};
use std::sync::Arc;
use ureq::Error;
use ureq::unversioned::transport::time::{Duration, Instant};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, LazyBuffers, NextTimeout, Transport, TransportAdapter,
};

#[derive(Debug)]
struct Only {
    certificate: CertificateDer<'static>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Only {
    fn verify_server_cert(
        &self,
        shown: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if *shown == self.certificate {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(CertificateError::ApplicationVerificationFailure.into())
        }
    }

    // That whoever shows it also has its key.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let known = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, cert, signed, known)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let known = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, cert, signed, known)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        (self.provider.signature_verification_algorithms).supported_schemes()
    }
}

/// Encrypts every connection, with this certificate at the other end.
#[derive(Debug)]
pub struct Pinned(Arc<ClientConfig>);

impl Pinned {
    pub fn new(certificate: &[u8], provider: CryptoProvider) -> Result<Pinned, String> {
        let provider = Arc::new(provider);
        let only = Only {
            certificate: CertificateDer::from(certificate.to_vec()),
            provider: provider.clone(),
        };
        let c = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(only))
            .with_no_client_auth();
        Ok(Pinned(Arc::new(c)))
    }
}

impl<In: Transport> Connector<In> for Pinned {
    type Out = Encrypted;

    fn connect(
        &self,
        d: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Encrypted>, Error> {
        let below = chained.ok_or(Error::ConnectionFailed)?;
        let host = d.uri.host().unwrap_or_default();
        let host = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let name = ServerName::try_from(host).map_err(|_| Error::Tls("not a name"))?;
        let mut conn = ClientConnection::new(self.0.clone(), name)?;
        let mut sock = TransportAdapter::new(below.boxed(), d.current_time.clone());
        // What connecting has taken does not count twice.
        let mut left = d.timeout;
        if let (Duration::Exact(all), Instant::Exact(began)) = (left.after, d.now) {
            left.after = Duration::Exact(all.saturating_sub(began.elapsed()));
        }
        sock.set_timeout(left);
        conn.complete_io(&mut sock)?;
        let c = d.config;
        Ok(Some(Encrypted {
            buffers: LazyBuffers::new(c.input_buffer_size(), c.output_buffer_size()),
            stream: StreamOwned { conn, sock },
        }))
    }
}

pub struct Encrypted {
    buffers: LazyBuffers,
    stream: StreamOwned<ClientConnection, TransportAdapter>,
}

impl std::fmt::Debug for Encrypted {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("Encrypted")
    }
}

impl Transport for Encrypted {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), Error> {
        self.stream.get_mut().set_timeout(timeout);
        self.stream.write_all(&self.buffers.output()[..amount])?;
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, Error> {
        self.stream.get_mut().set_timeout(timeout);
        let n = self.stream.read(self.buffers.input_append_buf())?;
        self.buffers.input_appended(n);
        Ok(n > 0)
    }

    fn is_open(&mut self) -> bool {
        self.stream.get_mut().get_mut().is_open()
    }

    fn is_tls(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use crate::http::{Http, PATIENCE, Trust};
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    use rustls::{ServerConfig, ServerConnection, StreamOwned};
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Instant;
    use ureq::http::Method;

    /// Serves over TLS as a gateway does, with a certificate that signed itself
    /// for a name of its own; returns the address and the certificate's file.
    fn gateway(dir: &Path, name: &str) -> (String, PathBuf) {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(vec!["gateway.invalid".into()]).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.not_after = rcgen::date_time_ymd(2001, 1, 1);
        let cert = p.self_signed(&key).unwrap();
        let file = dir.join(name);
        std::fs::write(&file, cert.pem()).unwrap();
        let config = ServerConfig::builder_with_provider(Arc::new(crate::http::provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key.into())
            .unwrap();
        let config = Arc::new(config);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}", l.local_addr().unwrap());
        std::thread::spawn(move || {
            for c in l.incoming() {
                let conn = ServerConnection::new(config.clone()).unwrap();
                let mut r = BufReader::new(StreamOwned::new(conn, c.unwrap()));
                let mut line = String::new();
                while r.read_line(&mut line).is_ok_and(|n| n > 2) {
                    line.clear();
                }
                let _ = r
                    .get_mut()
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 8\r\n\r\n{\"a\": 1}");
                let _ = r.get_mut().flush();
            }
        });
        (url, file)
    }

    #[test]
    fn this_certificate_and_no_other() {
        let d = tempfile::tempdir().unwrap();
        let (url, file) = gateway(d.path(), "a.pem");
        let (_, other) = gateway(d.path(), "b.pem");
        let ask = |t: Trust| {
            let h = Http::new(&url, t).unwrap();
            h.ask(Method::GET, "/x", Some(("x-api-key", "k")), None)
        };
        for _ in 0..2 {
            let (status, v) = ask(Trust::Is(&file)).unwrap();
            assert_eq!((status, v["a"].as_i64()), (200, Some(1)));
        }
        let e = ask(Trust::Is(&other)).unwrap_err();
        assert!(e.contains("certificate"), "{e}");
        assert!(ask(Trust::SignedBy(&other)).is_err());
    }

    /// Somebody who has the certificate, which everybody can get, and not its key.
    #[test]
    fn the_certificate_alone_is_not_enough() {
        let d = tempfile::tempdir().unwrap();
        let (_, file) = gateway(d.path(), "a.pem");
        let pem = std::fs::read(&file).unwrap();
        let der = rustls::pki_types::CertificateDer::from(
            ureq::tls::Certificate::from_pem(&pem)
                .unwrap()
                .der()
                .to_vec(),
        );
        #[derive(Debug)]
        struct Wrong(Arc<rustls::sign::CertifiedKey>);
        impl rustls::server::ResolvesServerCert for Wrong {
            fn resolve(
                &self,
                _: rustls::server::ClientHello,
            ) -> Option<Arc<rustls::sign::CertifiedKey>> {
                Some(self.0.clone())
            }
        }
        let p = crate::http::provider();
        let key = KeyPair::generate().unwrap();
        let key = p.key_provider.load_private_key(key.into()).unwrap();
        let shown = Wrong(Arc::new(rustls::sign::CertifiedKey::new(vec![der], key)));
        let config = ServerConfig::builder_with_provider(Arc::new(p))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(shown));
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}", l.local_addr().unwrap());
        std::thread::spawn(move || {
            let mut conn = ServerConnection::new(Arc::new(config)).unwrap();
            let mut c = l.accept().unwrap().0;
            let _ = conn.complete_io(&mut c);
        });
        let h = Http::new(&url, Trust::Is(&file)).unwrap();
        let e = h.ask(Method::GET, "/x", None, None).unwrap_err();
        assert!(e.to_lowercase().contains("signature"), "{e}");
    }

    #[test]
    fn one_that_never_answers() {
        let d = tempfile::tempdir().unwrap();
        let (_, file) = gateway(d.path(), "a.pem");
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}", l.local_addr().unwrap());
        let began = Instant::now();
        let h = Http::new(&url, Trust::Is(&file)).unwrap();
        assert!(h.ask(Method::GET, "/x", None, None).is_err());
        assert!(began.elapsed() < PATIENCE * 2, "{:?}", began.elapsed());
        drop(l);
    }
}
