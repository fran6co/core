//! Time for talking to control servers when the machine's clock is wrong.
//!
//! The system clock is used until a server refuses it. The server's time then
//! replaces it, and runs on by itself, so a later change of the system clock
//! does not matter. The system clock is never set.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use anyhow::Context;
use iroh::tls::CaTlsConfig;
use jiff::{SignedDuration, Timestamp};
use parking_lot::Mutex;
use reqwest::header::{DATE, HeaderMap};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, SignatureScheme};

/// Differences up to this are network delay and ordinary drift. The control
/// plane accepts signatures that are up to 60 s off.
const TOLERANCE: SignedDuration = SignedDuration::from_secs(30);

/// The time to use with one control server.
#[derive(Clone)]
pub struct ServiceClock(Arc<Inner>);

struct Inner {
    system: Box<dyn Fn() -> Timestamp + Send + Sync>,
    server: Mutex<Option<RunningTime>>,
}

/// A time that was right or wrong when it was read, and has run on since.
#[derive(Clone, Copy)]
pub(crate) struct RunningTime {
    pub(crate) time: Timestamp,
    read: Instant,
}

impl RunningTime {
    fn new(time: Timestamp) -> Self {
        Self {
            time,
            read: Instant::now(),
        }
    }

    fn now(&self) -> Timestamp {
        self.time
            .checked_add(self.read.elapsed())
            .unwrap_or(Timestamp::MAX)
    }
}

impl std::fmt::Debug for ServiceClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("ServiceClock").field(&self.now()).finish()
    }
}

impl ServiceClock {
    /// The clock that everything in this process shares for the server at `url`.
    /// One server's time is never used for another.
    pub fn for_server(url: &str) -> Self {
        static CLOCKS: LazyLock<Mutex<HashMap<String, ServiceClock>>> =
            LazyLock::new(Mutex::default);
        let server = reqwest::Url::parse(url)
            .map_or_else(|_| url.to_owned(), |url| url.origin().ascii_serialization());
        CLOCKS
            .lock()
            .entry(server)
            .or_insert_with(|| Self::with_system(Timestamp::now))
            .clone()
    }

    pub(crate) fn with_system(system: impl Fn() -> Timestamp + Send + Sync + 'static) -> Self {
        Self(Arc::new(Inner {
            system: Box::new(system),
            server: Mutex::new(None),
        }))
    }

    pub fn now(&self) -> Timestamp {
        match &*self.0.server.lock() {
            Some(server) => server.now(),
            None => self.system_now(),
        }
    }

    /// The time for one attempt, to compare with when a server refuses it.
    pub(crate) fn read(&self) -> RunningTime {
        RunningTime::new(self.now())
    }

    /// Whether the clock was corrected since `used` was read, for example by
    /// another request.
    pub(crate) fn corrected_since(&self, used: RunningTime) -> bool {
        differ(self.now(), used.now())
    }

    pub(crate) fn system_now(&self) -> Timestamp {
        (self.0.system)()
    }

    /// Take over the time of the server. False if `used` was right, so that the
    /// clock is not why the server refused.
    ///
    /// `time` must come from a connection whose certificate was verified.
    pub(crate) fn correct(&self, time: Timestamp, used: RunningTime) -> bool {
        if differ(time, self.now()) {
            self.set(time);
        }
        differ(time, used.now())
    }

    fn set(&self, time: Timestamp) {
        let system = self.system_now();
        let wrong = differ(time, system);
        *self.0.server.lock() = wrong.then(|| RunningTime::new(time));
        if wrong {
            tracing::warn!(%system, server = %time, "system clock is wrong; using the control server's time");
        } else {
            tracing::info!("system clock is right again; using it");
        }
    }

    /// `trust`, with the validity of certificates checked at the time of this clock.
    pub fn ca_tls_config(&self, trust: CaTlsConfig) -> CaTlsConfig {
        let clock = self.clone();
        CaTlsConfig::custom_server_cert_verifier(Arc::new(move |provider| {
            Ok(Arc::new(ClockVerifier {
                clock: clock.clone(),
                inner: trust.server_cert_verifier(provider)?,
            }))
        }))
    }
}

fn differ(a: Timestamp, b: Timestamp) -> bool {
    a.duration_since(b).abs() > TOLERANCE
}

/// The time in the `Date` header.
pub(crate) fn response_date(headers: &HeaderMap) -> Option<Timestamp> {
    let date = headers.get(DATE)?.to_str().ok()?;
    let date = jiff::fmt::rfc2822::DateTimeParser::new()
        .parse_timestamp(date)
        .ok()?;
    (date >= Timestamp::UNIX_EPOCH).then_some(date)
}

/// Whether a certificate may have been refused because of its dates. The verifier
/// of Apple systems does not tell, and gives `Other`.
pub(crate) fn may_be_certificate_date_error(err: &anyhow::Error) -> bool {
    err.chain().any(|mut cause| {
        // The source of an `io::Error` is not the error it wraps, but the source
        // of that. HTTP clients wrap one in another.
        while let Some(wrapped) = cause
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
        {
            cause = wrapped;
        }
        matches!(
            cause.downcast_ref(),
            Some(rustls::Error::InvalidCertificate(
                CertificateError::Expired
                    | CertificateError::ExpiredContext { .. }
                    | CertificateError::NotValidYet
                    | CertificateError::NotValidYetContext { .. }
                    | CertificateError::Other(_)
            ))
        )
    })
}

/// The provider that reqwest takes too.
pub(crate) fn crypto_provider() -> Arc<CryptoProvider> {
    CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
}

fn unix_time(time: Timestamp) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(
        u64::try_from(time.as_second()).unwrap_or_default(),
    ))
}

/// Checks certificates at the time of `clock` instead of the system clock.
#[derive(Debug)]
struct ClockVerifier {
    clock: ServiceClock,
    inner: Arc<dyn ServerCertVerifier>,
}

impl ServerCertVerifier for ClockVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let now = unix_time(self.clock.now());
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Lets a server tell the time before its certificate can be checked, as that
/// needs the time.
///
/// It accepts every certificate, so nothing secret may be sent and nothing
/// received may be used until [`Self::verify_at`] has passed. The handshake
/// still proves that the server has the key of the certificate.
#[derive(Debug)]
pub(crate) struct DeferredVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    presented: Mutex<Vec<PresentedCertificate>>,
}

#[derive(Debug)]
struct PresentedCertificate {
    end_entity: CertificateDer<'static>,
    intermediates: Vec<CertificateDer<'static>>,
    server_name: ServerName<'static>,
    ocsp_response: Vec<u8>,
}

impl DeferredVerifier {
    pub(crate) fn new(inner: Arc<dyn ServerCertVerifier>) -> Self {
        Self {
            inner,
            presented: Mutex::default(),
        }
    }

    /// Check all that was accepted, with chain and host name, as of `time`.
    pub(crate) fn verify_at(&self, time: Timestamp) -> anyhow::Result<()> {
        let presented = self.presented.lock();
        anyhow::ensure!(!presented.is_empty(), "the server presented no certificate");
        for cert in presented.iter() {
            self.inner
                .verify_server_cert(
                    &cert.end_entity,
                    &cert.intermediates,
                    &cert.server_name,
                    &cert.ocsp_response,
                    unix_time(time),
                )
                .context("certificate is not valid at the time the server gave")?;
        }
        Ok(())
    }
}

impl ServerCertVerifier for DeferredVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.presented.lock().push(PresentedCertificate {
            end_entity: end_entity.clone().into_owned(),
            intermediates: intermediates
                .iter()
                .map(|cert| cert.clone().into_owned())
                .collect(),
            server_name: server_name.to_owned(),
            ocsp_response: ocsp_response.to_vec(),
        });
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[cfg(all(test, feature = "serve", feature = "local_api"))]
mod tests;
