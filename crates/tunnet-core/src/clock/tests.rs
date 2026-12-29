use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::{State, WebSocketUpgrade};
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use ed25519_dalek::SigningKey;
use rstest::rstest;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;
use tunnet_common::HDR_TIMESTAMP;

use super::*;
use crate::control::{ServiceAccess, SignedClient, UnauthedClient};

const MINUTE: i64 = 60;
const YEAR: i64 = 365 * 24 * 60 * MINUTE;

/// The true time. The certificate of the server is valid during 2030.
fn true_time() -> Timestamp {
    "2030-06-01T12:00:00Z".parse().unwrap()
}

/// How far the system clock is off.
fn since_1970() -> i64 {
    -true_time().as_second()
}

struct TlsListener(TcpListener, tokio_rustls::TlsAcceptor);

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (tcp, addr) = self.0.accept().await.unwrap();
            if let Ok(tls) = self.1.accept(tcp).await {
                return (tls, addr);
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.0.local_addr()
    }
}

/// A control server that checks timestamps as the real one does.
struct Server {
    url: String,
    ca: CertificateDer<'static>,
    seen: Arc<Seen>,
}

struct Seen {
    started: Instant,
    /// How far the clock of the server is off.
    server_offset: i64,
    time_requests: AtomicUsize,
    requests: AtomicUsize,
    reported_at: Mutex<Option<String>>,
}

impl Seen {
    fn now(&self) -> Timestamp {
        true_time() + SignedDuration::from_secs(self.server_offset) + self.started.elapsed()
    }

    fn counts(&self) -> (usize, usize) {
        (
            self.requests.load(Ordering::SeqCst),
            self.time_requests.load(Ordering::SeqCst),
        )
    }
}

async fn handle(
    State(seen): State<Arc<Seen>>,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
    request: Request<axum::body::Body>,
) -> Response {
    let now = seen.now();
    let mut response = if request.uri().path() == "/healthz" {
        seen.time_requests.fetch_add(1, Ordering::SeqCst);
        assert!(
            !request.headers().contains_key(HDR_TIMESTAMP),
            "the time request must not carry a signature"
        );
        StatusCode::NOT_FOUND.into_response()
    } else {
        seen.requests.fetch_add(1, Ordering::SeqCst);
        let stale = request.headers().get(HDR_TIMESTAMP).is_some_and(|ts| {
            let ts: i64 = ts.to_str().unwrap().parse().unwrap();
            (now.as_second() - ts).abs() > 60
        });
        if stale {
            (StatusCode::UNAUTHORIZED, "stale timestamp").into_response()
        } else if let Ok(upgrade) = upgrade {
            upgrade.on_upgrade(|mut socket| async move { while socket.recv().await.is_some() {} })
        } else {
            let body = axum::body::to_bytes(request.into_body(), 1 << 20)
                .await
                .unwrap();
            if let Ok(body) = serde_json::from_slice::<serde_json::Value>(&body) {
                *seen.reported_at.lock() = body["metadata"]["reportedAt"]
                    .as_str()
                    .map(ToOwned::to_owned);
            }
            axum::Json(serde_json::json!({ "tags": ["ok"], "status": "rejected" })).into_response()
        }
    };
    let date = jiff::fmt::rfc2822::DateTimePrinter::new()
        .timestamp_to_rfc9110_string(&now)
        .unwrap();
    response.headers_mut().insert(DATE, date.parse().unwrap());
    response
}

impl Server {
    async fn start() -> Self {
        Self::with("localhost", 0).await
    }

    async fn with(certificate_name: &str, server_offset: i64) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dates = |params: &mut rcgen::CertificateParams, from, to| {
            params.not_before = rcgen::date_time_ymd(from, 1, 1);
            params.not_after = rcgen::date_time_ymd(to, 1, 1);
        };
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca = rcgen::CertificateParams::new(vec![]).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        dates(&mut ca, 2020, 2040);
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca, ca_key);
        let key = rcgen::KeyPair::generate().unwrap();
        let mut leaf = rcgen::CertificateParams::new(vec![certificate_name.to_owned()]).unwrap();
        dates(&mut leaf, 2030, 2031);
        let cert = leaf.signed_by(&key, &issuer).unwrap();
        let tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();

        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://localhost:{}", tcp.local_addr().unwrap().port());
        let seen = Arc::new(Seen {
            started: Instant::now(),
            server_offset,
            time_requests: AtomicUsize::new(0),
            requests: AtomicUsize::new(0),
            reported_at: Mutex::new(None),
        });
        let app = axum::Router::new()
            .fallback(handle)
            .with_state(seen.clone());
        let listener = TlsListener(tcp, Arc::new(tls).into());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            url,
            ca: ca_cert.der().clone(),
            seen,
        }
    }

    fn access(&self, system: &SystemClock) -> ServiceAccess {
        let trust = CaTlsConfig::custom_roots([self.ca.clone()]);
        ServiceAccess {
            clock: system.clock(),
            http_trust: trust.clone(),
            websocket_trust: trust,
            private_endpoints_allowed: true,
        }
    }
}

/// A system clock that is off by some seconds and can be set.
#[derive(Clone)]
struct SystemClock {
    started: Instant,
    offset: Arc<AtomicI64>,
}

impl SystemClock {
    fn off_by(seconds: i64) -> Self {
        Self {
            started: Instant::now(),
            offset: Arc::new(AtomicI64::new(seconds)),
        }
    }

    fn set(&self, seconds: i64) {
        self.offset.store(seconds, Ordering::SeqCst);
    }

    fn clock(&self) -> ServiceClock {
        let system = self.clone();
        ServiceClock::with_system(move || {
            true_time()
                + SignedDuration::from_secs(system.offset.load(Ordering::SeqCst))
                + system.started.elapsed()
        })
    }
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn signed(server: &Server, access: &ServiceAccess) -> SignedClient {
    SignedClient::with_access(&server.url, access.clone(), "aa".into(), key()).unwrap()
}

fn is_right(clock: &ServiceClock) -> bool {
    clock.now().duration_since(true_time()).abs() < SignedDuration::from_secs(20)
}

#[rstest]
#[case::in_1970(since_1970(), (1, 1))]
#[case::years_ahead(10 * YEAR, (1, 1))]
#[case::five_minutes_behind(-5 * MINUTE, (2, 0))]
#[case::five_minutes_ahead(5 * MINUTE, (2, 0))]
#[case::right(0, (1, 0))]
#[case::a_little_off(-20, (1, 0))]
#[tokio::test]
async fn signed_requests_get_through(#[case] offset: i64, #[case] requests: (usize, usize)) {
    let server = Server::start().await;
    let access = server.access(&SystemClock::off_by(offset));
    let client = signed(&server, &access);
    assert_eq!(client.get_device_tags().await.unwrap(), ["ok"]);
    assert_eq!(server.seen.counts(), requests);

    // The clock stays corrected.
    client.get_device_tags().await.unwrap();
    assert_eq!(server.seen.counts(), (requests.0 + 1, requests.1));
}

#[tokio::test]
async fn enrollment_gets_through_in_1970() {
    let server = Server::start().await;
    let access = server.access(&SystemClock::off_by(since_1970()));
    let client = UnauthedClient::with_access(&server.url, access).unwrap();
    client
        .enroll_status(tunnet_common::EnrollStatusRequest {
            endpoint_id: "aa".into(),
            network_id: uuid::Uuid::nil(),
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn metadata_is_dated_with_the_corrected_time() {
    let server = Server::start().await;
    let access = server.access(&SystemClock::off_by(since_1970()));
    let metadata = crate::control::basic_metadata("laptop", "1", "agent");
    // The answer is no snapshot; only the request matters.
    let _ = signed(&server, &access)
        .register("laptop", "1", Some(metadata))
        .await;
    let reported: Timestamp = server
        .seen
        .reported_at
        .lock()
        .take()
        .unwrap()
        .parse()
        .unwrap();
    assert!(reported.duration_since(true_time()).abs() < SignedDuration::from_secs(20));
}

#[tokio::test]
async fn a_clock_that_changes_while_running_is_corrected_again() {
    let server = Server::start().await;
    let system = SystemClock::off_by(0);
    let access = server.access(&system);
    // A new client each time, as an open connection checks no certificate.
    let request = async || {
        signed(&server, &access).get_device_tags().await.unwrap();
        assert!(is_right(&access.clock));
    };
    request().await;
    system.set(since_1970());
    request().await;
    system.set(5 * MINUTE);
    request().await;
    // Fixed, for example by NTP.
    system.set(0);
    request().await;
}

#[test]
fn a_right_system_clock_is_used_again() {
    let system = SystemClock::off_by(since_1970());
    let clock = system.clock();
    assert!(clock.correct(true_time(), clock.read()));
    system.set(0);
    assert!(
        !clock.correct(true_time(), clock.read()),
        "the time was already right"
    );

    // The corrected time stood still, as `Instant` does during suspend.
    let later = true_time() + SignedDuration::from_hours(1);
    system.set(3600);
    assert!(clock.correct(later, clock.read()));
    system.set(3600 + 100);
    assert!(clock.now().duration_since(later) >= SignedDuration::from_secs(100));
}

/// Only one of them finds the clock wrong when it is refused.
#[rstest]
#[case::certificate_refused(since_1970())]
#[case::signature_refused(5 * MINUTE)]
#[tokio::test]
async fn requests_at_the_same_time_all_get_through(#[case] offset: i64) {
    let server = Server::start().await;
    let access = server.access(&SystemClock::off_by(offset));
    let client = signed(&server, &access);
    let key = key();
    let tags = futures_util::future::try_join_all((0..8).map(|_| client.get_device_tags()));
    let sockets = futures_util::future::try_join_all(
        (0..4).map(|_| crate::ws_client::connect(&access, &server.url, "aa", &key)),
    );
    let (tags, sockets) = tokio::join!(tags, sockets);
    tags.unwrap();
    sockets.unwrap();
}

#[test]
fn unspecified_certificate_errors_may_be_about_dates() {
    let certificate = |err| {
        // As HTTP clients wrap it.
        let io = std::io::Error::other(rustls::Error::InvalidCertificate(err));
        may_be_certificate_date_error(&std::io::Error::other(io).into())
    };
    let unspecified = rustls::OtherError(Arc::new(std::io::Error::other("not valid: -67818")));
    assert!(certificate(CertificateError::Other(unspecified)));
    assert!(certificate(CertificateError::Expired));
    assert!(!certificate(CertificateError::UnknownIssuer));
    assert!(!certificate(CertificateError::NotValidForName));
    assert!(!certificate(CertificateError::Revoked));
}

#[tokio::test]
async fn servers_do_not_share_a_clock() {
    let first = ServiceClock::for_server("https://first.example/api");
    assert!(first.correct(true_time(), first.read()));
    assert!(is_right(&ServiceClock::for_server(
        "https://FIRST.example:443"
    )));
    assert!(!is_right(&ServiceClock::for_server(
        "https://second.example"
    )));
}

#[derive(Clone, Copy)]
enum Fault {
    WrongName,
    UnknownCa,
    /// Expired, also by the clock of the server.
    Expired,
}

#[rstest]
#[tokio::test]
async fn a_bad_certificate_is_refused_whatever_the_time(
    #[values(Fault::WrongName, Fault::UnknownCa, Fault::Expired)] fault: Fault,
    #[values(0, since_1970(), 10 * YEAR)] offset: i64,
) {
    let server = match fault {
        Fault::WrongName => Server::with("other.example", 0).await,
        Fault::UnknownCa => Server::start().await,
        Fault::Expired => Server::with("localhost", 2 * YEAR).await,
    };
    let offset = match fault {
        Fault::Expired if offset == 0 => 2 * YEAR,
        _ => offset,
    };
    let system = SystemClock::off_by(offset);
    let mut access = server.access(&system);
    if let Fault::UnknownCa = fault {
        let other = Server::start().await;
        access = other.access(&system);
    }

    let err = signed(&server, &access)
        .get_device_tags()
        .await
        .unwrap_err();
    assert!(
        format!("{err:?}").contains("invalid peer certificate"),
        "refused for another reason: {err:?}"
    );
    let err = crate::ws_client::connect(&access, &server.url, "aa", &key())
        .await
        .unwrap_err();
    assert!(
        format!("{err:?}").contains("invalid peer certificate"),
        "refused for another reason: {err:?}"
    );
    assert_eq!(server.seen.counts().0, 0, "no request may be sent");
    assert_eq!(
        access.clock.now().as_second(),
        access.clock.system_now().as_second(),
        "the time of a server that is not trusted must not be used"
    );
}

#[rstest]
#[case::in_1970(since_1970(), (1, 1))]
#[case::years_ahead(10 * YEAR, (1, 1))]
#[case::five_minutes_behind(-5 * MINUTE, (2, 0))]
#[case::five_minutes_ahead(5 * MINUTE, (2, 0))]
#[case::right(0, (1, 0))]
#[tokio::test]
async fn the_websocket_connects(#[case] offset: i64, #[case] requests: (usize, usize)) {
    let server = Server::start().await;
    let access = server.access(&SystemClock::off_by(offset));
    crate::ws_client::connect(&access, &server.url, "aa", &key())
        .await
        .unwrap();
    assert_eq!(server.seen.counts(), requests);
    assert!(is_right(&access.clock));
}

/// The relay does not tell the time, so the control connection has to notice.
#[rstest]
#[case::back(since_1970())]
#[case::ahead(10 * YEAR)]
#[tokio::test]
async fn the_websocket_reconnects_when_the_clock_is_set(#[case] offset: i64) {
    let server = Server::start().await;
    let system = SystemClock::off_by(0);
    let access = server.access(&system);
    let link = crate::ws_client::ControlPlaneLink::new(server.url.clone());
    let (server_tx, _server_rx) = tokio::sync::mpsc::channel(8);
    let (_client_tx, mut client_rx) = tokio::sync::mpsc::channel(8);
    let cancel = CancellationToken::new();
    let run = {
        let (access, link, cancel) = (access.clone(), link.clone(), cancel.clone());
        let url = server.url.clone();
        tokio::spawn(async move {
            crate::ws_client::run(
                access,
                url,
                "aa".into(),
                key(),
                server_tx,
                &mut client_rx,
                link,
                cancel,
            )
            .await;
        })
    };
    let connected = async |reconnects: u64| {
        tokio::time::timeout(Duration::from_secs(20), async {
            while !(link.snapshot().connected && link.snapshot().reconnects >= reconnects) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("connects");
    };
    connected(0).await;
    system.set(offset);
    connected(1).await;
    assert!(is_right(&access.clock));
    cancel.cancel();
    run.await.unwrap();
}

/// The endpoint gets its TLS settings once, when it is bound.
#[tokio::test]
async fn relay_certificates_are_checked_at_the_corrected_time() {
    let server = Server::start().await;
    let system = SystemClock::off_by(since_1970());
    let access = server.access(&system);
    let tls = access
        .clock
        .ca_tls_config(CaTlsConfig::custom_roots([server.ca.clone()]))
        .client_config(crypto_provider())
        .unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls));
    let address = server.url.trim_start_matches("https://").to_owned();
    let handshake = async |name: &str| {
        let tcp = TcpStream::connect(&address).await.unwrap();
        let name = ServerName::try_from(name.to_owned()).unwrap();
        connector.connect(name, tcp).await.map(drop)
    };
    let err = anyhow::Error::from(handshake("localhost").await.unwrap_err());
    assert!(may_be_certificate_date_error(&err), "{err:?}");

    signed(&server, &access).get_device_tags().await.unwrap();
    handshake("localhost").await.unwrap();
    handshake("other.example").await.unwrap_err();
}

#[tokio::test]
async fn plain_http_does_not_correct_the_clock() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", server.local_addr().unwrap());
    let seen = Arc::new(Seen {
        started: Instant::now(),
        server_offset: 0,
        time_requests: AtomicUsize::new(0),
        requests: AtomicUsize::new(0),
        reported_at: Mutex::new(None),
    });
    let app = axum::Router::new()
        .fallback(handle)
        .with_state(seen.clone());
    tokio::spawn(async move { axum::serve(server, app).await.unwrap() });

    let access = ServiceAccess {
        clock: SystemClock::off_by(5 * MINUTE).clock(),
        http_trust: CaTlsConfig::embedded(),
        websocket_trust: CaTlsConfig::embedded(),
        private_endpoints_allowed: true,
    };
    let client = SignedClient::with_access(&url, access.clone(), "aa".into(), key()).unwrap();
    client.get_device_tags().await.unwrap_err();
    crate::ws_client::connect(&access, &url, "aa", &key())
        .await
        .unwrap_err();
    assert_eq!(seen.counts(), (2, 0));
    assert!(!is_right(&access.clock));
}
