use anyhow::Context;
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use iroh::tls::CaTlsConfig;
use jiff::Timestamp;
use reqwest::{
    Method, RequestBuilder, Response, StatusCode, Url,
    header::{CACHE_CONTROL, HeaderValue},
    redirect::Policy,
};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;
use tunnet_common::{
    EndpointSnapshot, EnrollRequest, EnrollResponse, HDR_ENDPOINT_ID, HDR_SIGNATURE, HDR_TIMESTAMP,
    PollRequest, RegisterRequest, signing,
};

use crate::clock::{
    DeferredVerifier, RunningTime, ServiceClock, crypto_provider, may_be_certificate_date_error,
    response_date,
};

const ALLOW_PRIVATE_CONTROL_ENDPOINTS: &str = "TUNNET_ALLOW_PRIVATE_CONTROL_ENDPOINTS";

/// An outbound control-plane or management endpoint that cannot be redirected
/// or resolved to a local network address unless the service operator opted in.
#[derive(Clone)]
struct ServiceEndpoint {
    base: Url,
    host: String,
    resolved_addrs: Vec<SocketAddr>,
}

impl ServiceEndpoint {
    fn parse_with_private_endpoints_allowed(
        raw: &str,
        private_endpoints_allowed: bool,
    ) -> anyhow::Result<Self> {
        let mut base = Url::parse(raw).context("invalid service endpoint URL")?;
        if !matches!(base.scheme(), "http" | "https") {
            anyhow::bail!("service endpoint must use http or https");
        }
        if !base.username().is_empty() || base.password().is_some() {
            anyhow::bail!("service endpoint must not contain credentials");
        }
        if base.query().is_some() || base.fragment().is_some() {
            anyhow::bail!("service endpoint must not contain a query or fragment");
        }

        let host = base
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("service endpoint must include a host"))?
            .to_ascii_lowercase();
        let port = base
            .port_or_known_default()
            .ok_or_else(|| anyhow::anyhow!("service endpoint has no known port"))?;
        let resolved_addrs = (host.as_str(), port)
            .to_socket_addrs()
            .with_context(|| format!("resolve service endpoint {host}"))?
            .collect::<Vec<_>>();
        if resolved_addrs.is_empty() {
            anyhow::bail!("service endpoint {host} did not resolve to an address");
        }

        if !private_endpoints_allowed
            && resolved_addrs
                .iter()
                .any(|addr| is_private_or_local(addr.ip()))
        {
            anyhow::bail!(
                "service endpoint {host} resolves to a private or local address; set {ALLOW_PRIVATE_CONTROL_ENDPOINTS}=1 only for an explicitly trusted self-hosted deployment"
            );
        }

        if !base.path().ends_with('/') {
            let path = format!("{}/", base.path());
            base.set_path(&path);
        }

        Ok(Self {
            base,
            host,
            resolved_addrs,
        })
    }

    fn url(&self, path: &str) -> anyhow::Result<Url> {
        self.base
            .join(path)
            .with_context(|| format!("build endpoint URL for {path}"))
    }
}

fn private_endpoints_allowed() -> bool {
    std::env::var(ALLOW_PRIVATE_CONTROL_ENDPOINTS)
        .is_ok_and(|value| value == "1" || value.eq_ignore_ascii_case("true"))
}

fn is_private_or_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_broadcast()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.octets()[0] == 0
                || (ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]))
                || (ip.octets()[0] == 198 && (18..20).contains(&ip.octets()[1]))
                || (ip.octets()[0] == 192 && ip.octets()[1] == 0 && ip.octets()[2] == 0)
                || (ip.octets()[0] == 192 && ip.octets()[1] == 0 && ip.octets()[2] == 2)
                || (ip.octets()[0] == 198 && ip.octets()[1] == 51 && ip.octets()[2] == 100)
                || (ip.octets()[0] == 203 && ip.octets()[1] == 0 && ip.octets()[2] == 113)
                || ip.octets()[0] >= 240
        }
        IpAddr::V6(ip) => {
            ip.to_ipv4_mapped()
                .is_some_and(|ipv4| is_private_or_local(IpAddr::V4(ipv4)))
                || ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || (ip.segments()[0] & 0xfe00 == 0xfc00)
                || (ip.segments()[0] & 0xffc0 == 0xfe80)
                || (ip.segments()[0] == 0x2001 && ip.segments()[1] == 0x0db8)
        }
    }
}

/// How to reach a server, and what to trust there.
#[derive(Clone)]
pub(crate) struct ServiceAccess {
    pub(crate) clock: ServiceClock,
    pub(crate) http_trust: CaTlsConfig,
    pub(crate) websocket_trust: CaTlsConfig,
    pub(crate) private_endpoints_allowed: bool,
}

impl ServiceAccess {
    pub(crate) fn for_server(url: &str) -> Self {
        Self {
            clock: ServiceClock::for_server(url),
            http_trust: CaTlsConfig::system(),
            websocket_trust: CaTlsConfig::embedded(),
            private_endpoints_allowed: private_endpoints_allowed(),
        }
    }
}

/// HTTP to one server, which goes on when the system clock is wrong.
#[derive(Clone)]
pub(crate) struct ServiceHttp {
    endpoint: ServiceEndpoint,
    http: reqwest::Client,
    access: ServiceAccess,
}

impl ServiceHttp {
    const TIMEOUT: Duration = Duration::from_secs(15);

    fn new(base: &str) -> anyhow::Result<Self> {
        Self::with_access(base, ServiceAccess::for_server(base))
    }

    pub(crate) fn with_access(base: &str, access: ServiceAccess) -> anyhow::Result<Self> {
        let endpoint = ServiceEndpoint::parse_with_private_endpoints_allowed(
            base,
            access.private_endpoints_allowed,
        )?;
        let trust = access.clock.ca_tls_config(access.http_trust.clone());
        let http = Self::client(&endpoint, &trust)?;
        Ok(Self {
            endpoint,
            http,
            access,
        })
    }

    fn client(endpoint: &ServiceEndpoint, trust: &CaTlsConfig) -> anyhow::Result<reqwest::Client> {
        let mut tls = trust.client_config(crypto_provider())?;
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(reqwest::Client::builder()
            .timeout(Self::TIMEOUT)
            .redirect(Policy::none())
            .resolve_to_addrs(&endpoint.host, &endpoint.resolved_addrs)
            .tls_backend_preconfigured(tls)
            .build()?)
    }

    fn url(&self, path: &str) -> anyhow::Result<Url> {
        self.endpoint.url(path)
    }

    /// Send what `request` builds for the given time. If the server refuses it
    /// because our clock is wrong, correct the clock and send it once more.
    async fn send(
        &self,
        request: impl Fn(&reqwest::Client, Timestamp) -> anyhow::Result<RequestBuilder>,
    ) -> anyhow::Result<Response> {
        let send = async |time: RunningTime| {
            let request = request(&self.http, time.time)?;
            Ok(request.send().await?)
        };
        let used = self.access.clock.read();
        let first = send(used).await;
        let corrected = match &first {
            Ok(resp) => self.correct_after_response(resp, used),
            Err(err) => self.correct_after_error(err, used).await,
        };
        if corrected {
            send(self.access.clock.read()).await
        } else {
            first
        }
    }

    fn correct_after_response(&self, resp: &Response, used: RunningTime) -> bool {
        resp.status() == StatusCode::UNAUTHORIZED
            && resp.url().scheme() == "https"
            && response_date(resp.headers())
                .is_some_and(|date| self.access.clock.correct(date, used))
    }

    /// Whether `err` came from `used` being wrong, and the clock is now corrected.
    pub(crate) async fn correct_after_error(&self, err: &anyhow::Error, used: RunningTime) -> bool {
        if !may_be_certificate_date_error(err) {
            return false;
        }
        if self.access.clock.corrected_since(used) {
            return true;
        }
        match self.server_time().await {
            Ok(time) => self.access.clock.correct(time, used),
            Err(err) => {
                tracing::warn!(?err, "could not get the time from the control server");
                false
            }
        }
    }

    /// Ask the server for the time, over TLS but without knowing the time.
    ///
    /// The certificate only has to be valid at the time that the server gives,
    /// so an attacker with the key of an expired certificate of the server could
    /// give a time in the past.
    async fn server_time(&self) -> anyhow::Result<Timestamp> {
        let provider = crypto_provider();
        let verifier = Arc::new(DeferredVerifier::new(
            self.access.http_trust.server_cert_verifier(provider)?,
        ));
        let trust = {
            let verifier = verifier.clone();
            CaTlsConfig::custom_server_cert_verifier(Arc::new(move |_| Ok(verifier.clone())))
        };
        let resp = Self::client(&self.endpoint, &trust)?
            .get(self.endpoint.url("healthz")?)
            .header(CACHE_CONTROL, "no-store")
            .send()
            .await?;
        let time = response_date(resp.headers()).context("no valid Date in the response")?;
        verifier.verify_at(time)?;
        Ok(time)
    }
}

/// Date the metadata again, for when the clock was corrected after it was collected.
fn date_metadata(metadata: Option<&mut serde_json::Value>, now: Timestamp) {
    if let Some(reported_at) = metadata.and_then(|m| m.get_mut("reportedAt")) {
        *reported_at = now.to_string().into();
    }
}

pub struct UnauthedClient {
    service: ServiceHttp,
}

#[cfg(test)]
mod endpoint_tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::loopback("http://127.0.0.1:8080")]
    #[case::link_local("http://169.254.169.254")]
    #[case::credentials("https://token@example.com")]
    #[case::redirectable_query("https://example.com?next=/internal")]
    fn control_plane_clients_reject_unsafe_endpoints(#[case] url: &str) {
        assert!(UnauthedClient::new(url.into()).is_err());
    }

    #[test]
    fn management_client_rejects_a_link_local_address() {
        assert!(ManagementClient::new("http://169.254.169.254".into()).is_err());
    }

    #[test]
    fn clients_accept_a_public_https_endpoint() {
        assert!(UnauthedClient::new("https://1.1.1.1".into()).is_ok());
        assert!(ManagementClient::new("https://1.1.1.1/api".into()).is_ok());
    }

    #[test]
    fn private_endpoint_opt_in_is_explicit() {
        assert!(
            ServiceEndpoint::parse_with_private_endpoints_allowed("http://127.0.0.1:8080", true,)
                .is_ok()
        );
    }

    #[rstest]
    fn private_address_detection_covers_ssrf_targets(
        #[values(
            /// private range
            "10.0.0.1",
            /// loopback
            "127.0.0.1",
            /// link-local (cloud metadata)
            "169.254.169.254",
            /// documentation range
            "192.0.2.1",
            /// private range
            "10.21.0.1",
            /// ipv6 loopback
            "[::1]",
            /// ipv6 unique-local
            "[fc00::1]",
            /// ipv6 link-local
            "[fe80::1]",
            /// ipv4-mapped loopback
            "[::ffff:127.0.0.1]"
        )]
        address: &str,
    ) {
        let address = address
            .trim_matches(['[', ']'])
            .parse()
            .expect("test address is valid");
        assert!(is_private_or_local(address), "{address}");
    }
}

impl UnauthedClient {
    pub fn new(base: String) -> anyhow::Result<Self> {
        Ok(Self {
            service: ServiceHttp::new(&base)?,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_access(base: &str, access: ServiceAccess) -> anyhow::Result<Self> {
        Ok(Self {
            service: ServiceHttp::with_access(base, access)?,
        })
    }

    pub async fn enroll(&self, req: EnrollRequest) -> anyhow::Result<EnrollResponse> {
        let url = self.service.url("v1/enroll")?;
        let resp = self
            .service
            .send(|http, now| {
                let mut req = req.clone();
                date_metadata(req.metadata.as_mut(), now);
                Ok(http.post(url.clone()).json(&req))
            })
            .await
            .with_context(|| format!("POST {url}"))?;
        let status = resp.status();
        let body = resp.text().await?;
        if !status.is_success() {
            anyhow::bail!("enroll failed: {status}: {body}");
        }
        Ok(serde_json::from_str(&body)?)
    }

    pub async fn enroll_status(
        &self,
        req: tunnet_common::EnrollStatusRequest,
    ) -> anyhow::Result<tunnet_common::EnrollStatusResponse> {
        let url = self.service.url("v1/enroll/status")?;
        let resp = self
            .service
            .send(|http, _| Ok(http.post(url.clone()).json(&req)))
            .await
            .with_context(|| format!("POST {url}"))?;
        let failure = resp.error_for_status_ref().err();
        let body = resp.text().await;
        if let Some(failure) = failure {
            let body = body.unwrap_or_default();
            return Err(
                anyhow::Error::new(failure).context(format!("enroll status failed: {body}"))
            );
        }
        let body = body?;
        Ok(serde_json::from_str(&body)?)
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct SdkRegisterApiResponse {
    organization_id: String,
    network_id: uuid::Uuid,
    network_name: String,
    #[allow(dead_code)]
    assigned_ip: String,
    #[allow(dead_code)]
    network_cidr: String,
    snapshot: EndpointSnapshot,
}

pub struct ManagementClient {
    service: ServiceHttp,
}

impl ManagementClient {
    pub fn new(base: String) -> anyhow::Result<Self> {
        Ok(Self {
            service: ServiceHttp::new(&base)?,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn register_sdk_node(
        &self,
        api_key: &str,
        organization_id: &str,
        network_id: uuid::Uuid,
        endpoint_id: &str,
        hostname: &str,
        metadata: Option<serde_json::Value>,
        kind: Option<&str>,
        labels: Option<&std::collections::HashMap<String, String>>,
        expires_in: Option<&str>,
        tags: Option<&[String]>,
    ) -> anyhow::Result<EnrollResponse> {
        let url = self.service.url(&format!(
            "api/v1/organizations/{organization_id}/networks/{network_id}/sdk-nodes"
        ))?;
        let mut body = serde_json::json!({
            "endpointId": endpoint_id,
            "hostname": hostname,
        });
        if let Some(meta) = metadata
            && let Some(obj) = meta.as_object()
        {
            // Nested under metadata key for free-form fields (not top-level merge).
            body["metadata"] = serde_json::Value::Object(obj.clone());
        }
        if let Some(k) = kind {
            body["kind"] = serde_json::Value::String(k.to_string());
        }
        if let Some(labels) = labels {
            body["labels"] = serde_json::to_value(labels)?;
        }
        if let Some(exp) = expires_in {
            body["expiresIn"] = serde_json::Value::String(exp.to_string());
        }
        if let Some(tags) = tags {
            body["tags"] = serde_json::to_value(tags)?;
        }
        let resp = self
            .service
            .send(|http, now| {
                let mut body = body.clone();
                date_metadata(body.get_mut("metadata"), now);
                Ok(http.post(url.clone()).bearer_auth(api_key).json(&body))
            })
            .await
            .with_context(|| format!("POST {url}"))?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            anyhow::bail!("sdk register failed: {status}: {text}");
        }
        let parsed: SdkRegisterApiResponse = serde_json::from_str(&text)?;
        Ok(EnrollResponse {
            organization_id: parsed.organization_id,
            network_id: parsed.network_id,
            network_name: parsed.network_name,
            status: "active".into(),
            snapshot: parsed.snapshot,
            management_url: None,
            dashboard_url: None,
        })
    }

    pub async fn delete_devices(
        &self,
        api_key: &str,
        organization_id: &str,
        items: &[(uuid::Uuid, &str)],
    ) -> anyhow::Result<u32> {
        let url = self
            .service
            .url(&format!("api/v1/organizations/{organization_id}/sdk-nodes"))?;
        let body = serde_json::json!({
            "items": items.iter().map(|(network_id, endpoint_id)| {
                serde_json::json!({
                    "networkId": network_id,
                    "endpointId": endpoint_id,
                })
            }).collect::<Vec<_>>(),
        });
        let resp = self
            .service
            .send(|http, _| Ok(http.delete(url.clone()).bearer_auth(api_key).json(&body)))
            .await
            .with_context(|| format!("DELETE {url}"))?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            anyhow::bail!("device delete failed: {status}: {text}");
        }
        let parsed: serde_json::Value = serde_json::from_str(&text)?;
        Ok(parsed.get("deleted").and_then(|v| v.as_u64()).unwrap_or(0) as u32)
    }
}

#[derive(Clone)]
pub struct SignedClient {
    service: ServiceHttp,
    pub endpoint_id: String,
    pub signing_key: SigningKey,
}

impl SignedClient {
    pub fn new(base: String, endpoint_id: String, signing_key: SigningKey) -> anyhow::Result<Self> {
        Ok(Self {
            service: ServiceHttp::new(&base)?,
            endpoint_id,
            signing_key,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_access(
        base: &str,
        access: ServiceAccess,
        endpoint_id: String,
        signing_key: SigningKey,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            service: ServiceHttp::with_access(base, access)?,
            endpoint_id,
            signing_key,
        })
    }

    /// `path` is what gets signed: the path of `url` without its query.
    fn signed_request(
        &self,
        http: &reqwest::Client,
        now: Timestamp,
        method: Method,
        url: Url,
        path: &str,
        body: Option<Bytes>,
    ) -> anyhow::Result<RequestBuilder> {
        let ts = now.as_second();
        let sig = signing::sign(
            &self.signing_key,
            method.as_str(),
            path,
            ts,
            body.as_deref().unwrap_or_default(),
        );
        let request = http
            .request(method, url)
            .header(HDR_ENDPOINT_ID, HeaderValue::from_str(&self.endpoint_id)?)
            .header(HDR_TIMESTAMP, HeaderValue::from_str(&ts.to_string())?)
            .header(HDR_SIGNATURE, HeaderValue::from_str(&sig)?);
        Ok(match body {
            Some(json) => request
                .header("content-type", "application/json")
                .body(json),
            None => request,
        })
    }

    async fn do_get<T: serde::de::DeserializeOwned>(&self, path: &str) -> anyhow::Result<T> {
        let url = self.service.url(path.trim_start_matches('/'))?;
        let resp = self
            .service
            .send(|http, now| self.signed_request(http, now, Method::GET, url.clone(), path, None))
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            anyhow::bail!("GET {} => {status}: {text}", path);
        }
        Ok(serde_json::from_str(&text)?)
    }

    async fn do_post<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &(impl serde::Serialize + ?Sized),
    ) -> anyhow::Result<T> {
        let json = Bytes::from(serde_json::to_vec(body)?);
        self.send_json(Method::POST, path, |_| Ok(json.clone()))
            .await
    }

    async fn do_patch<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &(impl serde::Serialize + ?Sized),
    ) -> anyhow::Result<T> {
        let json = Bytes::from(serde_json::to_vec(body)?);
        self.send_json(Method::PATCH, path, |_| Ok(json.clone()))
            .await
    }

    async fn send_json<T: serde::de::DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: impl Fn(Timestamp) -> anyhow::Result<Bytes>,
    ) -> anyhow::Result<T> {
        let url = self.service.url(path.trim_start_matches('/'))?;
        let resp = self
            .service
            .send(|http, now| {
                let body = Some(body(now)?);
                self.signed_request(http, now, method.clone(), url.clone(), path, body)
            })
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            anyhow::bail!("{method} {path} => {status}: {text}");
        }
        Ok(serde_json::from_str(&text)?)
    }

    pub async fn get_device_labels(
        &self,
    ) -> anyhow::Result<std::collections::HashMap<String, String>> {
        self.do_get("/v1/device/labels").await
    }

    pub async fn patch_device_labels(
        &self,
        patch: &std::collections::HashMap<String, Option<String>>,
    ) -> anyhow::Result<std::collections::HashMap<String, String>> {
        self.do_patch("/v1/device/labels", patch).await
    }

    pub async fn patch_device_expiry(&self, expires_in: Option<&str>) -> anyhow::Result<()> {
        let body = serde_json::json!({ "expires_in": expires_in });
        let _: serde_json::Value = self.do_patch("/v1/device/expiry", &body).await?;
        Ok(())
    }

    pub async fn get_device_tags(&self) -> anyhow::Result<Vec<String>> {
        let v: serde_json::Value = self.do_get("/v1/device/tags").await?;
        Ok(v.get("tags")
            .and_then(|t| t.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default())
    }

    pub async fn patch_device_tags(
        &self,
        add: &[String],
        remove: &[String],
    ) -> anyhow::Result<Vec<String>> {
        let body = serde_json::json!({ "add": add, "remove": remove });
        let v: serde_json::Value = self.do_patch("/v1/device/tags", &body).await?;
        Ok(v.get("tags")
            .and_then(|t| t.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default())
    }

    pub async fn register(
        &self,
        hostname: &str,
        agent_version: &str,
        metadata: Option<serde_json::Value>,
    ) -> anyhow::Result<EndpointSnapshot> {
        let req = RegisterRequest {
            endpoint_id: self.endpoint_id.clone(),
            hostname: hostname.into(),
            agent_version: agent_version.into(),
            metadata,
        };
        self.send_json(Method::POST, "/v1/register", |now| {
            let mut req = req.clone();
            date_metadata(req.metadata.as_mut(), now);
            Ok(serde_json::to_vec(&req)?.into())
        })
        .await
    }

    pub async fn poll(&self, known_version: u64) -> anyhow::Result<EndpointSnapshot> {
        let req = PollRequest {
            endpoint_id: self.endpoint_id.clone(),
            known_version,
        };
        self.do_post("/v1/poll", &req).await
    }

    pub async fn create_tunnel(
        &self,
        local_port: u16,
        protocol: &str,
        subdomain: Option<&str>,
        edge: Option<&str>,
    ) -> anyhow::Result<CreateTunnelResponse> {
        let body = serde_json::json!({
            "localPort": local_port,
            "protocol": protocol,
            "subdomain": subdomain,
            "edge": edge,
        });
        self.do_post("/v1/tunnels", &body).await
    }

    pub async fn tunnel_ready(&self, tunnel_id: &str) -> anyhow::Result<()> {
        let body = serde_json::json!({ "tunnelId": tunnel_id });
        let _: serde_json::Value = self.do_post("/v1/tunnels/ready", &body).await?;
        Ok(())
    }

    pub async fn tunnel_stopped(&self, tunnel_id: &str) -> anyhow::Result<()> {
        let body = serde_json::json!({ "tunnelId": tunnel_id });
        let _: serde_json::Value = self.do_post("/v1/tunnels/stopped", &body).await?;
        Ok(())
    }

    pub async fn tunnel_failed(&self, tunnel_id: &str, error: &str) -> anyhow::Result<()> {
        let body = serde_json::json!({ "tunnelId": tunnel_id, "error": error });
        let _: serde_json::Value = self.do_post("/v1/tunnels/failed", &body).await?;
        Ok(())
    }

    pub async fn create_subnet_route(
        &self,
        cidr: &str,
        description: Option<&str>,
    ) -> anyhow::Result<String> {
        let body = serde_json::json!({
            "cidr": cidr,
            "description": description,
        });
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Resp {
            cidr: String,
        }
        let resp: Resp = self.do_post("/v1/subnet-routes", &body).await?;
        Ok(resp.cidr)
    }

    pub async fn upload_ssh_recording(
        &self,
        session_id: &str,
        cast_text: &str,
        content_sha256: &str,
    ) -> anyhow::Result<()> {
        if cast_text.len() > 16 * 1024 * 1024 {
            anyhow::bail!("recording too large to upload ({} bytes)", cast_text.len());
        }
        let body = serde_json::json!({
            "sessionId": session_id,
            "castText": cast_text,
            "contentSha256": content_sha256,
        });
        let url = self.service.url("v1/ssh-recordings")?;
        let json = Bytes::from(serde_json::to_vec(&body)?);
        let resp = self
            .service
            .send(|http, now| {
                let request = self.signed_request(
                    http,
                    now,
                    Method::POST,
                    url.clone(),
                    "/v1/ssh-recordings",
                    Some(json.clone()),
                )?;
                // Large casts need longer than other requests.
                Ok(request.timeout(Duration::from_secs(120)))
            })
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            anyhow::bail!("POST /v1/ssh-recordings => {status}: {text}");
        }
        Ok(())
    }

    pub async fn list_ssh_sessions(
        &self,
        limit: u32,
        status: Option<&str>,
    ) -> anyhow::Result<serde_json::Value> {
        let mut path = format!("/v1/ssh-sessions?limit={limit}");
        if let Some(s) = status {
            path.push_str(&format!("&status={s}"));
        }
        // Sign without query string (server uses uri.path()).
        let url = self.service.url(path.trim_start_matches('/'))?;
        let resp = self
            .service
            .send(|http, now| {
                let path = "/v1/ssh-sessions";
                self.signed_request(http, now, Method::GET, url.clone(), path, None)
            })
            .await?;
        let status_code = resp.status();
        let text = resp.text().await?;
        if !status_code.is_success() {
            anyhow::bail!("GET /v1/ssh-sessions => {status_code}: {text}");
        }
        Ok(serde_json::from_str(&text)?)
    }

    pub async fn list_ssh_recordings(&self, limit: u32) -> anyhow::Result<serde_json::Value> {
        let url = self
            .service
            .url(&format!("v1/ssh-recordings/list?limit={limit}"))?;
        let resp = self
            .service
            .send(|http, now| {
                let path = "/v1/ssh-recordings/list";
                self.signed_request(http, now, Method::GET, url.clone(), path, None)
            })
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            anyhow::bail!("GET /v1/ssh-recordings/list => {status}: {text}");
        }
        Ok(serde_json::from_str(&text)?)
    }

    pub async fn get_ssh_recording_cast(
        &self,
        session_id: &str,
    ) -> anyhow::Result<serde_json::Value> {
        let path = format!("/v1/ssh-recordings/{session_id}/cast");
        self.do_get(&path).await
    }

    pub async fn evaluate_ssh_auth(
        &self,
        peer_endpoint_id: &str,
        check_period_secs: u64,
    ) -> anyhow::Result<serde_json::Value> {
        let body = serde_json::json!({
            "peerEndpointId": peer_endpoint_id,
            "checkPeriodSecs": check_period_secs,
        });
        self.do_post("/v1/ssh/auth/evaluate", &body).await
    }

    pub async fn poll_ssh_auth(&self, challenge_token: &str) -> anyhow::Result<serde_json::Value> {
        let body = serde_json::json!({ "challengeToken": challenge_token });
        self.do_post("/v1/ssh/auth/poll", &body).await
    }

    pub async fn verify_ssh_auth(
        &self,
        peer_endpoint_id: &str,
        check_period_secs: u64,
        auth_token: Option<&str>,
    ) -> anyhow::Result<serde_json::Value> {
        let body = serde_json::json!({
            "peerEndpointId": peer_endpoint_id,
            "checkPeriodSecs": check_period_secs,
            "authToken": auth_token,
        });
        self.do_post("/v1/ssh/auth/verify", &body).await
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateTunnelResponse {
    pub tunnel_id: String,
    pub subdomain: String,
    pub public_hostname: String,
    pub protocol: String,
    pub local_port: u16,
    pub edge_endpoint_id: String,
    pub edge_domain: String,
    pub auth_token: String,
    #[serde(default)]
    pub redirect_rules: Vec<tunnet_common::RedirectRule>,
}

pub fn basic_metadata(hostname: &str, agent_version: &str, kind: &str) -> serde_json::Value {
    serde_json::json!({
        "hostname": hostname,
        "agentVersion": agent_version,
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "family": std::env::consts::FAMILY,
        "kind": kind, // "agent" | "sdk"
        "reportedAt": Timestamp::now().to_string(),
    })
}
