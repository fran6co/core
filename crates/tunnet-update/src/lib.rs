use std::path::Path;
use std::time::Duration;

use anyhow::{Context, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const CHANNEL_URL: &str = "https://get.tunnet.io/core/latest.json";
const MANIFEST_SCHEMA_VERSION: u32 = 1;
const REPOSITORY_OWNER: &str = "tunnetio";
const RELEASE_WORKFLOW: &str = ".github/workflows/release-binaries.yml";

const CONNECT_WAIT: Duration = Duration::from_secs(30);
/// How long a small request may take in all.
const REQUEST_WAIT: Duration = Duration::from_secs(60);
/// How long a download may go on without receiving anything.
const PROGRESS_WAIT: Duration = Duration::from_secs(60);

/// How long to wait for a server.
enum Patience {
    /// The whole exchange has to end in time.
    Whole(Duration),
    /// Something has to arrive in time, again and again.
    Progress(Duration),
}

/// Repository whose release workflow may publish Core artifacts. Each artifact
/// is attested by the workflow of the repository it is downloaded from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReleaseRepository {
    /// The monorepo, where Core releases were built before the extraction.
    Tunnet,
    /// `tunnetio/core`, where Core releases are built from now on.
    Core,
}

impl ReleaseRepository {
    const ALL: [Self; 2] = [Self::Tunnet, Self::Core];

    fn name(self) -> &'static str {
        match self {
            Self::Tunnet => "Tunnet",
            Self::Core => "core",
        }
    }

    fn workflow_identity(self, version: &str) -> String {
        format!(
            "https://github.com/{REPOSITORY_OWNER}/{}/{RELEASE_WORKFLOW}@refs/tags/v{version}",
            self.name()
        )
    }

    fn artifact_url(self, version: &str, target: &str, extension: &str) -> String {
        format!(
            "https://github.com/{REPOSITORY_OWNER}/{}/releases/download/v{version}/tunnet-headless-{version}-{target}.{extension}",
            self.name()
        )
    }

    fn attestations_url(self, sha256: &str) -> String {
        format!(
            "https://api.github.com/repos/{REPOSITORY_OWNER}/{}/attestations/sha256:{sha256}?predicate_type=provenance&per_page=100",
            self.name()
        )
    }
}

/// Container format of a Core release asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveFormat {
    Zip,
    TarGz,
}

impl ArchiveFormat {
    pub fn extension(self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::TarGz => "tar.gz",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoreArtifact {
    pub platform: String,
    pub arch: String,
    #[serde(default)]
    pub environment: Option<String>,
    pub url: String,
    pub sha256: String,
}

impl CoreArtifact {
    /// Windows assets are zip archives, the others gzipped tarballs.
    pub fn archive_format(&self) -> ArchiveFormat {
        if self.platform == "windows" {
            ArchiveFormat::Zip
        } else {
            ArchiveFormat::TarGz
        }
    }

    /// Name the archive is saved under while the update is staged.
    pub fn staged_file_name(&self) -> String {
        format!("core.{}", self.archive_format().extension())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoreManifest {
    pub schema_version: u32,
    pub version: String,
    pub api_version: u32,
    pub artifacts: Vec<CoreArtifact>,
}

pub async fn fetch_manifest(user_agent: &str) -> anyhow::Result<(Vec<u8>, CoreManifest)> {
    let raw = request_client(user_agent)?
        .get(CHANNEL_URL)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?
        .to_vec();
    let manifest = parse_manifest(&raw)?;
    Ok((raw, manifest))
}

pub fn parse_manifest(raw: &[u8]) -> anyhow::Result<CoreManifest> {
    let manifest: CoreManifest = serde_json::from_slice(raw)?;
    ensure!(
        manifest.schema_version == MANIFEST_SCHEMA_VERSION,
        "unsupported Core manifest schema"
    );
    ensure!(
        manifest.api_version > 0,
        "invalid target Core Local API version"
    );
    semver::Version::parse(manifest.version.trim_start_matches('v'))?;
    ensure!(
        !manifest.artifacts.is_empty(),
        "Core manifest has no artifacts"
    );
    for artifact in &manifest.artifacts {
        validate_artifact_url(&manifest, artifact)?;
        ensure!(
            artifact.sha256.len() == 64
                && artifact.sha256.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "invalid Core artifact SHA-256"
        );
    }
    Ok(manifest)
}

pub fn current_artifact(manifest: &CoreManifest) -> anyhow::Result<&CoreArtifact> {
    let environment = if cfg!(target_env = "musl") {
        "musl"
    } else if cfg!(windows) {
        "msvc"
    } else if cfg!(target_os = "linux") {
        "gnu"
    } else {
        ""
    };
    manifest
        .artifacts
        .iter()
        .find(|artifact| {
            artifact.platform == std::env::consts::OS
                && artifact.arch == std::env::consts::ARCH
                && artifact.environment.as_deref().unwrap_or("") == environment
        })
        .context("Core channel has no artifact for this platform and architecture")
}

pub async fn verify_artifact(
    archive: &Path,
    manifest: &CoreManifest,
    artifact: &CoreArtifact,
    user_agent: &str,
) -> anyhow::Result<()> {
    let repository = validate_artifact_url(manifest, artifact)?;
    let actual = hex::encode(Sha256::digest(std::fs::read(archive)?));
    ensure!(
        actual.eq_ignore_ascii_case(&artifact.sha256),
        "Core archive SHA-256 mismatch"
    );

    let workflow = repository.workflow_identity(manifest.version.trim_start_matches('v'));
    let digest = sigstore_verify::types::Sha256Hash::from_hex(&actual)
        .context("parse Core artifact digest")?;
    let root = sigstore_verify::trust_root::TrustedRoot::production()
        .await
        .context("load Sigstore production trust root")?;
    let policy = sigstore_verify::VerificationPolicy::new(
        workflow.as_str(),
        "https://token.actions.githubusercontent.com",
    );
    let bundles = fetch_attestation_bundles(repository, &actual, user_agent).await?;
    let mut errors = Vec::new();
    for bundle_json in bundles {
        let bundle = match sigstore_verify::types::Bundle::from_json(&bundle_json) {
            Ok(bundle) => bundle,
            Err(error) => {
                errors.push(format!("parse bundle: {error}"));
                continue;
            }
        };
        match sigstore_verify::verify(digest, &bundle, &policy, &root) {
            Ok(_) => return Ok(()),
            Err(error) => errors.push(error.to_string()),
        }
    }
    anyhow::bail!(
        "no valid GitHub Artifact Attestation for {workflow}: {}",
        errors.join("; ")
    )
}

/// Returns the repository whose immutable release asset `artifact.url` names.
fn validate_artifact_url(
    manifest: &CoreManifest,
    artifact: &CoreArtifact,
) -> anyhow::Result<ReleaseRepository> {
    let version = manifest.version.trim_start_matches('v');
    let target = artifact_target(artifact)?;
    let extension = artifact.archive_format().extension();
    ReleaseRepository::ALL
        .into_iter()
        .find(|repository| artifact.url == repository.artifact_url(version, &target, extension))
        .context("Core artifact URL does not match the pinned immutable release asset")
}

fn artifact_target(artifact: &CoreArtifact) -> anyhow::Result<String> {
    let environment = artifact.environment.as_deref().unwrap_or("");
    match (
        artifact.platform.as_str(),
        artifact.arch.as_str(),
        environment,
    ) {
        ("windows", "x86_64" | "aarch64", "msvc") => {
            Ok(format!("{}-pc-windows-msvc", artifact.arch))
        }
        ("linux", "x86_64" | "aarch64", "gnu" | "musl") => {
            Ok(format!("{}-unknown-linux-{environment}", artifact.arch))
        }
        ("macos", "aarch64", "") => Ok("aarch64-apple-darwin".into()),
        _ => anyhow::bail!("unsupported Core artifact platform, architecture, or environment"),
    }
}

#[derive(Deserialize)]
struct GitHubAttestationsResponse {
    attestations: Vec<GitHubAttestation>,
}

#[derive(Deserialize)]
struct GitHubAttestation {
    #[serde(default)]
    bundle: Option<serde_json::Value>,
    #[serde(default)]
    bundle_url: Option<String>,
}

async fn fetch_attestation_bundles(
    repository: ReleaseRepository,
    sha256: &str,
    user_agent: &str,
) -> anyhow::Result<Vec<String>> {
    let endpoint = repository.attestations_url(sha256);
    let http = request_client(user_agent)?;
    let response: GitHubAttestationsResponse = http
        .get(endpoint)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    ensure!(
        !response.attestations.is_empty(),
        "GitHub returned no Artifact Attestations for the Core artifact digest"
    );
    let mut bundles = Vec::with_capacity(response.attestations.len());
    for attestation in response.attestations {
        if let Some(bundle) = attestation.bundle {
            bundles.push(serde_json::to_string(&bundle)?);
        } else if let Some(url) = attestation.bundle_url {
            ensure!(
                url.starts_with("https://"),
                "GitHub attestation bundle URL is not HTTPS"
            );
            bundles.push(
                http.get(url)
                    .send()
                    .await?
                    .error_for_status()?
                    .text()
                    .await?,
            );
        }
    }
    ensure!(
        !bundles.is_empty(),
        "GitHub Artifact Attestation response contained no Sigstore bundles"
    );
    Ok(bundles)
}

/// Client for downloading a release archive, however long that takes.
pub fn download_client(user_agent: &str) -> anyhow::Result<reqwest::Client> {
    client(user_agent, Patience::Progress(PROGRESS_WAIT))
}

fn request_client(user_agent: &str) -> anyhow::Result<reqwest::Client> {
    client(user_agent, Patience::Whole(REQUEST_WAIT))
}

fn client(user_agent: &str, patience: Patience) -> anyhow::Result<reqwest::Client> {
    let client = reqwest::Client::builder()
        .user_agent(user_agent)
        .connect_timeout(CONNECT_WAIT);
    let client = match patience {
        Patience::Whole(limit) => client.timeout(limit),
        Patience::Progress(limit) => client.read_timeout(limit),
    };
    Ok(client.build()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn manifest_accepts_newer_target_api_and_enforces_immutable_repository_urls() {
        let mut manifest = CoreManifest {
            schema_version: 1,
            version: "1.2.3".into(),
            api_version: tunnet_common::local_api::API_VERSION + 1,
            artifacts: vec![CoreArtifact {
                platform: "windows".into(),
                arch: "x86_64".into(),
                environment: Some("msvc".into()),
                url: "https://github.com/tunnetio/Tunnet/releases/download/v1.2.3/tunnet-headless-1.2.3-x86_64-pc-windows-msvc.zip".into(),
                sha256: "a".repeat(64),
            }],
        };
        assert_eq!(
            parse_manifest(&serde_json::to_vec(&manifest).unwrap()).unwrap(),
            manifest
        );
        assert_eq!(
            validate_artifact_url(&manifest, &manifest.artifacts[0]).unwrap(),
            ReleaseRepository::Tunnet
        );
        assert_eq!(
            ReleaseRepository::Tunnet.workflow_identity("1.2.3"),
            "https://github.com/tunnetio/Tunnet/.github/workflows/release-binaries.yml@refs/tags/v1.2.3"
        );
        manifest.api_version = 0;
        assert!(parse_manifest(&serde_json::to_vec(&manifest).unwrap()).is_err());
        manifest.api_version = tunnet_common::local_api::API_VERSION + 1;
        manifest.artifacts[0].url = "https://example.com/core.zip".into();
        assert!(parse_manifest(&serde_json::to_vec(&manifest).unwrap()).is_err());
    }

    fn core_manifest(url: &str) -> CoreManifest {
        CoreManifest {
            schema_version: 1,
            version: "v1.3.0".into(),
            api_version: tunnet_common::local_api::API_VERSION,
            artifacts: vec![CoreArtifact {
                platform: "linux".into(),
                arch: "x86_64".into(),
                environment: Some("musl".into()),
                url: url.into(),
                sha256: "b".repeat(64),
            }],
        }
    }

    #[test]
    fn manifest_accepts_core_repository_releases() {
        let manifest = core_manifest(
            "https://github.com/tunnetio/core/releases/download/v1.3.0/tunnet-headless-1.3.0-x86_64-unknown-linux-musl.tar.gz",
        );
        assert_eq!(
            parse_manifest(&serde_json::to_vec(&manifest).unwrap()).unwrap(),
            manifest
        );
        let repository = validate_artifact_url(&manifest, &manifest.artifacts[0]).unwrap();
        assert_eq!(repository, ReleaseRepository::Core);
        assert_eq!(
            repository.workflow_identity("1.3.0"),
            "https://github.com/tunnetio/core/.github/workflows/release-binaries.yml@refs/tags/v1.3.0"
        );
        assert_eq!(
            repository.attestations_url("ab"),
            "https://api.github.com/repos/tunnetio/core/attestations/sha256:ab?predicate_type=provenance&per_page=100"
        );
    }

    #[test]
    fn manifest_rejects_other_repositories_and_mismatched_assets() {
        for url in [
            "https://github.com/tunnetio/Core/releases/download/v1.3.0/tunnet-headless-1.3.0-x86_64-unknown-linux-musl.tar.gz",
            "https://github.com/someone/core/releases/download/v1.3.0/tunnet-headless-1.3.0-x86_64-unknown-linux-musl.tar.gz",
            "https://github.com/tunnetio/core/releases/download/v1.2.9/tunnet-headless-1.3.0-x86_64-unknown-linux-musl.tar.gz",
            "https://github.com/tunnetio/core/releases/download/v1.3.0/tunnet-headless-1.3.0-x86_64-unknown-linux-gnu.tar.gz",
        ] {
            let manifest = core_manifest(url);
            assert!(
                parse_manifest(&serde_json::to_vec(&manifest).unwrap()).is_err(),
                "{url}"
            );
        }
    }

    const WAIT: Duration = Duration::from_secs(1);

    /// Serves one response: a piece of the body every 150 ms, then silence.
    async fn slow_server(pieces: usize, content_length: usize) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            let _ = stream.read(&mut request).await;
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {content_length}\r\n\r\n");
            let _ = stream.write_all(head.as_bytes()).await;
            for _ in 0..pieces {
                tokio::time::sleep(Duration::from_millis(150)).await;
                let _ = stream.write_all(b"x").await;
            }
            std::future::pending::<()>().await
        });
        url
    }

    /// The outcome of a request, or a panic if it never ends.
    async fn fetch(patience: Patience, url: &str) -> reqwest::Result<usize> {
        let request = client("test", patience).unwrap().get(url).send();
        let body = async { Ok(request.await?.bytes().await?.len()) };
        tokio::time::timeout(WAIT * 5, body)
            .await
            .expect("the request gives up")
    }

    #[tokio::test]
    async fn a_download_may_be_slow_but_not_stall() {
        let slow = slow_server(10, 10).await;
        assert_eq!(fetch(Patience::Progress(WAIT), &slow).await.unwrap(), 10);

        let stalled = slow_server(10, 11).await;
        let error = fetch(Patience::Progress(WAIT), &stalled).await.unwrap_err();
        assert!(error.is_timeout(), "{error:?}");
    }

    #[tokio::test]
    async fn a_small_request_has_to_end_in_time() {
        let slow = slow_server(10, 10).await;
        let error = fetch(Patience::Whole(WAIT), &slow).await.unwrap_err();
        assert!(error.is_timeout(), "{error:?}");
    }

    #[tokio::test]
    async fn a_server_that_never_answers_is_given_up() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        for patience in [Patience::Whole(WAIT), Patience::Progress(WAIT)] {
            let error = fetch(patience, &url).await.unwrap_err();
            assert!(error.is_timeout(), "{error:?}");
        }
    }
}
