use std::io::Write as _;
use std::path::Path;

use openidconnect::reqwest;
use tokio::sync::OnceCell;

pub(crate) struct Certificates {
    pub(crate) root: Vec<u8>,
    root_key: Vec<u8>,
    localhost_keystore: Vec<u8>,
}

static CERTIFICATES: OnceCell<Certificates> = OnceCell::const_new();

fn directory() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(".mock-oauth-tls-")
        .tempdir_in(env!("CARGO_MANIFEST_DIR"))
        .expect("TLS directory")
}

pub(crate) async fn certificates() -> &'static Certificates {
    CERTIFICATES
        .get_or_init(|| async {
            let directory = directory();
            openssl(
                directory.path(),
                &[
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=Connetto fixture root",
                    "-keyout",
                    "root.key",
                    "-out",
                    "root.pem",
                    "-addext",
                    "basicConstraints=critical,CA:TRUE",
                    "-addext",
                    "keyUsage=critical,keyCertSign,cRLSign",
                ],
            )
            .await;
            let localhost_keystore = issue_keystore(directory.path(), "localhost").await;
            Certificates {
                root: tokio::fs::read(directory.path().join("root.pem"))
                    .await
                    .expect("TLS root"),
                root_key: tokio::fs::read(directory.path().join("root.key"))
                    .await
                    .expect("TLS root key"),
                localhost_keystore,
            }
        })
        .await
}

pub(crate) async fn keystore(host: &str) -> Vec<u8> {
    let certificates = certificates().await;
    if host == "localhost" {
        return certificates.localhost_keystore.clone();
    }
    let directory = issuing_directory(certificates).await;
    issue_keystore(directory.path(), host).await
}

/// A TLS front on a loopback port for the plain server at `upstream`,
/// certified for the loopback under the fixture root, with that root in PEM.
///
/// # Panics
///
/// Panics when the certificate cannot be issued or the front cannot listen.
pub async fn loopback_tls_front(upstream: &str) -> (crate::relay::Relay, Vec<u8>) {
    let certificates = certificates().await;
    let directory = issuing_directory(certificates).await;
    issue_certificate(directory.path(), "127.0.0.1").await;
    let front = crate::relay::Relay::start_tls(
        "127.0.0.1:0",
        upstream,
        &directory.path().join("server.pem"),
        &directory.path().join("server.key"),
    )
    .await
    .expect("the loopback TLS front");
    (front, certificates.root.clone())
}

/// A scratch directory holding the fixture root and its key.
async fn issuing_directory(certificates: &Certificates) -> tempfile::TempDir {
    let directory = directory();
    tokio::fs::write(directory.path().join("root.pem"), &certificates.root)
        .await
        .expect("TLS root");
    tokio::fs::write(directory.path().join("root.key"), &certificates.root_key)
        .await
        .expect("TLS root key");
    directory
}

/// Issue a PKCS #12 keystore for `host` under the root in `directory`.
async fn issue_keystore(directory: &Path, host: &str) -> Vec<u8> {
    issue_certificate(directory, host).await;
    openssl(
        directory,
        &[
            "pkcs12",
            "-export",
            "-inkey",
            "server.key",
            "-in",
            "server.pem",
            "-certfile",
            "root.pem",
            "-passout",
            "pass:",
            "-out",
            "server.p12",
        ],
    )
    .await;
    tokio::fs::read(directory.join("server.p12"))
        .await
        .expect("TLS keystore")
}

/// Issue `server.pem` and `server.key` for `host` under the root in `directory`.
async fn issue_certificate(directory: &Path, host: &str) {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let alternative = if host.parse::<std::net::IpAddr>().is_ok() {
        format!("IP:{host}")
    } else {
        assert!(
            !host.is_empty()
                && host
                    .bytes()
                    .all(|character| character.is_ascii_alphanumeric()
                        || matches!(character, b'.' | b'-')),
            "invalid TLS hostname"
        );
        format!("DNS:{host}")
    };
    openssl(
        directory,
        &[
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=Connetto fixture provider",
            "-keyout",
            "server.key",
            "-out",
            "server.csr",
        ],
    )
    .await;
    tokio::fs::write(directory.join("server.ext"), format!(
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1,{alternative}\n"))
        .await.expect("TLS extensions");
    openssl(
        directory,
        &[
            "x509",
            "-req",
            "-in",
            "server.csr",
            "-CA",
            "root.pem",
            "-CAkey",
            "root.key",
            "-CAcreateserial",
            "-out",
            "server.pem",
            "-days",
            "1",
            "-extfile",
            "server.ext",
        ],
    )
    .await;
}

async fn openssl(directory: &Path, arguments: &[&str]) {
    let mut command = tokio::process::Command::new("openssl");
    command
        .args(arguments)
        .current_dir(directory)
        .kill_on_drop(true);
    let output = tokio::time::timeout(crate::STARTUP_TIMEOUT, command.output())
        .await
        .expect("TLS command deadline")
        .expect("openssl");
    assert!(
        output.status.success(),
        "TLS command failed {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

pub(crate) fn external_root() -> Option<Vec<u8>> {
    std::env::var_os("CONNETTO_IDENTITY_PROVIDER_ROOT_CERTIFICATE")
        .map(|path| std::fs::read(path).expect("identity provider root certificate"))
}

pub(crate) fn root_file(root: Option<&[u8]>) -> Option<tempfile::NamedTempFile> {
    root.map(|root| {
        let mut file = tempfile::Builder::new()
            .prefix(".mock-oauth-root-")
            .tempfile_in(env!("CARGO_MANIFEST_DIR"))
            .expect("TLS root file");
        file.write_all(root).expect("TLS root file");
        file
    })
}

pub(crate) fn http_client(root: Option<&[u8]>) -> reqwest::Client {
    let mut builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
    if let Some(root) = root {
        let certificate = reqwest::Certificate::from_pem(root)
            .or_else(|_| reqwest::Certificate::from_der(root))
            .expect("identity provider root certificate");
        builder = builder.add_root_certificate(certificate);
    }
    builder.build().expect("identity provider HTTP client")
}

/// An HTTP client trusting the running fixture provider's root.
///
/// # Panics
///
/// Panics when a configured root cannot be read or the client cannot be built.
#[must_use]
pub fn mock_oauth_http_client() -> reqwest::Client {
    let external = external_root();
    http_client(external.as_deref().or_else(|| {
        CERTIFICATES
            .get()
            .map(|certificates| certificates.root.as_slice())
    }))
}
