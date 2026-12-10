//! X.509 for the control API's mutual TLS, from the cluster's existing CA key.
//!
//! The mesh CA signs its own JSON node certificates with an ed25519 key. The
//! same key also signs an X.509 CA certificate (`x509_ca` in
//! `cluster.json`), and with it:
//!
//! - **node certificates**: `CN=node:<name>`, for napd to call the control
//!   API. Control nodes also carry the name `control.catnap`, which clients
//!   check, so no other node can pose as the control plane.
//! - **user certificates**: `CN=user:<name>`, for people and CI. The CA can
//!   mark one as an administrator's, which bootstraps access control.
//!
//! Serials come from the same counter as node certificates, so one
//! revocation list covers both.

use std::sync::Arc;

use anyhow::{Context as _, Result, bail, ensure};
use catnet::mesh::identity::{CaKey, Cluster, hex};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ED25519, SanType, SerialNumber,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use x509_parser::extensions::GeneralName;

use crate::rebac::Obj;
use crate::state::Principal;

/// The name clients expect control nodes' certificates to carry.
pub const CONTROL_NAME: &str = "control.catnap";
const ADMIN_URI: &str = "catnap://role/admin";

fn ca_keypair(ca: &CaKey) -> Result<KeyPair> {
    // PKCS#8 v1 wrapping of a raw ed25519 seed (RFC 8410).
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(&ca.seed()?);
    Ok(KeyPair::from_pkcs8_der_and_sign_algo(
        &PrivatePkcs8KeyDer::from(der),
        &PKCS_ED25519,
    )?)
}

fn days(n: u64) -> time::Duration {
    time::Duration::days(i64::try_from(n).unwrap_or(36_500))
}

/// The CA's X.509 certificate, for `cluster.json`.
pub fn ca_cert_pem(ca: &CaKey, cluster: &Cluster) -> Result<String> {
    let key = ca_keypair(ca)?;
    ensure!(
        hex(key.public_key_raw()) == cluster.ca,
        "this CA key doesn't belong to this cluster.json"
    );
    let mut p = CertificateParams::new(Vec::<String>::new())?;
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut dn = DistinguishedName::new();
    dn.push(
        DnType::CommonName,
        format!("catnap CA {}", &cluster.ca[..16]),
    );
    p.distinguished_name = dn;
    let now = time::OffsetDateTime::now_utc();
    p.not_before = now - days(1);
    p.not_after = now + days(36_500);
    Ok(p.self_signed(&key)?.pem())
}

fn issuer<'a>(ca: &CaKey, cluster: &Cluster) -> Result<Issuer<'a, KeyPair>> {
    let pem = cluster
        .x509_ca
        .as_deref()
        .context("cluster.json has no X.509 CA; run `nap mesh x509 --ca DIR` once")?;
    let key = ca_keypair(ca)?;
    ensure!(
        hex(key.public_key_raw()) == cluster.ca,
        "this CA key doesn't belong to this cluster.json"
    );
    Ok(Issuer::from_ca_cert_pem(pem, key)?)
}

/// A freshly issued certificate and its key, both PEM.
pub struct Issued {
    pub cert_pem: String,
    pub key_pem: String,
}

/// What goes into a leaf certificate.
struct Leaf {
    cn: String,
    dns: Vec<String>,
    uris: Vec<String>,
    usages: Vec<ExtendedKeyUsagePurpose>,
}

fn issue(
    ca: &CaKey,
    cluster: &Cluster,
    leaf: Leaf,
    serial: u64,
    valid_days: u64,
) -> Result<Issued> {
    let Leaf {
        cn,
        dns,
        uris,
        usages,
    } = leaf;
    let issuer = issuer(ca, cluster)?;
    let key = KeyPair::generate_for(&PKCS_ED25519)?;
    let mut p = CertificateParams::new(dns)?;
    for uri in uris {
        p.subject_alt_names.push(SanType::URI(uri.try_into()?));
    }
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    p.distinguished_name = dn;
    p.extended_key_usages = usages;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.serial_number = Some(SerialNumber::from(serial));
    let now = time::OffsetDateTime::now_utc();
    p.not_before = now - time::Duration::minutes(5);
    p.not_after = now + days(valid_days);
    let cert = p.signed_by(&key, &issuer)?;
    Ok(Issued {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    })
}

/// A node's certificate: `CN=node:<name>`, and `control.catnap` on control nodes.
pub fn issue_node(
    ca: &CaKey,
    cluster: &Cluster,
    name: &str,
    slot: u8,
    serial: u64,
    valid_days: u64,
) -> Result<Issued> {
    catnap_types::validate_name(name).map_err(anyhow::Error::msg)?;
    let mut dns = vec![format!("{name}.node.catnap")];
    if cluster.is_control(slot) {
        dns.push(CONTROL_NAME.into());
    }
    issue(
        ca,
        cluster,
        Leaf {
            cn: format!("node:{name}"),
            dns,
            uris: vec![format!("catnap://node/{name}")],
            usages: vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ],
        },
        serial,
        valid_days,
    )
}

/// A user's certificate: `CN=user:<name>`, optionally an administrator's.
pub fn issue_user(
    ca: &CaKey,
    cluster: &Cluster,
    name: &str,
    admin: bool,
    serial: u64,
    valid_days: u64,
) -> Result<Issued> {
    catnap_types::validate_name(name).map_err(anyhow::Error::msg)?;
    let mut uris = vec![format!("catnap://user/{name}")];
    if admin {
        uris.push(ADMIN_URI.into());
    }
    issue(
        ca,
        cluster,
        Leaf {
            cn: format!("user:{name}"),
            dns: Vec::new(),
            uris,
            usages: vec![ExtendedKeyUsagePurpose::ClientAuth],
        },
        serial,
        valid_days,
    )
}

/// Who a verified client certificate belongs to, and its serial.
pub fn principal(cert: &CertificateDer<'_>) -> Result<(Principal, u64)> {
    let (_, x) =
        x509_parser::parse_x509_certificate(cert).context("parsing a client certificate")?;
    let cn = x
        .subject()
        .iter_common_name()
        .next()
        .and_then(|c| c.as_str().ok())
        .context("certificate without a common name")?;
    let subject = Obj::parse(cn)?;
    ensure!(
        subject.ty == "user" || subject.ty == "node",
        "certificate is for {cn}, not a user or node"
    );
    let mut uris = Vec::new();
    if let Ok(Some(san)) = x.subject_alternative_name() {
        for name in &san.value.general_names {
            if let GeneralName::URI(u) = name {
                uris.push(u.to_string());
            }
        }
    }
    ensure!(
        uris.contains(&format!("catnap://{}/{}", subject.ty, subject.id)),
        "certificate names don't agree"
    );
    let admin = subject.ty == "user" && uris.iter().any(|u| u == ADMIN_URI);
    let serial = u64::try_from(&x.serial).context("certificate serial out of range")?;
    Ok((
        Principal {
            subject,
            admin,
            system: false,
        },
        serial,
    ))
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

fn certs(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    use rustls::pki_types::pem::PemObject as _;
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    ensure!(!certs.is_empty(), "no certificate in PEM");
    Ok(certs)
}

fn key(pem: &str) -> Result<PrivateKeyDer<'static>> {
    use rustls::pki_types::pem::PemObject as _;
    Ok(PrivateKeyDer::from_pem_slice(pem.as_bytes())?)
}

fn roots(ca_pem: &str) -> Result<Arc<rustls::RootCertStore>> {
    let mut roots = rustls::RootCertStore::empty();
    for c in certs(ca_pem)? {
        roots.add(c)?;
    }
    Ok(Arc::new(roots))
}

/// TLS 1.3, server side: only clients with a certificate from the cluster CA.
pub fn server_config(ca_pem: &str, cert_pem: &str, key_pem: &str) -> Result<rustls::ServerConfig> {
    let provider = provider();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        roots(ca_pem)?,
        provider.clone(),
    )
    .build()?;
    Ok(rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs(cert_pem)?, key(key_pem)?)?)
}

/// TLS 1.3, client side: the server must be a control node of this cluster.
pub fn client_config(ca_pem: &str, cert_pem: &str, key_pem: &str) -> Result<rustls::ClientConfig> {
    Ok(rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots(ca_pem)?)
        .with_client_auth_cert(certs(cert_pem)?, key(key_pem)?)?)
}

/// The first certificate in a PEM bundle.
pub fn first_cert(pem: &str) -> Result<CertificateDer<'static>> {
    let mut all = certs(pem)?;
    if all.is_empty() {
        bail!("no certificate");
    }
    Ok(all.remove(0))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use catnet::mesh::identity::init_ca;

    pub(crate) fn new_cluster() -> (CaKey, Cluster) {
        let (ca, mut cluster) = init_ca("10.88.0.0/16", "10.89.0.0/24", 51820, 7946).unwrap();
        cluster.control = vec![1, 2, 3];
        cluster.x509_ca = Some(ca_cert_pem(&ca, &cluster).unwrap());
        (ca, cluster)
    }

    fn has_control_name(pem: &str) -> bool {
        let der = first_cert(pem).unwrap();
        let (_, x) = x509_parser::parse_x509_certificate(&der).unwrap();
        format!("{:?}", x.subject_alternative_name()).contains(CONTROL_NAME)
    }

    #[test]
    fn certificates_carry_identity() {
        let (ca, cluster) = new_cluster();
        let user = issue_user(&ca, &cluster, "alice", true, 7, 30).unwrap();
        let (p, serial) = principal(&first_cert(&user.cert_pem).unwrap()).unwrap();
        assert_eq!(p.subject.to_string(), "user:alice");
        assert!(p.admin);
        assert_eq!(serial, 7);
        let bob = issue_user(&ca, &cluster, "bob", false, 8, 30).unwrap();
        assert!(
            !principal(&first_cert(&bob.cert_pem).unwrap())
                .unwrap()
                .0
                .admin
        );
        let node = issue_node(&ca, &cluster, "n1", 1, 9, 30).unwrap();
        let (p, _) = principal(&first_cert(&node.cert_pem).unwrap()).unwrap();
        assert_eq!(p.subject.to_string(), "node:n1");
        assert!(!p.admin);
        // Only control slots get the control name.
        assert!(has_control_name(&node.cert_pem));
        let worker = issue_node(&ca, &cluster, "n9", 9, 10, 30).unwrap();
        assert!(!has_control_name(&worker.cert_pem));
        // A key from another cluster can't issue for this one.
        let (other, _) = init_ca("10.88.0.0/16", "10.89.0.0/24", 51820, 7946).unwrap();
        assert!(issue_user(&other, &cluster, "eve", true, 11, 30).is_err());
    }

    #[tokio::test]
    async fn mutual_tls_admits_only_this_cluster() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (ca, cluster) = new_cluster();
        let ca_pem = cluster.x509_ca.clone().unwrap();
        let server = issue_node(&ca, &cluster, "n1", 1, 1, 30).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(
            server_config(&ca_pem, &server.cert_pem, &server.key_pem).unwrap(),
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (s, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(s).await {
                        let cert = tls.get_ref().1.peer_certificates().unwrap()[0].clone();
                        let (p, _) = principal(&cert).unwrap();
                        let _ = tls.write_all(format!("{}\n", p.subject).as_bytes()).await;
                        let _ = tls.shutdown().await;
                    }
                });
            }
        });
        let talk = |cfg: rustls::ClientConfig, name: &'static str| async move {
            let s = tokio::net::TcpStream::connect(addr).await.unwrap();
            let conn = tokio_rustls::TlsConnector::from(Arc::new(cfg));
            let mut tls = conn
                .connect(rustls::pki_types::ServerName::try_from(name).unwrap(), s)
                .await
                .map_err(|e| e.to_string())?;
            let mut out = String::new();
            tls.read_to_string(&mut out)
                .await
                .map_err(|e| e.to_string())?;
            Ok::<_, String>(out)
        };
        let alice = issue_user(&ca, &cluster, "alice", false, 2, 30).unwrap();
        let cfg = client_config(&ca_pem, &alice.cert_pem, &alice.key_pem).unwrap();
        assert_eq!(
            talk(cfg.clone(), CONTROL_NAME).await.unwrap(),
            "user:alice\n"
        );

        // A user certificate from another cluster gets nothing.
        let (ca2, cluster2) = new_cluster();
        let eve = issue_user(&ca2, &cluster2, "eve", true, 3, 30).unwrap();
        let cfg = client_config(&ca_pem, &eve.cert_pem, &eve.key_pem).unwrap();
        assert!(talk(cfg, CONTROL_NAME).await.unwrap_or_default().is_empty());

        // A worker node can't pose as the control plane: its certificate
        // doesn't carry control.catnap.
        let worker = issue_node(&ca, &cluster, "n9", 9, 4, 30).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(
            server_config(&ca_pem, &worker.cert_pem, &worker.key_pem).unwrap(),
        ));
        let fake = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fake_addr = fake.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, _) = fake.accept().await.unwrap();
            let _ = acceptor.accept(s).await;
        });
        let s = tokio::net::TcpStream::connect(fake_addr).await.unwrap();
        let cfg = client_config(&ca_pem, &alice.cert_pem, &alice.key_pem).unwrap();
        let conn = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let err = conn
            .connect(
                rustls::pki_types::ServerName::try_from(CONTROL_NAME).unwrap(),
                s,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("certificate"), "{err}");
    }
}
