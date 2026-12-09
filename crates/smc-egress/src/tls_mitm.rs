use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use smc_core::{Result, SmcError};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{BufReader, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const MAX_LEAF_CACHE: usize = 256;

#[derive(Debug, Clone)]
pub struct CaInfo {
    pub cert_path: Option<PathBuf>,
    pub exists: bool,
    pub cached_leaves: usize,
    pub pem_len: usize,
}

/// Local opt-in ECDSA P-256 Root CA for HTTPS CONNECT phantom-token swapping
/// and bidirectional secret leak redaction.
pub struct LocalMitmCa {
    ca_cert_pem: String,
    ca_cert_der: Vec<u8>,
    ca_cert_path: Option<PathBuf>,
    ca_cert: Certificate,
    ca_key: KeyPair,
    leaf_cache: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

impl LocalMitmCa {
    /// Load an existing Root CA from `dir/ca-cert.pem` + `dir/ca-key.pem`,
    /// or generate a fresh ECDSA P-256 CA with atomic `0700`/`0600` Unix permissions.
    pub fn load_or_create(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir)?;
        set_dir_0700(dir);
        let cert_path = dir.join("ca-cert.pem");
        let key_path = dir.join("ca-key.pem");

        if cert_path.exists() && key_path.exists() {
            return Self::load_existing(&cert_path, &key_path);
        }

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "ShellMind Cage Local Root CA");
        dn.push(DnType::OrganizationName, "ShellMind Cage");
        params.distinguished_name = dn;

        let ca_key =
            KeyPair::generate().map_err(|e| SmcError::Runtime(format!("CA keygen failed: {e}")))?;
        let ca_cert = params
            .self_signed(&ca_key)
            .map_err(|e| SmcError::Runtime(format!("CA self-sign failed: {e}")))?;

        let cert_pem = ca_cert.pem();
        let cert_der = ca_cert.der().to_vec();
        let key_pem = ca_key.serialize_pem();

        // Write private key atomically with 0600 permissions from creation (zero 0644 window).
        // If another concurrent process created it first, reload the winner cleanly.
        match write_secret_file_create_new(&key_path, key_pem.as_bytes()) {
            Ok(()) => {
                fs::write(&cert_path, &cert_pem)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if cert_path.exists() {
                    return Self::load_existing(&cert_path, &key_path);
                }
                fs::write(&cert_path, &cert_pem)?;
            }
            Err(e) => return Err(SmcError::Io(e)),
        }

        Ok(Self {
            ca_cert_pem: cert_pem,
            ca_cert_der: cert_der,
            ca_cert_path: Some(cert_path),
            ca_cert,
            ca_key,
            leaf_cache: Mutex::new(HashMap::new()),
        })
    }

    fn load_existing(cert_path: &Path, key_path: &Path) -> Result<Self> {
        let cert_pem = fs::read_to_string(cert_path)?;
        let key_pem = fs::read_to_string(key_path)?;
        let ca_key = KeyPair::from_pem(&key_pem)
            .map_err(|e| SmcError::Runtime(format!("invalid CA key PEM: {e}")))?;
        let params = CertificateParams::from_ca_cert_pem(&cert_pem)
            .map_err(|e| SmcError::Runtime(format!("invalid CA cert PEM: {e}")))?;
        let ca_cert = params
            .self_signed(&ca_key)
            .map_err(|e| SmcError::Runtime(format!("CA rebuild failed: {e}")))?;
        // Preserve the EXACT DER bytes of the on-disk ca-cert.pem so TLS chains never
        // advertise a re-signed CA cert whose serial/timestamps differ from ca-cert.pem!
        let mut reader = BufReader::new(cert_pem.as_bytes());
        let ca_cert_der = rustls_pemfile::certs(&mut reader)
            .next()
            .transpose()
            .map_err(|e| SmcError::Runtime(format!("invalid CA cert DER in PEM: {e}")))?
            .ok_or_else(|| SmcError::Runtime("no certificate found in ca-cert.pem".into()))?
            .to_vec();

        Ok(Self {
            ca_cert_pem: cert_pem,
            ca_cert_der,
            ca_cert_path: Some(cert_path.to_path_buf()),
            ca_cert,
            ca_key,
            leaf_cache: Mutex::new(HashMap::new()),
        })
    }

    #[must_use]
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    #[must_use]
    pub fn ca_cert_der(&self) -> &[u8] {
        &self.ca_cert_der
    }

    #[must_use]
    pub fn ca_cert_path(&self) -> Option<&Path> {
        self.ca_cert_path.as_deref()
    }

    #[must_use]
    pub fn cert_info(&self) -> CaInfo {
        let cached_leaves = self.leaf_cache.lock().map(|c| c.len()).unwrap_or(0);
        let exists = self
            .ca_cert_path
            .as_ref()
            .map(|p| p.exists())
            .unwrap_or(false);
        CaInfo {
            cert_path: self.ca_cert_path.clone(),
            exists,
            cached_leaves,
            pem_len: self.ca_cert_pem.len(),
        }
    }

    /// Force-rotate the local ECDSA P-256 Root CA in `dir`, replacing `ca-cert.pem` and `ca-key.pem`.
    pub fn rotate_in_dir(dir: &Path) -> Result<Self> {
        let _ = fs::remove_file(dir.join("ca-cert.pem"));
        let _ = fs::remove_file(dir.join("ca-key.pem"));
        Self::load_or_create(dir)
    }

    /// Build or fetch a cached `rustls::ServerConfig` for `host` with ALPN pinned to `http/1.1`
    /// and proper IP-vs-DNS SAN selection.
    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>> {
        let key_name = host.trim().to_ascii_lowercase();
        if let Ok(cache) = self.leaf_cache.lock() {
            if let Some(cfg) = cache.get(&key_name) {
                return Ok(Arc::clone(cfg));
            }
        }

        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, &key_name);
        params.distinguished_name = dn;

        if let Ok(ip) = key_name.parse::<IpAddr>() {
            params.subject_alt_names = vec![SanType::IpAddress(ip)];
        } else {
            let ia5 = key_name
                .clone()
                .try_into()
                .map_err(|e| SmcError::Runtime(format!("invalid DNS SAN '{key_name}': {e}")))?;
            params.subject_alt_names = vec![SanType::DnsName(ia5)];
        }

        let leaf_key = KeyPair::generate()
            .map_err(|e| SmcError::Runtime(format!("leaf keygen failed: {e}")))?;
        let leaf_cert = params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .map_err(|e| SmcError::Runtime(format!("leaf sign failed: {e}")))?;

        // Send only the leaf + exact on-disk CA DER (matches ca-cert.pem byte-for-byte)
        let cert_chain = vec![
            CertificateDer::from(leaf_cert.der().to_vec()),
            CertificateDer::from(self.ca_cert_der.clone()),
        ];

        let key_pem = leaf_key.serialize_pem();
        let priv_key: PrivateKeyDer<'static> =
            rustls_pemfile::private_key(&mut BufReader::new(key_pem.as_bytes()))
                .map_err(|e| SmcError::Runtime(format!("leaf PEM parse failed: {e}")))?
                .ok_or_else(|| SmcError::Runtime("no private key in leaf PEM".into()))?;

        let signing_key = rustls::crypto::ring::sign::any_supported_type(&priv_key)
            .map_err(|e| SmcError::Runtime(format!("ring signing key failed: {e}")))?;
        let certified = Arc::new(CertifiedKey::new(cert_chain, signing_key));

        let mut server_cfg = ServerConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| SmcError::Runtime(format!("rustls protocol config failed: {e}")))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertResolver(certified)));

        // Pin ALPN to http/1.1 so clients never negotiate binary h2 frames against our HTTP/1.1 parser
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let arc_cfg = Arc::new(server_cfg);

        if let Ok(mut cache) = self.leaf_cache.lock() {
            if cache.len() >= MAX_LEAF_CACHE {
                cache.clear();
            }
            cache.insert(key_name, Arc::clone(&arc_cfg));
        }
        Ok(arc_cfg)
    }

    /// Build an upstream `rustls::ClientConfig` validating against OS native roots
    /// (plus any optional extra test CA PEM) with ALPN pinned to `http/1.1`.
    pub fn upstream_client_config(extra_ca_pem: Option<&str>) -> Result<Arc<ClientConfig>> {
        let mut roots = RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = roots.add(cert);
        }
        if let Some(pem) = extra_ca_pem {
            let mut reader = BufReader::new(pem.as_bytes());
            for cert in rustls_pemfile::certs(&mut reader).flatten() {
                let _ = roots.add(cert);
            }
        }

        let mut cfg = ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| SmcError::Runtime(format!("rustls client protocol config failed: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();

        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(cfg))
    }

    pub fn parse_server_name(host: &str) -> Result<ServerName<'static>> {
        ServerName::try_from(host.to_string())
            .map_err(|e| SmcError::Runtime(format!("invalid TLS server name '{host}': {e}")))
    }
}

#[allow(deprecated)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

#[derive(Debug)]
struct SingleCertResolver(Arc<CertifiedKey>);

impl rustls::server::ResolvesServerCert for SingleCertResolver {
    fn resolve(&self, _client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

fn write_secret_file_create_new(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(unix)]
fn set_dir_0700(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn set_dir_0700(_path: &Path) {}
