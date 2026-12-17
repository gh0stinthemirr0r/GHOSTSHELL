use crate::error::WrappedError;
use napi::bindgen_prelude::Uint8Array;
use napi_derive::napi;
use russh::keys::{HashAlg, PublicKeyBase64};

#[napi]
#[derive(Clone, Copy)]
pub enum HashAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl From<HashAlgorithm> for Option<HashAlg> {
    fn from(value: HashAlgorithm) -> Self {
        match value {
            HashAlgorithm::Sha1 => None,
            HashAlgorithm::Sha256 => Some(HashAlg::Sha256),
            HashAlgorithm::Sha512 => Some(HashAlg::Sha512),
        }
    }
}

#[napi]
#[derive(Clone)]
pub struct SshPublicKey {
    inner: russh::keys::PublicKey,
    pub(crate) certificate: Option<russh::keys::Certificate>,
}

#[napi]
impl SshPublicKey {
    #[napi]
    pub fn certificate_signature(&self) -> Option<String> {
        self.certificate.as_ref().map(|cert| cert.signature().algorithm().to_string())
    }

    #[napi]
    pub fn certificate_principals(&self) -> Option<Vec<String>> {
        self.certificate.as_ref().map(|cert| cert.valid_principals().to_vec())
    }

    #[napi]
    pub fn certificate_expiry(&self) -> Option<String> {
        self.certificate.as_ref().map(|cert| cert.valid_before().to_string())
    }

    #[napi]
    pub fn host_certificate(&self) -> napi::Result<Option<String>> {
        self.certificate
            .as_ref()
            .map(|cert| cert.to_openssh())
            .transpose()
            .map_err(|e| napi::Error::from_reason(e.to_string()))
    }

    #[napi]
    pub fn validate_host_certificate(
        &self,
        principal: String,
        trusted_cas: Vec<String>,
        revoked: Vec<String>,
    ) -> bool {
        use russh::keys::ssh_key::{certificate::CertType, Fingerprint};
        let Some(cert) = self.certificate.as_ref() else {
            return false;
        };
        let roots: Vec<Fingerprint> = trusted_cas.iter().filter_map(|x| x.parse().ok()).collect();
        let issuer = cert
            .signature_key()
            .fingerprint(HashAlg::Sha256)
            .to_string();
        let subject = self.fingerprint();
        let serial = format!("{}#{}", issuer, cert.serial());
        cert.cert_type() == CertType::Host
            && !principal.is_empty()
            && cert.critical_options().is_empty()
            && cert
                .valid_principals()
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&principal))
            && !revoked
                .iter()
                .any(|r| r == &issuer || r == &subject || r == &serial)
            && cert.validate(&roots).is_ok()
    }
    #[napi]
    pub fn algorithm(&self) -> String {
        self.inner.algorithm().to_string()
    }

    #[napi]
    pub fn fingerprint(&self) -> String {
        format!("{}", self.inner.fingerprint(HashAlg::Sha256))
    }

    #[napi]
    pub fn base64(&self) -> String {
        self.inner.public_key_base64()
    }

    #[napi]
    pub fn bytes(&self) -> Uint8Array {
        self.inner.public_key_bytes().into()
    }
}

impl From<russh::keys::PublicKey> for SshPublicKey {
    fn from(inner: russh::keys::PublicKey) -> Self {
        SshPublicKey {
            inner,
            certificate: None,
        }
    }
}

#[napi]
#[derive(Clone)]
pub struct SshKeyPair {
    pub(crate) inner: russh::keys::PrivateKey,
}

#[napi]
impl SshKeyPair {
    #[napi]
    pub fn public_key(&self) -> SshPublicKey {
        self.inner.public_key().clone().into()
    }
}

#[napi]
pub fn parse_key(data: String, password: Option<String>) -> napi::Result<SshKeyPair> {
    russh::keys::decode_secret_key(&data, password.as_deref())
        .map_err(|e| WrappedError::from(russh::Error::from(e)).into())
        .map(|key| SshKeyPair { inner: key })
}

#[napi]
pub fn is_pageant_running() -> bool {
    #[cfg(windows)]
    return pageant::wmmessage::is_pageant_running();

    #[cfg(unix)]
    false
}

/// Parse a public key from OpenSSH format string (e.g., "ssh-ed25519 AAAA... comment")
#[napi]
pub fn parse_public_key(data: String) -> napi::Result<SshPublicKey> {
    if let Ok(cert) = russh::keys::Certificate::from_openssh(&data) {
        return Ok(SshPublicKey {
            inner: russh::keys::PublicKey::new(cert.public_key().clone(), ""),
            certificate: Some(cert),
        });
    }
    russh::keys::PublicKey::from_openssh(&data)
        .map_err(|e| WrappedError::from(russh::Error::from(e)).into())
        .map(SshPublicKey::from)
}

impl SshPublicKey {
    pub fn inner(&self) -> &russh::keys::PublicKey {
        &self.inner
    }
    pub fn for_server(key: &russh::keys::PublicKeyOrCertificate) -> Self {
        Self {
            inner: key.public_key(),
            certificate: key.certificate().cloned(),
        }
    }
}
