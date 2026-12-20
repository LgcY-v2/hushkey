//! A certificate authority that lives in memory for one command and can only
//! vouch for the hosts of that command's keys.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose,
    GeneralSubtree, KeyPair, KeyUsagePurpose, NameConstraints, date_time_ymd,
};
use rustls::ServerConfig;
use rustls::pki_types::PrivateKeyDer;

use crate::vault::Fail;

pub struct SessionCa {
    issuer: CertifiedIssuer<'static, KeyPair>,
    configs: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

/// The Mozilla roots as PEM, for tools whose setting replaces their own list.
static MOZILLA: LazyLock<String> = LazyLock::new(|| {
    let mut text = String::new();
    for cert in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        text.push_str("-----BEGIN CERTIFICATE-----\n");
        for line in B64.encode(cert).as_bytes().chunks(64) {
            text.push_str(std::str::from_utf8(line).expect("base64 is text"));
            text.push('\n');
        }
        text.push_str("-----END CERTIFICATE-----\n");
    }
    text
});

impl SessionCa {
    pub fn new<'a>(hosts: impl Iterator<Item = &'a str>) -> Result<Self, Fail> {
        let mut params = CertificateParams::new(Vec::new())?;
        params
            .distinguished_name
            .push(DnType::CommonName, "Hushkey (this command only)");
        params.is_ca = rcgen::IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.name_constraints = Some(NameConstraints {
            permitted_subtrees: hosts
                .map(|h| GeneralSubtree::DnsName(without_port(h).to_owned()))
                .collect(),
            excluded_subtrees: Vec::new(),
        });
        dates(&mut params);
        let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate()?)?;
        Ok(Self {
            issuer,
            configs: Mutex::default(),
        })
    }

    pub fn pem(&self) -> String {
        self.issuer.pem()
    }

    pub fn bundle(&self) -> String {
        format!("{}{}", self.pem(), *MOZILLA)
    }

    pub fn server(&self, host: &str) -> Result<Arc<ServerConfig>, Fail> {
        let mut configs = self.configs.lock().expect("no panic while held");
        if let Some(config) = configs.get(host) {
            return Ok(config.clone());
        }
        let mut params = CertificateParams::new(vec![without_port(host).to_owned()])?;
        params
            .distinguished_name
            .push(DnType::CommonName, without_port(host));
        params.use_authority_key_identifier_extension = true;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        dates(&mut params);
        let key = KeyPair::generate()?;
        let cert = params.signed_by(&key, &self.issuer)?;
        let mut config = ServerConfig::builder_with_provider(tls_provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let config = Arc::new(config);
        configs.insert(host.to_owned(), config.clone());
        Ok(config)
    }
}

pub fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: LazyLock<Arc<rustls::crypto::CryptoProvider>> =
        LazyLock::new(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    PROVIDER.clone()
}

fn dates(params: &mut CertificateParams) {
    // Fixed dates are enough here: the private key never outlives the command.
    params.not_before = date_time_ymd(2026, 1, 1);
    params.not_after = date_time_ymd(2027, 12, 31);
}

pub fn without_port(host: &str) -> &str {
    host.rsplit_once(':').map_or(host, |(name, _)| name)
}
