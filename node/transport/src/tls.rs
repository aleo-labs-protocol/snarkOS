// Copyright (c) 2019-2026 Provable Inc.
// This file is part of the snarkOS library.

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at:

// http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! TLS 1.3 for a connection, and the exported value that its hellos are signed over.
//!
//! Both ends offer and accept one key exchange group, X25519MLKEM768, and the cipher suites with
//! 256-bit keys: `TLS13_AES_256_GCM_SHA384` and `TLS13_CHACHA20_POLY1305_SHA256`. The acceptor
//! signs the handshake with a throwaway ML-DSA-65 key, which is made with its configurations
//! (see [`TlsConfigs::generate`]) and sent as a raw public key (RFC 7250). The dialer accepts that
//! scheme only, with any key: the key identifies nobody.

use crate::SetupError;

use aws_lc_rs::signature::{ML_DSA_65_SIGNING, PqdsaKeyPair};
use rustls::{
    ClientConfig,
    ConnectionCommon,
    DigitallySignedStruct,
    ServerConfig,
    SignatureScheme,
    client::{
        Resumption,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{
        CryptoProvider,
        WebPkiSupportedAlgorithms,
        aws_lc_rs::{
            cipher_suite::{TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256},
            default_provider,
            kx_group::X25519MLKEM768,
        },
        verify_tls13_signature_with_raw_key,
    },
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime},
    server::{AlwaysResolvesServerRawPublicKeys, NoServerSessionStorage},
    sign::CertifiedKey,
    version::TLS13,
};
use std::{fmt::Display, sync::Arc};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{TlsAcceptor, TlsConnector, client, server};

/// The ALPN protocol of a link connection.
pub(crate) const ALPN: &[u8] = b"snarkos-link/1";
/// The TLS exporter label of the value a hello is signed over. RFC 5705 lets a label that begins
/// with `EXPERIMENTAL` be used without registration.
pub(crate) const EXPORTER_LABEL: &[u8] = b"EXPERIMENTAL snarkos-link hello";
/// The length of that value.
pub(crate) const EXPORTER_BYTES: usize = 32;

/// The name the dialer passes to rustls. It is not sent (SNI is off) and names nobody.
const SERVER_NAME: &str = "snarkos-link.invalid";

/// The signature scheme of the key that an acceptor signs the handshake with.
const KEY_SCHEME: SignatureScheme = SignatureScheme::ML_DSA_65;

/// The TLS client and server configurations of one process. Cheap to clone.
#[derive(Clone)]
pub(crate) struct TlsConfigs {
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
}

impl TlsConfigs {
    /// Generates a throwaway ML-DSA-65 key and builds both configurations. Each call makes a key
    /// of its own: the connections that are set up with these configurations share it.
    pub fn generate() -> Result<Self, SetupError> {
        Self::build(ALPN)
    }

    /// As `generate`, with another ALPN protocol.
    #[cfg(test)]
    pub(crate) fn generate_with_alpn(alpn: &[u8]) -> Result<Self, SetupError> {
        Self::build(alpn)
    }

    /// As `generate`, with resumption left on at the named ends, as rustls has it by default.
    #[cfg(test)]
    pub(crate) fn generate_with_resumption(client: bool, server: bool) -> Result<Self, SetupError> {
        let mut configs = Self::generate()?;
        if client {
            let mut config = (*configs.client).clone();
            config.resumption = Resumption::default();
            configs.client = Arc::new(config);
        }
        if server {
            let mut config = (*configs.server).clone();
            config.send_tls13_tickets = 2;
            config.session_storage = rustls::server::ServerSessionMemoryCache::new(256);
            configs.server = Arc::new(config);
        }
        Ok(configs)
    }

    fn build(alpn: &[u8]) -> Result<Self, SetupError> {
        let provider = Arc::new(provider()?);
        Ok(Self { client: client_config(provider.clone(), alpn)?, server: server_config(provider, alpn)? })
    }
}

/// The provider of both configurations: the one of aws-lc-rs, with the one key exchange group,
/// the cipher suites with 256-bit keys, and the verification of the one signature scheme. The
/// lists are set here, so they do not depend on the features that the build gives rustls. A
/// default snarkOS build compiles two rustls providers, so the provider is named.
fn provider() -> Result<CryptoProvider, SetupError> {
    let base = default_provider();
    // The entry of the scheme in the provider's table is the whole table.
    let mapping = base.signature_verification_algorithms.mapping;
    let at = mapping
        .iter()
        .position(|(scheme, _)| *scheme == KEY_SCHEME)
        .ok_or_else(|| SetupError::Tls(format!("the provider does not verify {KEY_SCHEME:?}")))?;
    let mapping = &mapping[at..=at];
    Ok(CryptoProvider {
        cipher_suites: vec![TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256],
        kx_groups: vec![X25519MLKEM768],
        signature_verification_algorithms: WebPkiSupportedAlgorithms { all: mapping[0].1, mapping },
        ..base
    })
}

/// A fresh ML-DSA-65 key, with its SubjectPublicKeyInfo in the place of a certificate (RFC 7250).
fn throwaway_key(provider: &CryptoProvider) -> Result<Arc<CertifiedKey>, SetupError> {
    let cannot_generate = |_| SetupError::Tls("cannot generate a key".into());
    let pkcs8 =
        PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).and_then(|pair| pair.to_pkcs8v1()).map_err(cannot_generate)?;
    let pkcs8 = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec()));
    let key = provider.key_provider.load_private_key(pkcs8).map_err(tls_error)?;
    let spki = key.public_key().ok_or_else(|| SetupError::Tls("the key has no public key".into()))?;
    Ok(Arc::new(CertifiedKey::new(vec![CertificateDer::from(spki.to_vec())], key)))
}

fn server_config(provider: Arc<CryptoProvider>, alpn: &[u8]) -> Result<Arc<ServerConfig>, SetupError> {
    let key = throwaway_key(&provider)?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(tls_error)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(key)));
    // No resumption: every connection has its own exporter value.
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(config))
}

fn client_config(provider: Arc<CryptoProvider>, alpn: &[u8]) -> Result<Arc<ClientConfig>, SetupError> {
    let verifier = Arc::new(AnyRawKey { algorithms: provider.signature_verification_algorithms });
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(tls_error)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.resumption = Resumption::disabled();
    config.enable_sni = false;
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(config))
}

/// Accepts any raw ML-DSA-65 public key and checks that the peer holds its private half. The key
/// authenticates nobody; the hello does.
#[derive(Debug)]
struct AnyRawKey {
    /// The verification of `KEY_SCHEME`, and of no other scheme.
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for AnyRawKey {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is off".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &self.algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// Runs the TLS handshake as the dialer.
pub(crate) async fn connect<S>(configs: &TlsConfigs, io: S) -> Result<client::TlsStream<S>, SetupError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let name = ServerName::try_from(SERVER_NAME).map_err(tls_error)?;
    let stream = TlsConnector::from(configs.client.clone()).connect(name, io).await?;
    check_alpn(stream.get_ref().1.alpn_protocol())?;
    Ok(stream)
}

/// Runs the TLS handshake as the acceptor.
pub(crate) async fn accept<S>(configs: &TlsConfigs, io: S) -> Result<server::TlsStream<S>, SetupError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let stream = TlsAcceptor::from(configs.server.clone()).accept(io).await?;
    check_alpn(stream.get_ref().1.alpn_protocol())?;
    Ok(stream)
}

/// The exporter value of an established connection.
pub(crate) fn exporter(conn: &ConnectionCommon<impl Sized>) -> Result<[u8; EXPORTER_BYTES], SetupError> {
    conn.export_keying_material([0u8; EXPORTER_BYTES], EXPORTER_LABEL, None).map_err(tls_error)
}

fn check_alpn(negotiated: Option<&[u8]>) -> Result<(), SetupError> {
    if negotiated == Some(ALPN) { Ok(()) } else { Err(SetupError::Alpn) }
}

fn tls_error(error: impl Display) -> SetupError {
    SetupError::Tls(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_helpers::assert_data_flows_both_ways;

    use aws_lc_rs::{rand::SystemRandom, signature::Ed25519KeyPair};
    use rustls::{
        CipherSuite,
        NamedGroup,
        SignatureAlgorithm,
        crypto::aws_lc_rs::{cipher_suite::TLS13_AES_128_GCM_SHA256, kx_group::X25519, sign::any_eddsa_type},
        sign::{Signer, SigningKey},
    };
    use std::{io, sync::OnceLock};
    use tokio::io::DuplexStream;

    async fn pair(cfg: &TlsConfigs) -> (client::TlsStream<DuplexStream>, server::TlsStream<DuplexStream>) {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (c, s) = tokio::join!(connect(cfg, a), accept(cfg, b));
        (c.unwrap(), s.unwrap())
    }

    #[tokio::test]
    async fn both_ends_export_the_same_value() {
        let cfg = TlsConfigs::generate().unwrap();
        let (c, s) = pair(&cfg).await;
        assert_eq!(exporter(c.get_ref().1).unwrap(), exporter(s.get_ref().1).unwrap());
    }

    #[tokio::test]
    async fn two_connections_export_different_values() {
        let cfg = TlsConfigs::generate().unwrap();
        let (c1, _s1) = pair(&cfg).await;
        let (c2, _s2) = pair(&cfg).await;
        assert_ne!(exporter(c1.get_ref().1).unwrap(), exporter(c2.get_ref().1).unwrap());
    }

    #[tokio::test]
    async fn connection_is_tls13_full_handshake_with_alpn() {
        let cfg = TlsConfigs::generate().unwrap();
        let (c, s) = pair(&cfg).await;
        assert_eq!(c.get_ref().1.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
        assert_eq!(c.get_ref().1.handshake_kind(), Some(rustls::HandshakeKind::Full));
        assert_eq!(s.get_ref().1.alpn_protocol(), Some(ALPN));
    }

    /// The kind of the second handshake between the two ends of `cfg`. The first connection carries
    /// data both ways, so its client has read any ticket the server sent.
    async fn second_handshake(cfg: &TlsConfigs) -> Option<rustls::HandshakeKind> {
        let (mut c, mut s) = pair(cfg).await;
        assert_data_flows_both_ways(&mut c, &mut s).await;
        drop((c, s));
        pair(cfg).await.0.get_ref().1.handshake_kind()
    }

    // The control of the two tests below: with resumption on at both ends, the second handshake resumes.
    #[tokio::test]
    async fn resumption_is_possible_between_resuming_ends() {
        let cfg = TlsConfigs::generate_with_resumption(true, true).unwrap();
        assert_eq!(second_handshake(&cfg).await, Some(rustls::HandshakeKind::Resumed));
    }

    #[tokio::test]
    async fn client_does_not_resume_with_a_resuming_server() {
        let cfg = TlsConfigs::generate_with_resumption(false, true).unwrap();
        assert_eq!(second_handshake(&cfg).await, Some(rustls::HandshakeKind::Full));
    }

    #[tokio::test]
    async fn server_does_not_resume_with_a_resuming_client() {
        let cfg = TlsConfigs::generate_with_resumption(true, false).unwrap();
        assert_eq!(second_handshake(&cfg).await, Some(rustls::HandshakeKind::Full));
    }

    #[test]
    fn wire_constants() {
        assert_eq!(ALPN, b"snarkos-link/1");
        assert_eq!(EXPORTER_LABEL, b"EXPERIMENTAL snarkos-link hello");
        assert_eq!(EXPORTER_BYTES, 32);
    }

    #[tokio::test]
    async fn data_flows_both_ways() {
        let cfg = TlsConfigs::generate().unwrap();
        let (mut c, mut s) = pair(&cfg).await;
        assert_data_flows_both_ways(&mut c, &mut s).await;
    }

    #[tokio::test]
    async fn wrong_alpn_is_refused() {
        let cfg = TlsConfigs::generate().unwrap();

        // Another protocol: rustls ends the handshake.
        let other = TlsConfigs::generate_with_alpn(b"h2").unwrap();
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (c, s) = tokio::join!(connect(&other, a), accept(&cfg, b));
        assert!(matches!(s, Err(SetupError::Tls(_))));
        assert!(c.is_err());

        // No protocol offered: the handshake completes and both ends refuse the connection.
        let mut none = TlsConfigs::generate().unwrap();
        let mut client = (*none.client).clone();
        client.alpn_protocols.clear();
        none.client = Arc::new(client);
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (c, s) = tokio::join!(connect(&none, a), accept(&cfg, b));
        assert!(matches!(s, Err(SetupError::Alpn)));
        assert!(matches!(c, Err(SetupError::Alpn)));
    }

    type Handshake = (io::Result<client::TlsStream<DuplexStream>>, io::Result<server::TlsStream<DuplexStream>>);

    /// Runs the TLS handshake between a dialer with `client` and an acceptor with `server`.
    async fn handshake(client: Arc<ClientConfig>, server: Arc<ServerConfig>) -> Handshake {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let name = ServerName::try_from(SERVER_NAME).unwrap();
        tokio::join!(TlsConnector::from(client).connect(name, a), TlsAcceptor::from(server).accept(b))
    }

    /// The rustls error that ended a handshake.
    fn tls_failure<T>(end: io::Result<T>) -> rustls::Error {
        let error = end.err().expect("the handshake succeeded");
        error.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>()).expect("not a TLS error").clone()
    }

    /// The provider of the crate with `change` made to it.
    fn provider_with(change: impl FnOnce(&mut CryptoProvider)) -> Arc<CryptoProvider> {
        let mut provider = provider().unwrap();
        change(&mut provider);
        Arc::new(provider)
    }

    /// The crate's verifier, which also records the scheme of the signature it is asked to verify.
    #[derive(Debug)]
    struct Recording {
        inner: AnyRawKey,
        scheme: OnceLock<SignatureScheme>,
    }

    impl ServerCertVerifier for Recording {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            server_name: &ServerName<'_>,
            ocsp_response: &[u8],
            now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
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
            self.scheme.set(dss.scheme).unwrap();
            self.inner.verify_tls13_signature(message, cert, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.inner.supported_verify_schemes()
        }

        fn requires_raw_public_keys(&self) -> bool {
            self.inner.requires_raw_public_keys()
        }
    }

    #[test]
    fn both_configurations_have_one_group_256_bit_suites_and_one_scheme() {
        let cfg = TlsConfigs::generate().unwrap();
        for provider in [cfg.client.crypto_provider(), cfg.server.crypto_provider()] {
            let groups: Vec<_> = provider.kx_groups.iter().map(|group| group.name()).collect();
            assert_eq!(groups, [NamedGroup::X25519MLKEM768]);
            let suites: Vec<_> = provider.cipher_suites.iter().map(|suite| suite.suite()).collect();
            assert_eq!(suites, [CipherSuite::TLS13_AES_256_GCM_SHA384, CipherSuite::TLS13_CHACHA20_POLY1305_SHA256]);
            assert_eq!(provider.signature_verification_algorithms.supported_schemes(), [SignatureScheme::ML_DSA_65]);
        }
        let verifier = AnyRawKey { algorithms: cfg.client.crypto_provider().signature_verification_algorithms };
        assert_eq!(verifier.supported_verify_schemes(), [SignatureScheme::ML_DSA_65]);
    }

    #[tokio::test]
    async fn connection_has_the_one_group_and_the_one_signature_scheme() {
        let cfg = TlsConfigs::generate().unwrap();
        let algorithms = cfg.client.crypto_provider().signature_verification_algorithms;
        let verifier = Arc::new(Recording { inner: AnyRawKey { algorithms }, scheme: OnceLock::new() });
        let mut client = (*cfg.client).clone();
        client.dangerous().set_certificate_verifier(verifier.clone());

        let (c, s) = handshake(Arc::new(client), cfg.server.clone()).await;
        let (c, s) = (c.unwrap(), s.unwrap());
        let groups = [c.get_ref().1.negotiated_key_exchange_group(), s.get_ref().1.negotiated_key_exchange_group()];
        assert_eq!(groups.map(|group| group.map(|group| group.name())), [Some(NamedGroup::X25519MLKEM768); 2]);
        let suites = [c.get_ref().1.negotiated_cipher_suite(), s.get_ref().1.negotiated_cipher_suite()];
        assert_eq!(
            suites.map(|suite| suite.map(|suite| suite.suite())),
            [Some(CipherSuite::TLS13_AES_256_GCM_SHA384); 2]
        );
        assert_eq!(verifier.scheme.get(), Some(&SignatureScheme::ML_DSA_65));
    }

    #[tokio::test]
    async fn an_end_with_only_x25519_is_refused() {
        let cfg = TlsConfigs::generate().unwrap();
        let x25519 = provider_with(|provider| provider.kx_groups = vec![X25519]);

        // A dialer that offers only X25519.
        let (c, s) = handshake(client_config(x25519.clone(), ALPN).unwrap(), cfg.server.clone()).await;
        assert_eq!(tls_failure(s), rustls::PeerIncompatible::NoKxGroupsInCommon.into());
        assert_eq!(tls_failure(c), rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure));

        // An acceptor that takes only X25519.
        let (c, s) = handshake(cfg.client.clone(), server_config(x25519, ALPN).unwrap()).await;
        assert_eq!(tls_failure(s), rustls::PeerIncompatible::NoKxGroupsInCommon.into());
        assert_eq!(tls_failure(c), rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure));
    }

    #[tokio::test]
    async fn a_client_with_only_a_128_bit_suite_is_refused() {
        let cfg = TlsConfigs::generate().unwrap();
        let aes_128 = provider_with(|provider| provider.cipher_suites = vec![TLS13_AES_128_GCM_SHA256]);
        let (c, s) = handshake(client_config(aes_128, ALPN).unwrap(), cfg.server.clone()).await;
        assert_eq!(tls_failure(s), rustls::PeerIncompatible::NoCipherSuitesInCommon.into());
        assert_eq!(tls_failure(c), rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure));
    }

    /// An Ed25519 key that signs with its scheme whatever the dialer offers.
    #[derive(Debug)]
    struct SignsAnyway(Arc<dyn SigningKey>);

    impl SigningKey for SignsAnyway {
        fn choose_scheme(&self, _offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
            self.0.choose_scheme(&[SignatureScheme::ED25519])
        }

        fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
            self.0.public_key()
        }

        fn algorithm(&self) -> SignatureAlgorithm {
            self.0.algorithm()
        }
    }

    /// The crate's server configuration with an Ed25519 key in place of its own: one that signs
    /// only if the dialer offers its scheme, or one that signs anyway.
    fn ed25519_server(signs_anyway: bool) -> Arc<ServerConfig> {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let mut key = any_eddsa_type(&PrivatePkcs8KeyDer::from(pkcs8.as_ref())).unwrap();
        let spki = key.public_key().unwrap().to_vec();
        if signs_anyway {
            key = Arc::new(SignsAnyway(key));
        }
        let key = Arc::new(CertifiedKey::new(vec![CertificateDer::from(spki)], key));
        let mut config = (*TlsConfigs::generate().unwrap().server).clone();
        config.cert_resolver = Arc::new(AlwaysResolvesServerRawPublicKeys::new(key));
        Arc::new(config)
    }

    #[tokio::test]
    async fn an_ed25519_server_key_is_refused() {
        let cfg = TlsConfigs::generate().unwrap();

        // The dialer does not offer the scheme of the key: rustls ends the handshake at the acceptor.
        let (c, s) = handshake(cfg.client.clone(), ed25519_server(false)).await;
        assert_eq!(tls_failure(s), rustls::PeerIncompatible::NoSignatureSchemesInCommon.into());
        assert_eq!(tls_failure(c), rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure));

        // The acceptor signs with the key anyway: the dialer refuses the signature.
        let (c, _s) = handshake(cfg.client.clone(), ed25519_server(true)).await;
        assert_eq!(tls_failure(c), rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
    }
}
