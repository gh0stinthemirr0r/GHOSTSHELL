use std::borrow::Cow;
use std::convert::TryFrom;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use channel::NewSshChannel;
use key::{SshKeyPair, SshPublicKey};
use log::debug;
use napi::bindgen_prelude::{Promise, Uint8Array};
use napi::module_init;
use napi::threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi_derive::napi;
use russh::client::{AuthResult, DisconnectReason};
use russh::keys::agent::AgentIdentity;
use russh::keys::key::PrivateKeyWithHashAlg;
use russh::{ChannelId, MethodSet};
use tokio::sync::Mutex;

use error::WrappedError;

mod agent;
mod channel;
mod error;
mod key;
mod served_dir;
mod sftp;
mod transport;

pub use agent::*;
pub use key::is_pageant_running;
pub use key::parse_key;
pub use key::HashAlgorithm;
use transport::SshTransport;

/// What a key exchange negotiated. The client keeps the latest one: the first exchange, then
/// each rekey replaces it.
#[napi(object)]
#[derive(Clone, Debug)]
pub struct NegotiatedAlgorithms {
    pub kex: String,
    /// The host key algorithm; a `-cert-v01@openssh.com` name when the server proved its
    /// identity with a certificate.
    pub host_key: String,
    pub cipher_client_to_server: String,
    pub cipher_server_to_client: String,
    /// `<implicit>` (as OpenSSH prints it) for the AEAD ciphers, which authenticate packets
    /// themselves, so the MAC negotiated next to them is never used.
    pub mac_client_to_server: String,
    pub mac_server_to_client: String,
    pub compression_client_to_server: String,
    pub compression_server_to_client: String,
}

impl From<&russh::Names> for NegotiatedAlgorithms {
    fn from(names: &russh::Names) -> Self {
        let mac = |name: &russh::mac::Name| {
            if russh::cipher::is_aead(&names.cipher) {
                "<implicit>".to_string()
            } else {
                name.as_ref().to_string()
            }
        };
        NegotiatedAlgorithms {
            kex: names.kex.as_ref().to_string(),
            host_key: if names.host_key_is_certificate() {
                names.key.to_certificate_type()
            } else {
                names.key.to_string()
            },
            // russh picks the cipher from the client-to-server list and uses it both ways. A
            // server that chose another one for its own direction fails the first encrypted
            // packet, so a working session uses this one in both.
            cipher_client_to_server: names.cipher.as_ref().to_string(),
            cipher_server_to_client: names.cipher.as_ref().to_string(),
            mac_client_to_server: mac(&names.client_mac),
            mac_server_to_client: mac(&names.server_mac),
            compression_client_to_server: names.client_compression.name().as_ref().to_string(),
            compression_server_to_client: names.server_compression.name().as_ref().to_string(),
        }
    }
}

type SharedNegotiated = Arc<std::sync::Mutex<Option<NegotiatedAlgorithms>>>;

#[module_init]
fn init() {
    env_logger::init();
    debug!("russh-napi initialized");
}

pub struct SSHClientHandler {
    pub authorize_channel: ThreadsafeFunction<(String, String, u32), Promise<bool>>,
    pub server_key_callback: ThreadsafeFunction<SshPublicKey, Promise<bool>>,
    pub data_callback: ThreadsafeFunction<(u32, Uint8Array)>,
    pub extended_data_callback: ThreadsafeFunction<(u32, u32, Uint8Array)>,
    pub eof_callback: ThreadsafeFunction<u32>,
    pub close_callback: ThreadsafeFunction<u32>,
    pub disconnect_callback: ThreadsafeFunction<Option<napi::Error>>,
    pub x11_channel_open_callback: ThreadsafeFunction<(NewSshChannel, String, u32)>,
    pub tcpip_channel_open_callback: ThreadsafeFunction<(NewSshChannel, String, u32, String, u32)>,
    pub agent_channel_open_callback: ThreadsafeFunction<NewSshChannel>,
    pub banner_callback: ThreadsafeFunction<String>,
    pub kex_done_callback: ThreadsafeFunction<NegotiatedAlgorithms>,
    pub negotiated: SharedNegotiated,
}

impl SSHClientHandler {
    // Drop of a pending reply rejects it. A late UI decision cannot accept a timed-out request.
    async fn allowed(&self, kind: &str, host: &str, port: u32) -> bool {
        let decision = async {
            let response = self.authorize_channel.call_async(Ok((kind.into(), host.into(), port))).await?;
            response.await
        };
        matches!(tokio::time::timeout(Duration::from_secs(5), decision).await, Ok(Ok(true)))
    }
}

#[napi]
pub fn supported_ciphers() -> Vec<String> {
    russh::cipher::ALL_CIPHERS
        .iter()
        .map(|x| x.as_ref().to_string())
        .collect()
}

#[napi]
pub fn supported_kex_algorithms() -> Vec<String> {
    russh::kex::ALL_KEX_ALGORITHMS
        .iter()
        .map(|x| x.as_ref().to_string())
        .collect()
}

#[napi]
pub fn supported_macs() -> Vec<String> {
    russh::mac::ALL_MAC_ALGORITHMS
        .iter()
        .map(|x| x.as_ref().to_string())
        .collect()
}

#[napi]
pub fn supported_compression_algorithms() -> Vec<String> {
    russh::compression::ALL_COMPRESSION_ALGORITHMS
        .iter()
        .map(|x| x.as_ref().to_string())
        .collect()
}

#[napi]
pub fn supported_key_types() -> Vec<String> {
    russh::keys::key::all_key_types()
        .iter()
        .map(|x| x.as_ref().to_string())
        .collect()
}

impl russh::client::Handler for SSHClientHandler {
    type Error = WrappedError;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let response = self
            .server_key_callback
            .call_async(Ok(SshPublicKey::for_server(server_public_key)))
            .await?
            .await?;

        Ok(response)
    }

    // russh calls this for the first exchange only after check_server_key accepted the
    // server, and again after every rekey.
    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        let negotiated = NegotiatedAlgorithms::from(names);
        debug!("key exchange done: {negotiated:?}");
        *self
            .negotiated
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(negotiated.clone());
        self.kex_done_callback
            .call(Ok(negotiated), ThreadsafeFunctionCallMode::NonBlocking);
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        self.data_callback.call(
            Ok((channel.into(), data.into())),
            ThreadsafeFunctionCallMode::NonBlocking,
        );
        Ok(())
    }

    async fn extended_data(
        &mut self,
        channel: ChannelId,
        ext: u32,
        data: &[u8],
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        self.extended_data_callback.call(
            Ok((channel.into(), ext, data.into())),
            ThreadsafeFunctionCallMode::NonBlocking,
        );
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        self.eof_callback
            .call(Ok(channel.into()), ThreadsafeFunctionCallMode::NonBlocking);
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        self.close_callback
            .call(Ok(channel.into()), ThreadsafeFunctionCallMode::NonBlocking);
        Ok(())
    }

    async fn disconnected(
        &mut self,
        reason: DisconnectReason<Self::Error>,
    ) -> Result<(), Self::Error> {
        self.disconnect_callback.call(
            Ok(match reason {
                DisconnectReason::Error(e) => Some(e.into()),
                DisconnectReason::ReceivedDisconnect(_) => None,
            }),
            ThreadsafeFunctionCallMode::NonBlocking,
        );
        Ok(())
    }

    async fn server_channel_open_x11(
        &mut self,
        channel: russh::Channel<russh::client::Msg>,
        originator_address: &str,
        originator_port: u32,
        reply: russh::ChannelOpenHandleInner<russh::client::Msg>,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        if !self.allowed("x11", "", 0).await {
            return Ok(());
        }
        reply.accept().await;
        self.x11_channel_open_callback.call(
            Ok((channel.into(), originator_address.into(), originator_port)),
            ThreadsafeFunctionCallMode::NonBlocking,
        );
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<russh::client::Msg>,
        connected_address: &str,
        connected_port: u32,
        originator_address: &str,
        originator_port: u32,
        reply: russh::ChannelOpenHandleInner<russh::client::Msg>,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        if !self.allowed("tcp", connected_address, connected_port).await {
            return Ok(());
        }
        reply.accept().await;
        self.tcpip_channel_open_callback.call(
            Ok((
                channel.into(),
                connected_address.into(),
                connected_port,
                originator_address.into(),
                originator_port,
            )),
            ThreadsafeFunctionCallMode::NonBlocking,
        );
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: russh::Channel<russh::client::Msg>,
        reply: russh::ChannelOpenHandleInner<russh::client::Msg>,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        if !self.allowed("agent", "", 0).await {
            return Ok(());
        }
        reply.accept().await;
        self.agent_channel_open_callback
            .call(Ok(channel.into()), ThreadsafeFunctionCallMode::NonBlocking);
        Ok(())
    }

    async fn auth_banner(
        &mut self,
        banner: &str,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        self.banner_callback
            .call(Ok(banner.into()), ThreadsafeFunctionCallMode::NonBlocking);
        Ok(())
    }
}

#[napi]
#[derive(Debug, Clone)]
pub struct KeyboardInteractiveAuthenticationPrompt {
    pub prompt: String,
    pub echo: bool,
}

impl From<russh::client::Prompt> for KeyboardInteractiveAuthenticationPrompt {
    fn from(p: russh::client::Prompt) -> Self {
        KeyboardInteractiveAuthenticationPrompt {
            prompt: p.prompt,
            echo: p.echo,
        }
    }
}

#[napi]
pub struct KeyboardInteractiveAuthenticationState {
    pub state: String,
    pub partial_success: bool,
    pub name: Option<String>,
    pub instructions: Option<String>,
    pub remaining_methods: Vec<String>,
    prompts: Option<Vec<KeyboardInteractiveAuthenticationPrompt>>,
}

#[napi]
impl KeyboardInteractiveAuthenticationState {
    #[napi]
    pub fn prompts(&self) -> Option<Vec<KeyboardInteractiveAuthenticationPrompt>> {
        self.prompts.clone()
    }
}

impl From<russh::client::KeyboardInteractiveAuthResponse>
    for KeyboardInteractiveAuthenticationState
{
    fn from(r: russh::client::KeyboardInteractiveAuthResponse) -> Self {
        match r {
            russh::client::KeyboardInteractiveAuthResponse::Success => {
                KeyboardInteractiveAuthenticationState {
                    state: "success".into(),
                    remaining_methods: vec![],
                    partial_success: false,
                    instructions: None,
                    prompts: None,
                    name: None,
                }
            }
            russh::client::KeyboardInteractiveAuthResponse::Failure {
                remaining_methods,
                partial_success,
            } => KeyboardInteractiveAuthenticationState {
                state: "failure".into(),
                partial_success,
                instructions: None,
                remaining_methods: remaining_methods.iter().map(|x| x.into()).collect(),
                prompts: None,
                name: None,
            },
            russh::client::KeyboardInteractiveAuthResponse::InfoRequest {
                name,
                instructions,
                prompts,
            } => KeyboardInteractiveAuthenticationState {
                state: "infoRequest".to_string(),
                name: Some(name),
                partial_success: false,
                remaining_methods: vec![],
                instructions: Some(instructions),
                prompts: Some(prompts.into_iter().map(Into::into).collect()),
            },
        }
    }
}

#[napi]
pub struct SshAuthResult {
    pub success: bool,
    pub partial_success: bool,
    pub remaining_methods: Vec<String>,
}

impl From<AuthResult> for SshAuthResult {
    fn from(r: AuthResult) -> Self {
        match r {
            AuthResult::Success => SshAuthResult {
                partial_success: false,
                remaining_methods: vec![],
                success: true,
            },
            AuthResult::Failure {
                partial_success,
                remaining_methods,
            } => SshAuthResult {
                success: false,
                partial_success,
                remaining_methods: remaining_methods.iter().map(|x| x.into()).collect(),
            },
        }
    }
}

#[napi]
pub struct SshClient {
    handle: Arc<Mutex<russh::client::Handle<SSHClientHandler>>>,
    negotiated: SharedNegotiated,
    identity: std::sync::Mutex<Option<String>>,
}

#[napi]
impl SshClient {
    #[napi]
    pub fn authenticated_identity(&self) -> Option<String> {
        self.identity.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// What the latest key exchange negotiated, or null before the first one completes.
    #[napi]
    pub fn negotiated_algorithms(&self) -> Option<NegotiatedAlgorithms> {
        self.negotiated
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    #[napi]
    pub async fn authenticate_none(&self, username: String) -> napi::Result<SshAuthResult> {
        let mut handle = self.handle.lock().await;
        handle
            .authenticate_none(username)
            .await
            .map_err(WrappedError::from)
            .map_err(Into::into)
            .map(Into::into)
    }

    #[napi]
    pub async fn authenticate_password(
        &self,
        username: String,
        password: String,
    ) -> napi::Result<SshAuthResult> {
        let mut handle = self.handle.lock().await;
        handle
            .authenticate_password(username, password)
            .await
            .map_err(WrappedError::from)
            .map_err(Into::into)
            .map(Into::into)
    }

    #[napi]
    pub async fn authenticate_publickey(
        &self,
        username: String,
        key: &SshKeyPair,
        hash_algorithm: Option<HashAlgorithm>,
    ) -> napi::Result<SshAuthResult> {
        let mut handle: tokio::sync::MutexGuard<'_, russh::client::Handle<SSHClientHandler>> =
            self.handle.lock().await;
        let hash_algorithm = match hash_algorithm {
            Some(x) => x.into(),
            None => handle
                .best_supported_rsa_hash()
                .await
                .map_err(WrappedError::from)?
                .flatten(),
        };
        let selected = PrivateKeyWithHashAlg::new(Arc::new(key.inner.clone()), hash_algorithm.or(Some(russh::keys::HashAlg::Sha256)));
        let evidence = format!("{} {}", selected.algorithm(), key.public_key().fingerprint());
        let result = handle
            .authenticate_publickey(username, selected)
            .await
            .map_err(WrappedError::from)?;
        if result.success() {
            *self.identity.lock().unwrap_or_else(|e| e.into_inner()) = Some(evidence);
        }
        Ok(result.into())
    }

    #[napi]
    pub async fn start_keyboard_interactive_authentication(
        &self,
        username: String,
    ) -> napi::Result<KeyboardInteractiveAuthenticationState> {
        let mut handle = self.handle.lock().await;
        handle
            .authenticate_keyboard_interactive_start(username, None)
            .await
            .map_err(WrappedError::from)
            .map_err(Into::into)
            .map(Into::into)
    }

    #[napi]
    pub async fn respond_to_keyboard_interactive_authentication(
        &self,
        responses: Vec<String>,
    ) -> napi::Result<KeyboardInteractiveAuthenticationState> {
        let mut handle = self.handle.lock().await;
        handle
            .authenticate_keyboard_interactive_respond(responses)
            .await
            .map_err(WrappedError::from)
            .map_err(Into::into)
            .map(Into::into)
    }

    #[napi]
    pub async fn authenticate_agent(
        &self,
        username: String,
        connection: &AgentConnection,
        specific_key: Option<&SshPublicKey>,
    ) -> napi::Result<SshAuthResult> {
        let mut handle = self.handle.lock().await;

        let mut agent = get_agent_client(connection).await?;

        let keys = match specific_key {
            Some(k) => {
                debug!("Trying specified key {:?}", k.inner());
                vec![match &k.certificate {
                    Some(cert) => cert.clone().into(),
                    None => k.inner().clone().into(),
                }]
            }
            None => agent
                .request_identities()
                .await
                .map_err(WrappedError::from)?,
        };

        let mut last_auth_result = AuthResult::Failure {
            remaining_methods: MethodSet::empty(),
            partial_success: false,
        };

        let best_hash = handle
            .best_supported_rsa_hash()
            .await
            .map_err(|e| napi::Error::from(WrappedError::from(e)))?
            .flatten().or(Some(russh::keys::HashAlg::Sha256));

        for key in keys {
            let public = key.public_key();
            let algorithm = if public.algorithm().is_rsa() {
                russh::keys::Algorithm::Rsa { hash: best_hash }
            } else {
                public.algorithm()
            };
            let evidence = format!("{} {}{}", algorithm,
                public.fingerprint(russh::keys::HashAlg::Sha256),
                if matches!(&key, AgentIdentity::Certificate { .. }) { " (agent certificate)" } else { "" });
            let result = match key {
                AgentIdentity::PublicKey { key, .. } => {
                    handle
                        .authenticate_publickey_with(&username, key.clone(), best_hash, &mut agent)
                        .await
                }
                AgentIdentity::Certificate { certificate, .. } => {
                    handle
                        .authenticate_certificate_with(
                            &username,
                            certificate,
                            best_hash,
                            &mut agent,
                        )
                        .await
                }
            };
            let ret = result.map_err(|e| napi::Error::from(WrappedError::from(e)))?;
            if ret.success() {
                *self.identity.lock().unwrap_or_else(|e| e.into_inner()) = Some(evidence);
                return Ok(ret.into());
            }
            last_auth_result = ret;
        }

        Ok(last_auth_result.into())
    }

    #[napi]
    pub async fn channel_open_session(&self) -> napi::Result<NewSshChannel> {
        let handle = self.handle.lock().await;
        let ch = handle
            .channel_open_session()
            .await
            .map_err(WrappedError::from)?;
        Ok(ch.into())
    }

    #[napi]
    pub async fn tcpip_forward(&self, address: String, port: u32) -> napi::Result<u32> {
        let handle = self.handle.lock().await;
        let port = handle
            .tcpip_forward(address, port)
            .await
            .map_err(WrappedError::from)?;
        Ok(port)
    }

    #[napi]
    pub async fn cancel_tcpip_forward(&self, address: String, port: u32) -> napi::Result<()> {
        let handle = self.handle.lock().await;
        handle
            .cancel_tcpip_forward(address, port)
            .await
            .map_err(WrappedError::from)?;
        Ok(())
    }

    #[napi]
    pub async fn channel_open_direct_tcpip(
        &self,
        address: String,
        port: u32,
        originator_address: String,
        originator_port: u32,
    ) -> napi::Result<NewSshChannel> {
        let handle = self.handle.lock().await;
        let ch = handle
            .channel_open_direct_tcpip(address, port, originator_address, originator_port)
            .await
            .map_err(WrappedError::from)?;
        Ok(ch.into())
    }

    #[napi]
    pub async fn disconnect(&self) -> napi::Result<()> {
        let handle = self.handle.lock().await;
        handle
            .disconnect(russh::Disconnect::ByApplication, "", "")
            .await
            .map_err(WrappedError::from)?;
        Ok(())
    }
}

#[napi]
#[allow(clippy::too_many_arguments)]
pub async fn connect(
    transport: &SshTransport,
    cipher_algos: Option<Vec<String>>,
    kex_algos: Option<Vec<String>>,
    key_algos: Option<Vec<String>>,
    mac_algos: Option<Vec<String>>,
    compression_algos: Option<Vec<String>>,
    connection_timeout_seconds: Option<u32>,
    keepalive_interval_seconds: Option<u32>,
    keepalive_max: u32,
    server_key_callback: ThreadsafeFunction<SshPublicKey, Promise<bool>>,
    data_callback: ThreadsafeFunction<(u32, Uint8Array)>,
    extended_data_callback: ThreadsafeFunction<(u32, u32, Uint8Array)>,
    eof_callback: ThreadsafeFunction<u32>,
    close_callback: ThreadsafeFunction<u32>,
    disconnect_callback: ThreadsafeFunction<Option<napi::Error>>,
    x11_channel_open_callback: ThreadsafeFunction<(NewSshChannel, String, u32)>,
    tcpip_channel_open_callback: ThreadsafeFunction<(NewSshChannel, String, u32, String, u32)>,
    agent_channel_open_callback: ThreadsafeFunction<NewSshChannel>,
    banner_callback: ThreadsafeFunction<String>,
    kex_done_callback: ThreadsafeFunction<NegotiatedAlgorithms>,
    authorize_channel: ThreadsafeFunction<(String, String, u32), Promise<bool>>,
) -> napi::Result<SshClient> {
    debug!("russh-napi connecting to {transport:?}");

    let negotiated = SharedNegotiated::default();
    let handler = SSHClientHandler {
        authorize_channel,
        kex_done_callback,
        negotiated: negotiated.clone(),
        server_key_callback,
        data_callback,
        extended_data_callback,
        eof_callback,
        close_callback,
        disconnect_callback,
        x11_channel_open_callback,
        tcpip_channel_open_callback,
        agent_channel_open_callback,
        banner_callback,
    };

    let mut preferred = russh::Preferred::DEFAULT.clone();
    if let Some(cipher_algos) = cipher_algos {
        preferred.cipher = cipher_algos
            .into_iter()
            .filter_map(|x| russh::cipher::Name::try_from(&x[..]).ok())
            .collect();
    }
    if let Some(kex_algos) = kex_algos {
        preferred.kex = kex_algos
            .into_iter()
            .filter_map(|x| russh::kex::Name::try_from(&x[..]).ok())
            .chain([
                russh::kex::EXTENSION_SUPPORT_AS_CLIENT,
                russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
            ])
            .collect();
    }
    if let Some(key_algos) = key_algos {
        preferred.host_key_certificates = Cow::Owned(key_algos.iter()
            .filter(|name| name.ends_with("-cert-v01@openssh.com"))
            .filter_map(|name| russh::keys::Algorithm::new_certificate(name).ok()).collect());
        preferred.key = Cow::Owned(
            key_algos
                .into_iter()
                .filter(|name| !name.ends_with("-cert-v01@openssh.com"))
                .filter_map(|x| russh::keys::Algorithm::from_str(&x[..]).ok())
                .collect(),
        );
    }
    if let Some(mac_algos) = mac_algos {
        preferred.mac = mac_algos
            .into_iter()
            .filter_map(|x| russh::mac::Name::try_from(&x[..]).ok())
            .collect();
    }
    if let Some(compression_algos) = compression_algos {
        preferred.compression = compression_algos
            .into_iter()
            .filter_map(|x| russh::compression::Name::try_from(&x[..]).ok())
            .collect();
    }

    let cfg = russh::client::Config {
        preferred,
        keepalive_interval: keepalive_interval_seconds.map(|x| Duration::from_secs(x as u64)),
        keepalive_max: keepalive_max as usize,
        ..Default::default()
    };

    let Some(transport) = transport.take().await else {
        return Err(napi::Error::new(
            napi::Status::GenericFailure,
            "Transport already used",
        ));
    };

    let connection_fut = russh::client::connect_stream(Arc::new(cfg), transport, handler);
    let handle = if let Some(connection_timeout_seconds) = connection_timeout_seconds {
        tokio::time::timeout(
            Duration::from_secs(connection_timeout_seconds as u64),
            connection_fut,
        )
        .await
        .map_err(|_| napi::Error::new(napi::Status::GenericFailure, "Connection timeout"))?
    } else {
        connection_fut.await
    }?;

    Ok(SshClient {
        handle: Arc::new(Mutex::new(handle)),
        negotiated,
        identity: std::sync::Mutex::new(None),
    })
}
