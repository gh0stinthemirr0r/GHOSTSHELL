//! A small SSH server for checking the vendored russh fork against OpenSSH and the binding.
//!
//! It listens on 127.0.0.1 only, offers every key exchange, cipher, MAC and host key type the
//! fork supports, and runs no shell and no commands: an exec request is answered with a report
//! of what the session negotiated, so a client can check that a command ran over the exchange
//! it asked for. Two optional services exist for testing the binding's channels: the `sftp`
//! subsystem, served by OpenSSH's own sftp-server started in a given folder, and direct-tcpip
//! forwarding to the listed ports on 127.0.0.1 only.
//!
//! ```text
//! pq-testserver serve --host-key FILE [--host-key FILE ...] [--authorized-key FILE ...]
//!                     [--password PASSWORD] [--port PORT]
//!                     [--sftp-server EXE --sftp-root DIR] [--allow-forward PORT ...]
//! pq-testserver keygen --type NAME --out FILE
//! pq-testserver sshsig-sign --key FILE --namespace NS --in FILE --out FILE
//! pq-testserver sshsig-verify --public FILE --namespace NS --in FILE --signature FILE
//! pq-testserver list
//! ```
//!
//! `serve` prints `LISTENING 127.0.0.1:<port>` once it accepts connections. Exec commands:
//! `report` (or anything else) prints the negotiated algorithms; `rekey` starts a key
//! re-exchange from the server side and reports the algorithms in force when it was asked.

use std::borrow::Cow;
use std::collections::HashMap;
use std::io::Write as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;

use anyhow::{anyhow, bail, Context};
use russh::keys::ssh_key::{self, mldsa, HashAlg, LineEnding, PrivateKey, PublicKey, SshSig};
use russh::server::{Auth, Msg, Server as _, Session};
use russh::{
    cipher, compression, kex, mac, Channel, ChannelId, ChannelOpenFailure, MethodKind, MethodSet,
    Preferred,
};
use tokio::io::AsyncWriteExt as _;

fn arg_values(args: &[String], flag: &str) -> Vec<String> {
    args.windows(2)
        .filter(|pair| pair[0] == flag)
        .map(|pair| pair[1].clone())
        .collect()
}

fn arg_value(args: &[String], flag: &str) -> anyhow::Result<String> {
    arg_values(args, flag)
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("missing {flag}"))
}

fn rng() -> impl ssh_key::rand_core::CryptoRng {
    rand::rng()
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("serve") => serve(&args).await,
        Some("keygen") => keygen(&args),
        Some("sshsig-sign") => sshsig_sign(&args),
        Some("sshsig-verify") => sshsig_verify(&args),
        Some("list") => {
            for name in kex::ALL_KEX_ALGORITHMS {
                println!("kex {}", name.as_ref());
            }
            for algorithm in russh::keys::key::all_key_types() {
                println!("key {algorithm}");
            }
            Ok(())
        }
        _ => bail!(
            "usage: pq-testserver serve|keygen|sshsig-sign|sshsig-verify|list (see the source)"
        ),
    }
}

/// Writes a new ML-DSA key (one of the types OpenSSH 10.5's ssh-keygen cannot make) in the
/// OpenSSH private key format, with its `.pub` next to it.
fn keygen(args: &[String]) -> anyhow::Result<()> {
    let name = arg_value(args, "--type")?;
    let out = arg_value(args, "--out")?;
    let algorithm =
        mldsa::algorithm(&name).with_context(|| format!("not an ML-DSA type: {name}"))?;
    let mut key = PrivateKey::random(&mut rng(), algorithm)?;
    key.set_comment("pq-testserver");
    std::fs::write(&out, key.to_openssh(LineEnding::LF)?.as_bytes())?;
    std::fs::write(format!("{out}.pub"), key.public_key().to_openssh()? + "\n")?;
    Ok(())
}

fn sshsig_sign(args: &[String]) -> anyhow::Result<()> {
    let key = PrivateKey::read_openssh_file(std::path::Path::new(&arg_value(args, "--key")?))?;
    let message = std::fs::read(arg_value(args, "--in")?)?;
    let signature = key.sign(&arg_value(args, "--namespace")?, HashAlg::Sha512, &message)?;
    std::fs::write(arg_value(args, "--out")?, signature.to_pem(LineEnding::LF)?)?;
    Ok(())
}

fn sshsig_verify(args: &[String]) -> anyhow::Result<()> {
    let key = PublicKey::read_openssh_file(std::path::Path::new(&arg_value(args, "--public")?))?;
    let message = std::fs::read(arg_value(args, "--in")?)?;
    let signature = SshSig::from_pem(std::fs::read(arg_value(args, "--signature")?)?)?;
    key.verify(&arg_value(args, "--namespace")?, &message, &signature)?;
    println!(
        "Good \"{}\" signature with {} key {}",
        signature.namespace(),
        key.algorithm(),
        key.fingerprint(HashAlg::Sha256)
    );
    Ok(())
}

/// Everything the fork can negotiate except the null algorithms.
fn preferred(keys: &[PrivateKey]) -> Preferred {
    let mut host_keys = Vec::new();
    for key in keys {
        match key.algorithm() {
            ssh_key::Algorithm::Rsa { .. } => {
                for hash in [Some(HashAlg::Sha512), Some(HashAlg::Sha256), None] {
                    host_keys.push(ssh_key::Algorithm::Rsa { hash });
                }
            }
            algorithm => host_keys.push(algorithm),
        }
    }
    Preferred {
        kex: Cow::Owned(
            kex::ALL_KEX_ALGORITHMS
                .iter()
                .map(|name| **name)
                .filter(|name| *name != kex::NONE)
                .chain([
                    kex::EXTENSION_SUPPORT_AS_SERVER,
                    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
                ])
                .collect(),
        ),
        key: Cow::Owned(host_keys),
        host_key_certificates: Cow::Borrowed(&[]),
        cipher: Cow::Owned(
            cipher::ALL_CIPHERS
                .iter()
                .map(|name| **name)
                .filter(|name| *name != cipher::NONE && *name != cipher::CLEAR)
                .collect(),
        ),
        mac: Cow::Owned(
            mac::ALL_MAC_ALGORITHMS
                .iter()
                .map(|name| **name)
                .filter(|name| *name != mac::NONE)
                .collect(),
        ),
        compression: Cow::Owned(
            compression::ALL_COMPRESSION_ALGORITHMS
                .iter()
                .map(|name| **name)
                .collect(),
        ),
    }
}

async fn serve(args: &[String]) -> anyhow::Result<()> {
    let mut keys = Vec::new();
    for path in arg_values(args, "--host-key") {
        keys.push(
            russh::keys::load_secret_key(&path, None)
                .with_context(|| format!("loading host key {path}"))?,
        );
    }
    if keys.is_empty() {
        bail!("give at least one --host-key");
    }
    let mut authorized = Vec::new();
    for path in arg_values(args, "--authorized-key") {
        authorized.push(
            PublicKey::read_openssh_file(std::path::Path::new(&path))
                .with_context(|| format!("loading authorized key {path}"))?,
        );
    }
    let password = arg_values(args, "--password").into_iter().next();
    let port: u16 = arg_values(args, "--port")
        .into_iter()
        .next()
        .map(|p| p.parse())
        .transpose()?
        .unwrap_or(0);

    let mut methods = MethodSet::empty();
    methods.push(MethodKind::PublicKey);
    if password.is_some() {
        methods.push(MethodKind::Password);
        methods.push(MethodKind::KeyboardInteractive);
    }
    let mut preferences = preferred(&keys);
    let mut certificates = Vec::new();
    for path in arg_values(args, "--host-cert") {
        let cert = ssh_key::Certificate::from_openssh(&std::fs::read_to_string(path)?)?;
        certificates.push(cert);
    }
    preferences.host_key_certificates = Cow::Owned(certificates.iter().map(|c| c.algorithm()).collect());
    let config = russh::server::Config {
        server_id: russh::SshId::Standard("SSH-2.0-GHOSTSHELL_pq-testserver".into()),
        methods,
        auth_rejection_time: std::time::Duration::from_millis(10),
        auth_rejection_time_initial: Some(std::time::Duration::from_millis(0)),
        preferred: preferences,
        certificates,
        keys,
        inactivity_timeout: Some(std::time::Duration::from_secs(120)),
        ..Default::default()
    };

    // Loopback only: this server accepts any client that knows the test password.
    let listener =
        tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).await?;
    let address = listener.local_addr()?;
    println!("LISTENING {address}");
    std::io::stdout().flush()?;

    let sftp = match (
        arg_values(args, "--sftp-server").into_iter().next(),
        arg_values(args, "--sftp-root").into_iter().next(),
    ) {
        (Some(program), Some(root)) => Some(Arc::new(SftpService {
            program: program.into(),
            root: root.into(),
        })),
        (None, None) => None,
        _ => bail!("--sftp-server and --sftp-root go together"),
    };
    let forward_ports = arg_values(args, "--allow-forward")
        .iter()
        .map(|p| p.parse::<u16>())
        .collect::<Result<Vec<_>, _>>()?;

    let mut server = TestServer {
        authorized: Arc::new(authorized),
        password: password.map(Arc::new),
        sftp,
        forward_ports: Arc::new(forward_ports),
    };
    server
        .run_on_socket(Arc::new(config), &listener)
        .await
        .map_err(|e| anyhow!("server stopped: {e}"))?;
    Ok(())
}

#[derive(Clone)]
struct TestServer {
    authorized: Arc<Vec<PublicKey>>,
    password: Option<Arc<String>>,
    sftp: Option<Arc<SftpService>>,
    forward_ports: Arc<Vec<u16>>,
}

/// OpenSSH's sftp-server, started in `root` for each sftp subsystem request.
struct SftpService {
    program: PathBuf,
    root: PathBuf,
}

impl russh::server::Server for TestServer {
    type Handler = TestHandler;

    fn new_client(&mut self, peer: Option<SocketAddr>) -> TestHandler {
        log::info!("connection from {peer:?}");
        TestHandler {
            server: self.clone(),
            client_key: None,
            channels: HashMap::new(),
        }
    }
}

struct TestHandler {
    server: TestServer,
    client_key: Option<String>,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

impl TestHandler {
    fn is_authorized(&self, key: &PublicKey) -> bool {
        self.server
            .authorized
            .iter()
            .any(|k| k.key_data() == key.key_data())
    }

    fn report(&self, command: &str, session: &Session) -> String {
        let Some(names) = session.negotiated_names() else {
            return format!("command: {command}\nnegotiated: none yet\n");
        };
        let mac = |name: &mac::Name| {
            if cipher::is_aead(&names.cipher) {
                "<implicit>".to_string()
            } else {
                name.as_ref().to_string()
            }
        };
        format!(
            "command: {command}\n\
             kex: {}\n\
             host-key: {}\n\
             cipher: {}\n\
             mac-client-to-server: {}\n\
             mac-server-to-client: {}\n\
             compression-client-to-server: {}\n\
             compression-server-to-client: {}\n\
             strict-kex: {}\n\
             client-auth: {}\n",
            names.kex.as_ref(),
            names.key,
            names.cipher.as_ref(),
            mac(&names.client_mac),
            mac(&names.server_mac),
            names.client_compression.name().as_ref(),
            names.server_compression.name().as_ref(),
            names.strict_kex(),
            self.client_key.as_deref().unwrap_or("password"),
        )
    }
}

impl russh::server::Handler for TestHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, password: &str) -> Result<Auth, Self::Error> {
        match &self.server.password {
            Some(expected) if expected.as_str() == password => Ok(Auth::Accept),
            _ => Ok(Auth::reject()),
        }
    }

    /// The same password, asked for as one keyboard-interactive prompt.
    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<russh::server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        let Some(expected) = self.server.password.clone() else {
            return Ok(Auth::reject());
        };
        let Some(mut response) = response else {
            return Ok(Auth::Partial {
                name: "pq-testserver".into(),
                instructions: "Answer with the test password.".into(),
                prompts: vec![("Password: ".into(), false)].into(),
            });
        };
        Ok(match response.next() {
            Some(answer) if answer.as_ref() == expected.as_bytes() => Auth::Accept,
            _ => Auth::reject(),
        })
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: russh::server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(if self.is_authorized(offer.public_key) {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if self.is_authorized(key.public_key) {
            self.client_key = Some(key.algorithm.to_string());
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).to_string();
        let report = self.report(&command, session);
        log::info!("exec {command:?}");
        session.channel_success(channel)?;
        session.data(channel, report.into_bytes())?;
        if command == "rekey" {
            session.initiate_rekey()?;
        }
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        self.channels.remove(&channel);
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // No shell here; only exec reports.
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let (Some(service), true) = (self.server.sftp.clone(), name == "sftp") else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        let Some(ssh_channel) = self.channels.remove(&channel) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        let spawned = tokio::process::Command::new(&service.program)
            .arg("-d")
            .arg(&service.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn();
        let mut child = match spawned {
            Ok(child) => child,
            Err(e) => {
                log::error!("could not start {}: {e}", service.program.display());
                session.channel_failure(channel)?;
                return Ok(());
            }
        };
        session.channel_success(channel)?;
        let (Some(mut stdin), Some(mut stdout)) = (child.stdin.take(), child.stdout.take()) else {
            return Ok(());
        };
        tokio::spawn(async move {
            let (mut from_client, mut to_client) = tokio::io::split(ssh_channel.into_stream());
            let upstream = async {
                let _ = tokio::io::copy(&mut from_client, &mut stdin).await;
                // the client closed the channel: let sftp-server see the end of its input
                drop(stdin);
            };
            let downstream = async {
                let _ = tokio::io::copy(&mut stdout, &mut to_client).await;
                let _ = to_client.shutdown().await;
            };
            tokio::join!(upstream, downstream);
            let _ = child.wait().await;
        });
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Only loopback, and only the ports the harness listed.
        let port = u16::try_from(port_to_connect).ok();
        let allowed = host_to_connect == "127.0.0.1"
            && port.is_some_and(|p| self.server.forward_ports.contains(&p));
        let Some(port) = port.filter(|_| allowed) else {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        let Ok(mut socket) = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await else {
            reply.reject(ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        };
        reply.accept().await;
        tokio::spawn(async move {
            let mut stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut socket).await;
        });
        Ok(())
    }
}
