//! The local process that holds keys. It opens one gate per command and closes
//! it when the command ends or its connection breaks.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::{
    Engine,
    engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD},
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};

use crate::cert::SessionCa;
use crate::gate::{Fake, Gate, Upstream, serve, upstream};
use crate::socket::LocalSocket;
use crate::swap::{Grant, Place, make_stand_in};
use crate::vault::{Fail, Vault};

#[derive(Deserialize, Serialize)]
pub struct Ask {
    pub keys: Vec<String>,
    pub only: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Answer {
    Env(Vec<(String, String)>),
    Error(String),
}

struct Opened {
    gate: Arc<Gate>,
    listener: TcpListener,
    socket: LocalSocket,
    env: Vec<(String, String)>,
    _folder: Folder,
}

struct Helper {
    vault: PathBuf,
    upstream: Upstream,
    sessions: PathBuf,
    fake: Fake,
}

/// Removes a session's files however the session ends.
struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

pub async fn run(
    pipe: &str,
    vault: PathBuf,
    sessions: PathBuf,
    root: Option<&Path>,
    fake: Fake,
) -> Result<(), Fail> {
    let helper = Arc::new(Helper {
        vault,
        upstream: upstream(root, fake)?,
        sessions,
        fake,
    });
    let mut options = ServerOptions::new();
    options.reject_remote_clients(true);
    let mut next = options.clone().first_pipe_instance(true).create(pipe)?;
    println!("ready");
    loop {
        next.connect().await?;
        let client = std::mem::replace(&mut next, options.create(pipe)?);
        let helper = helper.clone();
        tokio::spawn(async move { helper.command(client).await });
    }
}

impl Helper {
    async fn command(&self, client: NamedPipeServer) -> Result<(), Fail> {
        let (read, mut write) = tokio::io::split(client);
        let mut read = BufReader::new(read);
        let mut line = String::new();
        (&mut read).take(64 * 1024).read_line(&mut line).await?;
        let opened = match serde_json::from_str::<Ask>(&line) {
            Ok(ask) => self.open(ask).await,
            Err(error) => Err(error.into()),
        };
        let Opened {
            gate,
            listener,
            socket,
            env,
            _folder,
        } = match opened {
            Ok(opened) => opened,
            Err(error) => {
                let answer = serde_json::to_string(&Answer::Error(error.to_string()))?;
                return Ok(write.write_all(format!("{answer}\n").as_bytes()).await?);
            }
        };
        let answer = serde_json::to_string(&Answer::Env(env))?;
        write.write_all(format!("{answer}\n").as_bytes()).await?;

        // The gate lives exactly as long as this connection. A line means the
        // command ended; an error or the end of the stream means it was killed.
        let mut ended = [0u8; 1];
        tokio::select! {
            () = serve(listener, socket, gate) => {}
            _ = read.read(&mut ended) => {}
        }
        // `serve` was dropped above: the port is closed before this reply.
        write.write_all(b"ended\n").await.ok();
        Ok(())
    }

    async fn open(&self, ask: Ask) -> Result<Opened, Fail> {
        let vault = Vault::load(&self.vault)?;
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();

        let mut env = Vec::new();
        let mut grants = Vec::new();
        for name in &ask.keys {
            let real = vault.open(name)?;
            let rule = &vault.keys[name].rule;
            let stand_in = make_stand_in(&real);
            env.push((rule.env.clone(), stand_in.clone()));
            if let Some(base) = &rule.base_env {
                env.push((
                    base.clone(),
                    format!("http://127.0.0.1:{port}/{name}{}", rule.base_path),
                ));
            }
            let places = rule
                .places
                .iter()
                .map(|p| Place::parse(p).ok_or_else(|| format!("unknown place '{p}'")));
            grants.push(Grant {
                name: name.clone(),
                real,
                stand_in,
                hosts: rule.hosts.clone(),
                places: places.collect::<Result<_, _>>()?,
            });
        }

        let ca = SessionCa::new(
            grants
                .iter()
                .flat_map(|g| g.hosts.iter().map(String::as_str)),
        )?;
        let mut id = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut id)
            .map_err(|_| "no random source")?;
        let folder = Folder(self.sessions.join(URL_SAFE_NO_PAD.encode(id)));
        std::fs::create_dir_all(&folder.0)?;
        env.extend(trust(&folder.0, &ca, port, &grants)?);
        let socket = folder.0.join("gh.sock");
        std::fs::write(
            folder.0.join("config.yml"),
            format!("http_unix_socket: '{}'\n", socket.display()),
        )?;
        env.push(("GH_CONFIG_DIR".into(), folder.0.display().to_string()));
        let socket = LocalSocket::bind(&socket)?;
        let gate = Gate {
            grants,
            ca,
            upstream: self.upstream.clone(),
            port,
            only: ask.only,
            fake: self.fake,
        };
        Ok(Opened {
            gate: Arc::new(gate),
            listener,
            socket,
            env,
            _folder: folder,
        })
    }
}

/// Settings that make only this command trust the session certificate.
fn trust(
    folder: &Path,
    ca: &SessionCa,
    port: u16,
    grants: &[Grant],
) -> Result<Vec<(String, String)>, Fail> {
    let text = |p: PathBuf| p.to_string_lossy().replace('\\', "/");
    let (one, all) = (folder.join("ca.pem"), folder.join("bundle.pem"));
    std::fs::write(&one, ca.pem())?;
    std::fs::write(&all, ca.bundle())?;
    let (one, all) = (text(one), text(all));
    std::fs::write(
        folder.join(".curlrc"),
        format!("cacert = \"{all}\"\nssl-revoke-best-effort\n"),
    )?;
    let proxy = format!("http://127.0.0.1:{port}");
    let mut env: Vec<(String, String)> = [
        ("HTTPS_PROXY", proxy.as_str()),
        ("NO_PROXY", "127.0.0.1,localhost"),
        ("NODE_EXTRA_CA_CERTS", &one),
        ("NODE_USE_ENV_PROXY", "1"),
        ("SSL_CERT_FILE", &all),
        ("REQUESTS_CA_BUNDLE", &all),
        ("CURL_CA_BUNDLE", &all),
        ("CURL_HOME", &text(folder.to_owned())),
    ]
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .to_vec();

    let mut git = vec![
        ("http.sslBackend".to_owned(), "openssl".to_owned()),
        ("http.sslCAInfo".to_owned(), all),
    ];
    for grant in grants.iter().filter(|g| g.places.contains(&Place::Basic)) {
        let login = B64.encode(format!("x-access-token:{}", grant.stand_in));
        for host in &grant.hosts {
            git.push((
                format!("http.https://{host}/.extraHeader"),
                format!("Authorization: Basic {login}"),
            ));
        }
    }
    env.push(("GIT_CONFIG_COUNT".into(), git.len().to_string()));
    for (n, (key, value)) in git.into_iter().enumerate() {
        env.push((format!("GIT_CONFIG_KEY_{n}"), key));
        env.push((format!("GIT_CONFIG_VALUE_{n}"), value));
    }
    Ok(env)
}
