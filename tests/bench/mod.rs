//! A helper in memory, a fake site, and a person who answers as told. This exe
//! also plays `hushkey run`, the program an agent starts, and hostile programs.

pub mod proxy;
pub mod real;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use bytes::Bytes;
use http_body_util::{BodyExt, StreamBody};
use hushkey::ask::{Person, Stop};
use hushkey::helper::{Helper, Order, Parts, Reply, ask};
use hushkey::roads::Roads;
use hushkey::site::{Answer as Said, Site, say};
use hushkey::vault::{Fail, Root, Rule, Standing, random_text};
use hushkey::window::{Answer, Question};
use hyper::Request;
use hyper::body::{Frame, Incoming};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

/// A program without a window, also when the tests run without a console.
pub fn quiet(program: impl AsRef<std::ffi::OsStr>) -> Command {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut command = Command::new(program);
    command.creation_flags(CREATE_NO_WINDOW);
    command
}

pub const OPENAI: &str = "sk-proj-REALREALREALREALREALREALREALREAL0001";
pub const ANTHROPIC: &str = "sk-ant-api03-REALREALREALREALREALREALREALREAL0002";
pub const GITHUB: &str = "ghp_REALREALREALREALREALREALREALREAL0003";
pub const PASSWORD: &str = "real pass/word 0004";
pub const NEWER: &str = "sk-proj-REALREALREALREALREALREALREALREAL0005";
const REAL: [&str; 5] = [OPENAI, ANTHROPIC, GITHUB, PASSWORD, NEWER];

pub fn rule(hosts: &[&str], places: &[&str], env: &str) -> Rule {
    let texts = |list: &[&str]| list.iter().map(|text| (*text).to_owned()).collect();
    Rule {
        hosts: texts(hosts),
        places: texts(places),
        env: env.into(),
        ..Rule::default()
    }
}

pub fn openai() -> Rule {
    Rule {
        base_env: Some("OPENAI_BASE_URL".into()),
        base_path: "/v1".into(),
        ..rule(&["api.openai.com"], &["bearer"], "OPENAI_API_KEY")
    }
}

/// Where the tests keep their files. Removed at the end.
pub struct Temp(pub PathBuf);

impl Temp {
    pub fn new() -> Self {
        let name = format!("hushkey-{}", random_text(8).unwrap());
        let path = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&path).unwrap();
        // Windows may answer with the long form of a short name.
        let path = std::fs::canonicalize(path).unwrap();
        Self(PathBuf::from(
            path.to_str().unwrap().trim_start_matches(r"\\?\"),
        ))
    }
    pub fn write(&self, name: &str, text: &str) -> PathBuf {
        let file = self.0.join(name);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, text).unwrap();
        file
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        until(Duration::from_secs(5), || {
            std::fs::remove_dir_all(&self.0).is_ok()
        });
    }
}

pub fn until(limit: Duration, mut check: impl FnMut() -> bool) -> bool {
    let begin = Instant::now();
    while begin.elapsed() < limit {
        if check() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

/// A person who says what the test tells them, as soon as it does.
#[derive(Default)]
pub struct Someone {
    answer: Mutex<Option<Answer>>,
    pub asked: Mutex<Vec<Question>>,
    pub closed: AtomicUsize,
    pub touches: AtomicUsize,
    pub hello: bool,
    kept: Mutex<HashMap<String, Root>>,
    pub export: bool,
    /// Answers also when nobody needs the answer any more.
    pub is_late: AtomicBool,
    /// Takes the finger away when Windows Hello asks.
    pub cancels: AtomicBool,
    /// Lets Windows Hello wait.
    pub is_slow: AtomicBool,
    /// Says yes to every change of a key.
    pub lets_change: AtomicBool,
    /// Windows for a new key that are open, until `stop` closes them.
    pub typing: AtomicUsize,
    stop: Mutex<Arc<Stop>>,
    /// What someone else writes to a file while a question is open.
    pub meanwhile: Mutex<Option<(PathBuf, Vec<u8>)>>,
}

impl Someone {
    pub fn says(&self, answer: impl Into<Option<Answer>>) {
        *self.answer.lock().unwrap() = answer.into();
    }
    pub fn times(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
    pub fn last(&self) -> Question {
        self.asked.lock().unwrap().last().expect("asked").clone()
    }
    fn lets_change(&self) -> bool {
        if let Some((file, bytes)) = self.meanwhile.lock().unwrap().take() {
            std::fs::write(file, bytes).unwrap();
        }
        let always = self.lets_change.load(Ordering::SeqCst);
        always || *self.answer.lock().unwrap() == Some(Answer::Once)
    }
}

impl Person for Someone {
    fn ask(&self, question: &Question, stop: &Stop) -> Answer {
        self.asked.lock().unwrap().push(question.clone());
        loop {
            if stop.is_set() && !self.is_late.load(Ordering::SeqCst) {
                self.closed.fetch_add(1, Ordering::SeqCst);
                return Answer::No;
            }
            if let Some(answer) = *self.answer.lock().unwrap() {
                return answer;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    fn has_hello(&self) -> bool {
        self.hello
    }
    fn account_only(&self) -> Result<bool, Fail> {
        Ok(true)
    }
    fn keeps_recovery_code(&self, _: &str) -> Result<bool, Fail> {
        Ok(true)
    }
    fn wrap(&self, name: &str, secret: &Root) -> Result<Vec<u8>, Fail> {
        let mut kept = self.kept.lock().unwrap();
        kept.insert(name.into(), secret.clone());
        Ok(Vec::new())
    }
    fn unwrap(&self, name: &str, _: &[u8], _: &str) -> Result<Root, Fail> {
        self.touches.fetch_add(1, Ordering::SeqCst);
        let waits = || self.is_slow.load(Ordering::SeqCst);
        until(Duration::from_secs(30), || !waits());
        match self.cancels.load(Ordering::SeqCst) {
            true => Err("Windows Hello was canceled.".into()),
            false => Ok(self.kept.lock().unwrap()[name].clone()),
        }
    }
    fn type_in(&self, _: &str) -> Result<Zeroizing<String>, Fail> {
        let stop = self.stop.lock().unwrap().clone();
        self.typing.fetch_add(1, Ordering::SeqCst);
        until(Duration::from_secs(30), || stop.is_set());
        self.typing.fetch_sub(1, Ordering::SeqCst);
        Err(hushkey::window::CLOSED.into())
    }
    fn until(&self, stop: &Arc<Stop>) -> Option<Arc<dyn Person>> {
        *self.stop.lock().unwrap() = stop.clone();
        None
    }
    fn may_export(&self, _: &str, _: bool) -> Result<bool, Fail> {
        Ok(self.export)
    }
    fn may_delete(&self, _: &str, _: bool) -> Result<bool, Fail> {
        Ok(self.lets_change())
    }
    fn may_put_back(&self, _: &hushkey::vault::Change) -> Result<bool, Fail> {
        Ok(*self.answer.lock().unwrap() == Some(Answer::Once))
    }
}

pub struct Bench {
    pub temp: Temp,
    pub home: PathBuf,
    pub site: Site,
    pub roads: Roads,
    pub person: Arc<Someone>,
    pub pipe: String,
    pub helper: Option<Helper>,
    pub log: Arc<Mutex<Vec<Value>>>,
}

impl Bench {
    /// A vault with an OpenAI key, and a person who says yes once.
    pub fn new() -> Self {
        let bench = Self::with(false);
        bench.add("OPENAI_API_KEY", OPENAI, openai());
        bench.person.says(Answer::Once);
        bench
    }

    pub fn with(hello: bool) -> Self {
        let temp = Temp::new();
        let home = temp.0.join("home");
        let log: Arc<Mutex<Vec<Value>>> = Arc::default();
        let events = log.clone();
        let own = Arc::new(OnceLock::new());
        let itself = own.clone();
        let site = Site::start(
            &[
                "localhost",
                "api.openai.com",
                "api.anthropic.com",
                "api.github.com",
                "github.com",
                "evil.example",
            ],
            move |request| site(request, events.clone(), *itself.wait()),
        );
        let site = site.unwrap();
        own.set(site.address).unwrap();
        let person = Arc::new(Someone {
            hello,
            export: hello,
            ..Someone::default()
        });
        let mut bench = Self {
            pipe: format!(r"\\.\pipe\hushkey-test-{}", random_text(16).unwrap()),
            helper: None,
            temp,
            home,
            roads: site.roads().unwrap(),
            site,
            person,
            log,
        };
        bench.start();
        bench
    }

    pub fn parts(&self) -> Parts {
        Parts {
            home: self.home.clone(),
            roads: self.roads.clone(),
            person: self.person.clone(),
            rule: |_, value| value.starts_with("sk-proj-").then(openai),
        }
    }

    pub fn start(&mut self) {
        self.helper = None;
        let mut helper = Err("not tried".into());
        // A helper that was just dropped still closes its pipe.
        until(Duration::from_secs(5), || {
            helper = Helper::start(self.parts(), &self.pipe);
            helper.is_ok()
        });
        self.helper = Some(helper.unwrap());
    }

    pub fn order(&self, order: Order) -> Result<Reply, Fail> {
        ask(&self.pipe, order)
    }

    pub fn add(&self, name: &str, value: &str, rule: Rule) {
        let added = self.order(Order::Add {
            name: name.into(),
            value: Some(value.to_owned().into()),
            random: false,
            rule: Some(rule),
            provider: None,
        });
        assert!(matches!(added.unwrap(), Reply::Done));
    }

    pub fn add_password(&self) {
        let handed_over = Rule {
            standing: Standing::HandedOver,
            ..rule(&[], &[], "DB_PASSWORD")
        };
        self.add("DB_PASSWORD", PASSWORD, handed_over);
    }

    /// `hushkey run` in `folder`, with a clean set of proxy variables.
    pub fn command(&self, folder: &Path, with: &[&str], command: &[&str]) -> Command {
        let mut run = quiet(me());
        run.env("USERPROFILE", self.temp.0.join("profile"))
            .env("APPDATA", self.temp.0.join("appdata"));
        run.arg("run").arg(&self.pipe);
        for name in with {
            run.args(["--with", name]);
        }
        run.arg("--").args(command).current_dir(folder);
        run.stdin(Stdio::null());
        for (name, _) in std::env::vars() {
            let upper = name.to_ascii_uppercase();
            let proxy = ["_PROXY", "_CA_CERTS", "_CERT_FILE", "_CA_BUNDLE"];
            let base = upper.ends_with("_BASE_URL") || upper.ends_with("_API_KEY");
            if base || proxy.iter().any(|end| upper.ends_with(end)) {
                run.env_remove(name);
            }
        }
        run
    }

    /// A project whose `.env` names these keys.
    pub fn project(&self, name: &str, env: &str) -> PathBuf {
        self.temp.write(&format!("{name}/.env"), env);
        self.temp.0.join(name)
    }

    /// Runs the agent's program with these steps and returns what it saw.
    pub fn agent(&self, folder: &Path, steps: Value) -> Vec<Value> {
        let steps = steps.to_string();
        let output = self
            .command(folder, &[], &[me_text(), "agent", &steps])
            .output()
            .unwrap();
        seen(&output)
    }

    /// One project with the OpenAI key, and these steps in it.
    pub fn simple(&self, steps: Value) -> Vec<Value> {
        let folder = self.project("shop", "OPENAI_API_KEY=hushkey:OPENAI_API_KEY");
        self.agent(&folder, steps)
    }

    pub fn arrived(&self) -> Vec<Value> {
        std::mem::take(&mut *self.log.lock().unwrap())
    }
}

/// The same command with the rights of a normal terminal.
pub fn ordinary(command: &Command) -> Command {
    let mut ordinary = quiet(me());
    ordinary.arg("ordinary").args(command.get_args());
    ordinary.current_dir(command.get_current_dir().unwrap());
    for (name, _) in command.get_envs().filter(|(_, value)| value.is_none()) {
        ordinary.env_remove(name);
    }
    ordinary.stdin(Stdio::null());
    ordinary
}

pub fn me() -> PathBuf {
    std::env::current_exe().unwrap()
}

pub fn me_text() -> &'static str {
    static ME: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| me().to_str().unwrap().to_owned());
    &ME
}

pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
}

/// What the agent's program printed. A real key in there fails every test.
pub fn seen(output: &Output) -> Vec<Value> {
    let (out, err) = (text(&output.stdout), text(&output.stderr));
    for real in REAL {
        assert!(!out.contains(real) && !err.contains(real), "a key got out");
    }
    serde_json::from_str(&out).unwrap_or_else(|_| panic!("said {out} and {err}"))
}

pub fn get(path: &str) -> Value {
    json!({ "path": path, "headers": { "authorization": "Bearer $OPENAI_API_KEY" } })
}

/// The same request through the proxy instead of the local address.
pub fn far(host: &str, path: &str, headers: Value) -> Value {
    json!({ "host": host, "path": path, "headers": headers })
}

// The site.

fn kind(text: &str) -> &'static str {
    let plain = text.split_once(' ').map_or(text, |(_, rest)| rest);
    let login = B64.decode(plain).ok();
    let login = login.and_then(|b| String::from_utf8(b).ok());
    let login = login.unwrap_or_default();
    let is = |key: &str| REAL.contains(&key) || login.split(':').any(|part| REAL.contains(&part));
    if is(plain) { "real" } else { "other" }
}

/// The site as an `https://` proxy. Every way through it leads back to it.
fn carry(request: Request<Incoming>, log: &Mutex<Vec<Value>>, own: SocketAddr) -> Said {
    let login = request.headers().get("proxy-authorization");
    log.lock().unwrap().push(json!({
        "through": request.uri().to_string(),
        "login": login.map(|login| text(login.as_bytes())),
    }));
    tokio::spawn(async move {
        let mut near = TokioIo::new(hyper::upgrade::on(request).await.unwrap());
        let mut far = tokio::net::TcpStream::connect(own).await.unwrap();
        tokio::io::copy_bidirectional(&mut near, &mut far).await
    });
    say(200, "")
}

async fn site(
    mut request: Request<Incoming>,
    log: Arc<Mutex<Vec<Value>>>,
    own: SocketAddr,
) -> Said {
    if request.method() == hyper::Method::CONNECT {
        return carry(request, &log, own);
    }
    let path = request.uri().path().to_owned();
    let header = |name: &str| {
        let value = request.headers().get(name)?;
        Some(value.to_str().ok()?.to_owned())
    };
    let sent = header("authorization").or_else(|| header("x-api-key"));
    let key = sent.as_deref().map_or("none", kind);
    let host = header("host").unwrap_or_default();
    let outside = request.headers().iter().any(|(name, value)| {
        let place = name == "authorization" || name == "x-api-key";
        !place && REAL.iter().any(|r| text(value.as_bytes()).contains(r))
    });
    let method = request.method().to_string();
    let note = |event: Value| log.lock().unwrap().push(event);
    let end = sent
        .as_deref()
        .and_then(|s| s.get(s.len().checked_sub(4)?..));
    note(json!({
        "host": host, "path": path, "method": method, "key": key, "end": end, "outside": outside,
    }));
    if path.ends_with("/info/refs") {
        return git(key);
    }
    if key != "real" {
        return say(401, r#"{"error":"wrong key"}"#);
    }
    let sent = sent.unwrap_or_default();
    let mut reply = match path.as_str() {
        "/v1/upload" => {
            let marker = header("x-marker");
            let (mut size, mut hash) = (
                0,
                aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256),
            );
            let mut body = request.into_body();
            while let Some(Ok(frame)) = body.frame().await {
                if let Some(data) = frame.data_ref() {
                    size += data.len();
                    hash.update(data);
                    // Tells the program that its first bytes are here.
                    if let Some(marker) = &marker {
                        std::fs::write(marker, "").unwrap();
                    }
                }
            }
            let sha = B64.encode(hash.finish());
            return say(200, json!({ "size": size, "sha": sha }).to_string());
        }
        "/v1/echo" => {
            let body = request.into_body().collect().await.unwrap().to_bytes();
            say(200, format!("you sent {sent} and {}", text(&body)))
        }
        "/v1/echo-base64" => say(200, B64.encode(sent)),
        "/v1/echo-header" => {
            let mut reply = say(200, "");
            reply
                .headers_mut()
                .insert("x-you-sent", sent.parse().unwrap());
            reply
        }
        "/v1/echo-gzip" | "/v1/echo-br" | "/v1/echo-zstd" | "/v1/echo-odd" => {
            let name = path.rsplit('-').next().unwrap();
            let body = packed(name, format!("you sent {sent}").as_bytes()).await;
            with(say(200, body), &[("content-encoding", name)])
        }
        "/v1/twice" | "/v1/twice-in-one-line" | "/v1/twice-on-the-way" => {
            let once = packed("gzip", format!("you sent {sent}").as_bytes()).await;
            let (twice, gzip) = (packed("gzip", &once).await, ("content-encoding", "gzip"));
            match path.as_str() {
                "/v1/twice" => with(say(200, twice), &[gzip, gzip]),
                "/v1/twice-in-one-line" => {
                    with(say(200, twice), &[("content-encoding", "gzip, gzip")])
                }
                _ => with(
                    say(200, twice),
                    &[gzip, ("transfer-encoding", "gzip, chunked")],
                ),
            }
        }
        "/v1/parts-gzip" | "/v1/parts-zstd" | "/v1/parts-gzip-cut" => {
            let name = path[10..].split('-').next().unwrap();
            let one = packed(name, b"one ").await;
            let mut two = packed(name, format!("you sent {sent}").as_bytes()).await;
            if path.ends_with("cut") {
                two.truncate(two.len() / 2);
            }
            with(say(200, [one, two].concat()), &[("content-encoding", name)])
        }
        "/v1/error" => {
            let mut reply = say(429, r#"{"error":"slow down"}"#);
            reply
                .headers_mut()
                .insert("retry-after", "7".parse().unwrap());
            reply
        }
        "/v1/to-other" => go("https://evil.example/steal"),
        "/v1/to-same" => go("https://api.openai.com/v1/json"),
        "/v1/to-path" => go("/v1/json?a=1#b"),
        "/v1/to-this-host" => go("//API.openai.com:443/v1/json"),
        "/v1/events" => events(log, 10, 60),
        "/v1/long-events" => events(log, 50, 60),
        "/v1/silent" => {
            tokio::time::sleep(Duration::from_secs(8)).await;
            say(200, "too late")
        }
        "/v1/endless" => events(log, usize::MAX, 10),
        "/v1/socket-extension" => with(
            socket(&mut request, sent),
            &[("sec-websocket-extensions", "permessage-deflate")],
        ),
        _ if path.starts_with("/v1/socket") => socket(&mut request, sent),
        _ => say(200, r#"{"ok":true}"#),
    };
    if path == "/v1/json" {
        let json = "application/json".parse().unwrap();
        reply.headers_mut().insert("content-type", json);
    }
    reply
}

fn with(mut reply: Said, headers: &[(&'static str, &str)]) -> Said {
    for (name, value) in headers {
        reply.headers_mut().append(*name, value.parse().unwrap());
    }
    reply
}

async fn packed(how: &str, text: &[u8]) -> Vec<u8> {
    use async_compression::tokio::write::{BrotliEncoder, GzipEncoder, ZstdEncoder};
    macro_rules! pack {
        ($encoder:ident) => {{
            let mut encoder = $encoder::new(Vec::new());
            encoder.write_all(text).await.unwrap();
            encoder.shutdown().await.unwrap();
            encoder.into_inner()
        }};
    }
    match how {
        "gzip" => pack!(GzipEncoder),
        "br" => pack!(BrotliEncoder),
        "zstd" => pack!(ZstdEncoder),
        _ => text.into(),
    }
}

fn go(to: &str) -> Said {
    with(say(302, ""), &[("location", to)])
}

fn events(log: Arc<Mutex<Vec<Value>>>, count: usize, ms: u64) -> Said {
    let (send, mut receive) = tokio::sync::mpsc::channel::<Bytes>(1);
    tokio::spawn(async move {
        for n in 0..count {
            let sent = send.send(format!("data: {n}\n\n").into()).await;
            let pause = tokio::time::sleep(Duration::from_millis(ms));
            let gone = async {
                if sent.is_ok() {
                    send.closed().await;
                }
            };
            tokio::select! {
                () = pause => {}
                () = gone => return log.lock().unwrap().push(json!({ "gone": n })),
            }
        }
    });
    let stream = futures_util::stream::poll_fn(move |cx| {
        let next = receive.poll_recv(cx);
        next.map(|data| data.map(|d| Ok::<_, Fail>(Frame::data(d))))
    });
    let mut reply = say(200, "");
    *reply.body_mut() = BodyExt::boxed(StreamBody::new(stream));
    reply
}

/// A WebSocket that repeats each message, after saying which key it was given.
/// The path says how it does that: in pieces, or in a way no host may.
fn socket(request: &mut Request<Incoming>, sent: String) -> Said {
    let compressed = request.headers().contains_key("sec-websocket-extensions");
    let how = request.uri().path().to_owned();
    let upgrade = hyper::upgrade::on(request);
    tokio::spawn(async move {
        let mut stream = TokioIo::new(upgrade.await.unwrap());
        let hello = format!("you sent {sent}, compressed {compressed}");
        let hello = match how.as_str() {
            "/v1/socket-in-pieces" => {
                let (one, two) = hello.split_at(30);
                let ping = vec![0x89, 0];
                [frame(0x01, one, false), ping, frame(0x80, two, false)].concat()
            }
            "/v1/socket-masked" => frame(0x81, &hello, true),
            "/v1/socket-reserved" => frame(0xC1, &hello, false),
            _ => frame(0x81, &hello, false),
        };
        stream.write_all(&hello).await.ok();
        while let Ok(message) = read_message(&mut stream).await {
            stream.write_all(&frame(0x81, &message, false)).await.ok();
        }
    });
    let upgrade = [("connection", "Upgrade"), ("upgrade", "websocket")];
    with(say(101, ""), &upgrade)
}

fn frame(first: u8, text: &str, masked: bool) -> Vec<u8> {
    let mut frame = vec![first, 126 | if masked { 0x80 } else { 0 }];
    frame.extend((text.len() as u16).to_be_bytes());
    if masked {
        frame.extend([0; 4]);
    }
    frame.extend(text.bytes());
    frame
}

/// The next message, put together from its pieces. Pings do not count.
async fn read_message(stream: &mut (impl AsyncReadExt + Unpin)) -> std::io::Result<String> {
    let mut message = Vec::new();
    loop {
        let (first, second) = (stream.read_u8().await?, stream.read_u8().await?);
        let length = match second & 0x7f {
            126 => stream.read_u16().await?,
            short => short.into(),
        };
        if second & 0x80 != 0 {
            stream.read_exact(&mut [0u8; 4]).await?;
        }
        let mut data = vec![0; length.into()];
        stream.read_exact(&mut data).await?;
        if first & 0x08 == 0 {
            message.extend(data);
            if first & 0x80 != 0 {
                return Ok(text(&message));
            }
        }
    }
}

/// The smallest answer `git ls-remote` accepts: one branch.
fn git(key: &str) -> Said {
    if key != "real" {
        let mut reply = say(401, "");
        let basic = "Basic realm=\"x\"".parse().unwrap();
        reply.headers_mut().insert("www-authenticate", basic);
        return reply;
    }
    let line = |text: &str| format!("{:04x}{text}", text.len() + 4);
    let branch = format!("{} refs/heads/main\0agent=fake\n", "1".repeat(40));
    let body = format!(
        "{}0000{}0000",
        line("# service=git-upload-pack\n"),
        line(&branch)
    );
    let mut reply = say(200, body);
    let kind = "application/x-git-upload-pack-advertisement"
        .parse()
        .unwrap();
    reply.headers_mut().insert("content-type", kind);
    reply
}

// The agent's program. It knows only its own environment.

pub async fn agent(steps: Vec<Value>) -> Vec<Value> {
    let mut seen = Vec::new();
    let mut together = Vec::new();
    for step in steps {
        if step["together"].as_bool() == Some(true) {
            together.push(tokio::spawn(one(step)));
        } else {
            for other in together.drain(..) {
                seen.push(other.await.unwrap());
            }
            seen.push(one(step).await);
        }
    }
    for other in together {
        seen.push(other.await.unwrap());
    }
    seen
}

fn filled(text: &str) -> String {
    let mut text = text.to_owned();
    let mut vars: Vec<(String, String)> = std::env::vars().collect();
    vars.sort_by_key(|(name, _)| std::cmp::Reverse(name.len()));
    for (name, value) in vars {
        text = text.replace(&format!("${name}"), &value);
    }
    text
}

trait Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Stream for T {}

async fn connect(host: Option<&str>) -> Result<Box<dyn Stream>, Fail> {
    let Some(host) = host else {
        let base = std::env::var("OPENAI_BASE_URL")?;
        let address = base[7..].split('/').next().unwrap().to_owned();
        return Ok(Box::new(tokio::net::TcpStream::connect(address).await?));
    };
    let proxy = std::env::var("HTTPS_PROXY")?;
    let mut stream = tokio::net::TcpStream::connect(&proxy[7..]).await?;
    let head = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
    stream.write_all(head.as_bytes()).await?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await?);
    }
    if !head.starts_with(b"HTTP/1.1 200") {
        let mut rest = String::new();
        stream.read_to_string(&mut rest).await?;
        return Err(format!("{} {rest}", text(&head)).into());
    }
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(std::env::var("SSL_CERT_FILE")?)? {
        roots.add(cert?)?;
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = ServerName::try_from(host.to_owned())?;
    Ok(Box::new(connector.connect(name, stream).await?))
}

async fn one(step: Value) -> Value {
    if let Some(path) = step["print"].as_str() {
        return filled(path).into();
    }
    if let Some(name) = step["has"].as_str() {
        return std::env::var_os(name).is_some().into();
    }
    if let Some(ms) = step["pause"].as_u64() {
        tokio::time::sleep(Duration::from_millis(ms)).await;
        return Value::Null;
    }
    if let Some(file) = step["wait_for"].as_str() {
        // A test that has failed never writes the file, and must still end.
        for _ in 0..3000 {
            if Path::new(file).exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        return Value::Null;
    }
    if let Some(file) = step["write"].as_str() {
        std::fs::write(file, filled(step["text"].as_str().unwrap_or(""))).unwrap();
        return Value::Null;
    }
    if let Some(command) = step["start"].as_array() {
        let words: Vec<String> = command
            .iter()
            .map(|w| filled(w.as_str().unwrap()))
            .collect();
        let mut child = quiet(&words[0]);
        child.args(&words[1..]);
        if step["leave"].as_bool() == Some(true) {
            child
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            // It is meant to outlive this program.
            std::mem::forget(child.spawn().unwrap());
            return Value::Null;
        }
        let output = child.output().unwrap();
        return json!({ "out": text(&output.stdout), "err": text(&output.stderr) });
    }
    let limit = Duration::from_secs(if step["message"].is_string() { 10 } else { 600 });
    match tokio::time::timeout(limit, request(&step)).await {
        Ok(Ok(reply)) => reply,
        Ok(Err(error)) => json!({ "failed": error.to_string() }),
        Err(_) => json!({ "waited": limit.as_secs() }),
    }
}

async fn request(step: &Value) -> Result<Value, Fail> {
    let host = step["host"].as_str();
    let stream = connect(host).await?;
    let (mut send, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    let connection = tokio::spawn(connection.with_upgrades());

    let path = step["path"].as_str().unwrap_or("/v1/json");
    let (path, own_host) = match host {
        Some(host) => (path.to_owned(), host.to_owned()),
        None => {
            let base = std::env::var("OPENAI_BASE_URL")?;
            let (address, prefix) = base[7..].split_once('/').unwrap();
            let name = step["name"].as_str();
            let name = name.unwrap_or(prefix.split('/').next().unwrap());
            (format!("/{name}{path}"), address.to_owned())
        }
    };
    let mut builder = Request::builder()
        .method(step["method"].as_str().unwrap_or("GET"))
        .uri(path)
        .header("host", step["says_host"].as_str().unwrap_or(&own_host));
    for (name, value) in step["headers"].as_object().into_iter().flatten() {
        let value = filled(value.as_str().unwrap());
        let value = match value.strip_prefix("Basic ") {
            Some(login) => format!("Basic {}", B64.encode(login)),
            None => value,
        };
        builder = builder.header(name, value);
    }
    if let Some(message) = step["message"].as_str() {
        builder = builder
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-extensions", "permessage-deflate");
        let mut reply = send.send_request(builder.body(body(Vec::new()))?).await?;
        let status = reply.status().as_u16();
        if status != 101 {
            return Ok(json!({ "status": status }));
        }
        let mut stream = TokioIo::new(hyper::upgrade::on(&mut reply).await?);
        let first = read_message(&mut stream).await?;
        stream
            .write_all(&frame(0x81, &filled(message), true))
            .await?;
        let second = read_message(&mut stream).await?;
        if let Some(open) = step["until_end"].as_str() {
            std::fs::write(open, "")?;
            let ended = read_message(&mut stream).await.is_err();
            return Ok(json!({ "ended": ended }));
        }
        return Ok(json!({ "status": status, "messages": [first, second] }));
    }

    let mut sha = Value::Null;
    let mut chunks = Vec::new();
    if let Some(size) = step["upload"].as_u64() {
        // A pattern that no buffer size divides.
        let data: Vec<u8> = (0..size).map(|n| (n % 251) as u8).collect();
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &data);
        sha = B64.encode(digest).into();
        chunks = data
            .chunks(1024 * 1024)
            .map(Bytes::copy_from_slice)
            .collect();
    } else if let Some(text) = step["body"].as_str() {
        chunks.push(filled(text).into());
    }
    let marker = step["headers"]["x-marker"].as_str().map(PathBuf::from);
    let body = match marker {
        None if step["pause_between"].is_u64() => {
            slow_body(chunks, step["pause_between"].as_u64().unwrap())
        }
        None => body(chunks),
        Some(marker) => body_in_two(chunks, marker),
    };
    let begin = Instant::now();
    let reply = send.send_request(builder.body(body)?).await?;
    let status = reply.status().as_u16();
    let headers: serde_json::Map<String, Value> = reply
        .headers()
        .iter()
        .map(|(name, value)| (name.to_string(), text(value.as_bytes()).into()))
        .collect();
    let (mut data, mut times) = (Vec::new(), Vec::new());
    let mut cut = false;
    let mut body = reply.into_body();
    while let Some(frame) = body.frame().await {
        let Ok(frame) = frame else {
            cut = true;
            break;
        };
        data.extend_from_slice(frame.data_ref().unwrap_or(&Bytes::new()));
        times.push(begin.elapsed().as_millis() as u64);
        if step["cancel"].as_bool() == Some(true) {
            connection.abort();
            return Ok(json!({ "status": status, "canceled": true }));
        }
    }
    Ok(json!({
        "status": status, "headers": headers, "body": text(&data), "times": times,
        "sha": sha, "cut": cut,
    }))
}

type Body = http_body_util::combinators::BoxBody<Bytes, Fail>;

fn body(chunks: Vec<Bytes>) -> Body {
    let frames = chunks.into_iter().map(|c| Ok::<_, Fail>(Frame::data(c)));
    BodyExt::boxed(StreamBody::new(futures_util::stream::iter(frames)))
}

/// One piece after the other, with a pause after each.
fn slow_body(chunks: Vec<Bytes>, ms: u64) -> Body {
    use futures_util::StreamExt;
    let stream = futures_util::stream::iter(chunks).then(move |chunk| async move {
        tokio::time::sleep(Duration::from_millis(ms)).await;
        Ok::<_, Fail>(Frame::data(chunk))
    });
    BodyExt::boxed(StreamBody::new(SyncStream(std::sync::Mutex::new(
        Box::pin(stream),
    ))))
}

/// The second half is sent only when the site has seen the first.
fn body_in_two(mut first: Vec<Bytes>, marker: PathBuf) -> Body {
    let second = first.split_off(first.len() / 2);
    let wait = futures_util::stream::once(async move {
        let begin = Instant::now();
        while !marker.exists() {
            if begin.elapsed() > Duration::from_secs(20) {
                return Err(Fail::from("the upload was stored on the way"));
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        Ok(Frame::data(Bytes::new()))
    });
    let frames = |chunks: Vec<Bytes>| {
        let frames = chunks.into_iter().map(|c| Ok::<_, Fail>(Frame::data(c)));
        futures_util::stream::iter(frames)
    };
    use futures_util::StreamExt;
    let stream = frames(first).chain(wait).chain(frames(second));
    // `once` holds a future that may not move between threads by itself.
    BodyExt::boxed(StreamBody::new(SyncStream(std::sync::Mutex::new(
        Box::pin(stream),
    ))))
}

struct SyncStream<S>(std::sync::Mutex<std::pin::Pin<Box<S>>>);

impl<S: futures_util::Stream> futures_util::Stream for SyncStream<S> {
    type Item = S::Item;
    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<S::Item>> {
        self.0.lock().unwrap().as_mut().poll_next(cx)
    }
}
