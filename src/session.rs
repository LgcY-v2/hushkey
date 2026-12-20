//! One `hushkey run`: its keys, its gate, and what its program is told.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use zeroize::Zeroizing;

use crate::ask::{Desk, Refusal, Slot, file_name, lock};
use crate::cert::SessionCa;
use crate::gate::Gate;
use crate::helper::Office;
use crate::socket::{self, LocalSocket};
use crate::swap::{Grant, Place, make_stand_in};
use crate::vault::{Allowed, Entry, Fail, Rule, Standing, random_text};
use crate::who::{self, Job, Process};
use crate::window::{self, Question};

#[derive(Deserialize, Serialize)]
pub struct RunOrder {
    /// Keys the run may use.
    pub names: Vec<String>,
    /// More of them, which only files in folders below name. Nobody needs their real
    /// value when the run begins.
    pub below: Vec<String>,
    /// Those that the person chose with `--with`.
    pub with: Vec<String>,
    /// Sites where the program signs in by itself. Other keys for them work for what
    /// it starts, and its own connections are left alone.
    pub signs_in: Vec<String>,
    pub program: PathBuf,
    /// For the window, when a key is handed over before the program begins.
    pub arguments: String,
    pub folder: String,
    /// Name of the job that holds everything the run starts.
    pub job: String,
    /// The person's own proxy, and the hosts they reach without it.
    pub proxy: String,
    pub no_proxy: String,
}

impl RunOrder {
    /// Whether a key would stand in the way of the program's own sign-in.
    fn leaves_alone(&self, name: &String, rule: &Rule) -> bool {
        let is_its_site = |host: &String| self.signs_in.contains(host);
        !self.with.contains(name) && rule.hosts.iter().any(is_its_site)
    }
}

/// What `hushkey run` gives to the program.
#[derive(Default, Deserialize, Serialize)]
pub struct Opened {
    /// Key names and what stands in for them.
    pub values: Vec<(String, Zeroizing<String>)>,
    /// The ones among them whose real value the program gets.
    pub handed_over: Vec<String>,
    /// Variables for the stand-ins, for keys that nothing in the folder names.
    pub vars: Vec<(String, String)>,
    /// Address variables. A value the person set themselves wins.
    pub addresses: Vec<(String, String)>,
    pub env: Vec<(String, String)>,
    /// Git settings, which Git reads as a numbered list.
    pub git: Vec<(String, String)>,
    /// Certificate files that the person's own may be added to.
    pub trust: Vec<PathBuf>,
    pub missing: Vec<String>,
    pub without_site: Vec<String>,
    /// Those of `below` whose real value a program needs.
    pub out_of_reach: Vec<String>,
}

pub struct Session {
    pub gate: Arc<Gate>,
    pub listener: TcpListener,
    pub socket: Option<LocalSocket>,
    pub slots: Slots,
    pub folder: Folder,
}

impl Session {
    pub async fn open(
        office: &Office,
        order: RunOrder,
        id: u32,
    ) -> Result<(Opened, Self), Refusal> {
        let failed = |error: Fail| Refusal::Failed(error.to_string());
        let mut reply = Opened::default();
        let mut entries = Vec::new();
        if !order.names.is_empty() || !order.below.is_empty() {
            let mut file = lock(&office.desk.vault).file().map_err(failed)?;
            for name in order.names.iter().chain(&order.below) {
                let is_below = order.below.contains(name);
                match file.keys.remove(name) {
                    None => reply.missing.push(name.clone()),
                    Some(entry) if is_below && entry.rule.standing == Standing::HandedOver => {
                        reply.out_of_reach.push(name.clone());
                    }
                    Some(entry) if entry.rule.standing == Standing::NoSite => {
                        reply.without_site.push(name.clone());
                    }
                    Some(entry) => {
                        reply.vars.push((entry.rule.env.clone(), name.clone()));
                        entries.push((name.clone(), entry));
                    }
                }
            }
        }
        for (name, entry) in &entries {
            if entry.rule.standing == Standing::HandedOver {
                let real = hand_over(&office.desk, name, entry, &order).await?;
                reply.values.push((name.clone(), real));
                reply.handed_over.push(name.clone());
            }
        }
        entries.retain(|(_, entry)| entry.rule.standing == Standing::StandIn);
        let session = Self::make(office, &order, id, &entries).await;
        let mut session = session.map_err(failed)?;

        let gate = &session.gate;
        for (grant, (name, entry)) in gate.run.grants.iter().zip(&entries) {
            let value = grant.stand_in.clone().into();
            reply.values.push((name.clone(), value));
            if let Some(base) = &entry.rule.base_env
                && !order.leaves_alone(name, &entry.rule)
                && !order.below.contains(name)
            {
                let (port, path) = (gate.port, &entry.rule.base_path);
                let address = format!("http://127.0.0.1:{port}/{name}{path}");
                reply.addresses.push((base.clone(), address));
            }
        }
        session.write_trust(&mut reply).map_err(failed)?;
        Ok((reply, session))
    }

    async fn make(
        office: &Office,
        order: &RunOrder,
        id: u32,
        entries: &[(String, Entry)],
    ) -> Result<Self, Fail> {
        let job = Job::named(&order.job)
            .map_err(|error| format!("The helper could not look into this run ({error})."))?;
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();
        let (mut grants, mut slots) = (Vec::new(), Vec::new());
        for (name, entry) in entries {
            let rule = &entry.rule;
            let places = rule.places.iter().filter_map(|p| Place::parse(p));
            grants.push(Grant {
                name: name.clone(),
                stand_in: make_stand_in(entry.start(), entry.length),
                hosts: rule.hosts.clone(),
                places: places.collect(),
                read_only: rule.read_only,
            });
            let one = |host: &String| office.desk.slot(name, host, rule);
            slots.extend(rule.hosts.iter().map(one));
        }
        let hosts = grants.iter().flat_map(|g| &g.hosts);
        let ca = SessionCa::new(hosts.clone().map(String::as_str))?;
        let folder = Folder(office.runs.join(random_text(8)?));
        std::fs::create_dir_all(&folder.0)?;

        let signs_in = entries.iter().enumerate();
        let signs_in = signs_in.filter(|(_, (name, entry))| order.leaves_alone(name, &entry.rule));
        let run = Run {
            desk: office.desk.clone(),
            id,
            job,
            program: order.program.clone(),
            folder: order.folder.clone(),
            signs_in: signs_in.map(|(n, _)| n).collect(),
            grants,
            slots: slots.clone(),
            started: OnceLock::new(),
        };
        // Without keys the program does not come this way.
        let proxy = if entries.is_empty() { "" } else { &order.proxy };
        let roads = office.roads.through(proxy, &order.no_proxy)?;
        let gate = Arc::new(Gate {
            run,
            ca,
            upstream: roads.upstream(),
            roads,
            port,
        });
        Ok(Self {
            gate,
            listener,
            socket: None,
            slots: Slots(slots),
            folder,
        })
    }

    /// Settings that make only this run trust its certificate.
    fn write_trust(&mut self, reply: &mut Opened) -> Result<(), Fail> {
        let (folder, gate) = (&self.folder.0, &self.gate);
        let grants = &gate.run.grants;
        if grants.is_empty() {
            return Ok(());
        }
        let text = |path: &Path| path.to_string_lossy().replace('\\', "/");
        let (one, all) = (folder.join("ca.pem"), folder.join("bundle.pem"));
        std::fs::write(&one, gate.ca.pem())?;
        std::fs::write(&all, format!("{}{}", gate.ca.pem(), gate.roads.pem))?;
        reply.trust = vec![one.clone(), all.clone()];
        let (one, all) = (text(&one), text(&all));
        let curl = format!("cacert = \"{all}\"\nssl-revoke-best-effort\n");
        std::fs::write(folder.join(".curlrc"), curl)?;
        let mut set = |name: &str, value: &str| reply.env.push((name.into(), value.into()));
        let address = format!("http://127.0.0.1:{}", gate.port);
        set("HTTPS_PROXY", &address);
        // With the name of a key behind it, it leads to the site of that key. For
        // programs that take no certificate from a variable.
        set("HUSHKEY_URL", &address);
        set("NO_PROXY", "127.0.0.1,localhost");
        set("NODE_EXTRA_CA_CERTS", &one);
        set("NODE_USE_ENV_PROXY", "1");
        set("SSL_CERT_FILE", &all);
        set("REQUESTS_CA_BUNDLE", &all);
        set("CURL_CA_BUNDLE", &all);
        set("CURL_HOME", &text(folder));
        let mut hosts = grants.iter().flat_map(|grant| &grant.hosts);
        if hosts.any(|host| host.contains("github")) {
            // `gh` accepts no certificate from a variable, so it gets a socket.
            // If Windows cannot make one here, only `gh` fails.
            let path = socket::path_in(folder);
            let quoted = path.display().to_string().replace('\'', "''");
            let config = format!("http_unix_socket: '{quoted}'\n");
            std::fs::write(folder.join("config.yml"), config)?;
            set("GH_CONFIG_DIR", &folder.display().to_string());
            self.socket = LocalSocket::bind(&path).ok();
        }
        for grant in grants.iter().filter(|g| g.places.contains(&Place::Basic)) {
            let login = B64.encode(format!("x-access-token:{}", grant.stand_in));
            for host in &grant.hosts {
                let header = format!("http.https://{host}/.extraHeader");
                let login = format!("Authorization: Basic {login}");
                reply.git.push((header, login));
            }
        }
        if !reply.git.is_empty() {
            let mut set = |name: &str, value: &str| reply.git.push((name.into(), value.into()));
            set("http.sslBackend", "openssl");
            set("http.sslCAInfo", &all);
        }
        Ok(())
    }
}

/// A key that cannot be swapped needs a yes before the program begins.
async fn hand_over(
    desk: &Arc<Desk>,
    name: &str,
    entry: &Entry,
    order: &RunOrder,
) -> Result<Zeroizing<String>, Refusal> {
    let slot = desk.slot(name, "", &entry.rule);
    let _ends_with_the_command = Slots(vec![slot.clone()]);
    let (own_desk, own_slot) = (desk.clone(), slot.clone());
    let (program, folder) = (order.program.clone(), order.folder.clone());
    let arguments = order.arguments.clone();
    let question = move || {
        let signer = who::signer(&program);
        let identity = identity(&program, signer.as_deref());
        let scope = own_desk.scope(&own_slot, &folder, identity)?;
        let question = Question {
            asker: who::agent(&program).map(Into::into),
            signer,
            program: program.display().to_string(),
            args: who::shown_arguments(&arguments),
            key: own_slot.key.clone(),
            host: String::new(),
            folder,
            standing: own_slot.standing,
            waiting: 0,
        };
        Ok((question, scope))
    };
    desk.key(&slot, question).await
}

/// How a remembered yes knows a program again.
fn identity(program: &Path, signer: Option<&str>) -> String {
    format!("{} ({})", program.display(), signer.unwrap_or("not signed"))
}

/// Who belongs to a run, and the keys they may ask for.
pub struct Run {
    desk: Arc<Desk>,
    /// The `hushkey run` process.
    id: u32,
    job: Job,
    program: PathBuf,
    folder: String,
    signs_in: Vec<usize>,
    pub grants: Vec<Grant>,
    slots: Vec<Arc<Slot>>,
    started: OnceLock<Started>,
}

/// The program the run was given, as Windows sees it.
#[derive(Clone)]
struct Started {
    image: PathBuf,
    identity: String,
    name: String,
}

impl Run {
    pub fn has(&self, process: &Process) -> bool {
        self.job.has(process)
    }

    /// Whether this is the agent itself on its way to the service it signs in
    /// to. That connection stays its own, unread.
    pub fn signs_in(&self, host: &str, asking: &Process) -> bool {
        let mut own = false;
        for (n, grant) in self.grants.iter().enumerate() {
            if grant.hosts.iter().any(|h| h == host) {
                own = self.signs_in.contains(&n);
                if !own {
                    break;
                }
            }
        }
        let same = |started: Started| asking.path().is_some_and(|path| path == started.image);
        own && self.started().is_ok_and(same)
    }

    pub async fn key(
        &self,
        grant: usize,
        host: &str,
        asking: &Process,
    ) -> Result<Zeroizing<String>, Refusal> {
        let key = &self.grants[grant].name;
        let mut slots = self.slots.iter();
        let slot = slots.find(|slot| slot.key == *key && slot.host == host);
        let slot = slot.expect("one for each site of each key");
        if slot.standing != window::Standing::EveryTime {
            return self.desk.key(slot, self.question(slot, asking)).await;
        }
        // Each request of such a key has a question of its own, which ends with it.
        let slot = self.desk.slot(key, host, &slot.rule);
        let _ends_with_the_request = Slots(vec![slot.clone()]);
        self.desk.key(&slot, self.question(&slot, asking)).await
    }

    /// Names every key that is replaced or forgotten from now on.
    pub fn changes(&self) -> broadcast::Receiver<String> {
        self.desk.changes()
    }

    fn question(
        &self,
        slot: &Arc<Slot>,
        asking: &Process,
    ) -> impl FnOnce() -> Result<(Question, Allowed), Fail> + Send + 'static {
        let (asking, started) = (asking.id, self.started());
        let (desk, slot, folder) = (self.desk.clone(), slot.clone(), self.folder.clone());
        move || {
            let ended = "The program that asked has ended.";
            let asking = Process::open(asking).ok_or(ended)?;
            let program = asking.path().ok_or(ended)?;
            let shown = program.display().to_string();
            let line = asking.command_line().unwrap_or_default();
            let started = started?;
            let scope = desk.scope(&slot, &folder, started.identity)?;
            let question = Question {
                // "This project" remembers the program of the run, so the
                // window names that one and not some other program in between.
                asker: (started.image != program || started.name != file_name(&shown))
                    .then_some(started.name),
                signer: who::signer(&program),
                program: shown,
                args: who::shown_arguments(who::without_program(&line)),
                key: slot.key.clone(),
                host: slot.host.clone(),
                folder,
                standing: slot.standing,
                waiting: 0,
            };
            Ok((question, scope))
        }
    }

    /// The program that `hushkey run` was given, read from Windows. For a .cmd or
    /// .bat file Windows only knows `cmd.exe`, so the file counts, if it is there.
    fn started(&self) -> Result<Started, Fail> {
        if let Some(started) = self.started.get() {
            return Ok(started.clone());
        }
        let ended = "The program of this run has ended.";
        let process = who::started_by(self.id).ok_or(ended)?;
        let image = process.path().ok_or(ended)?;
        let given = self.program.display().to_string();
        let kind = self.program.extension().unwrap_or_default();
        let is_script = (kind.eq_ignore_ascii_case("cmd") || kind.eq_ignore_ascii_case("bat"))
            && image.ends_with("cmd.exe")
            && who::is_in_system_folder(&image)
            && process.command_line().is_some_and(|l| l.contains(&given));
        let program = if is_script { &self.program } else { &image };
        let started = Started {
            identity: identity(program, who::signer(program).as_deref()),
            name: match who::agent(program) {
                Some(agent) => agent.to_owned(),
                None => file_name(&program.display().to_string()).to_owned(),
            },
            image,
        };
        Ok(self.started.get_or_init(|| started).clone())
    }

    /// Writes down that a key did not go where a program sent it.
    pub fn stopped(&self, key: &str, host: &str, asking: &Process) {
        let program = asking.path().unwrap_or_default();
        let question = Question {
            asker: None,
            signer: None,
            program: program.display().to_string(),
            args: String::new(),
            key: key.to_owned(),
            host: host.to_owned(),
            folder: self.folder.clone(),
            standing: window::Standing::StandIn,
            waiting: 0,
        };
        self.desk.note("stopped", &question);
    }
}

/// Closes the questions of a run however it ends.
pub struct Slots(Vec<Arc<Slot>>);

impl Drop for Slots {
    fn drop(&mut self) {
        for slot in &self.0 {
            slot.end();
        }
    }
}

/// Removes a run's files however the run ends.
pub struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}
