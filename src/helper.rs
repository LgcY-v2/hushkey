//! The local process that holds keys. It opens one gate per run and closes it
//! when the run ends or its connection breaks.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader as Lines, Write};
use std::os::windows::io::AsRawHandle;
use std::path::PathBuf;
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::runtime::Runtime;
use tokio::sync::Notify;
use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
use zeroize::Zeroizing;

use crate::ask::{Desk, Person, Refusal, file_name, lock};
use crate::gate::serve;
use crate::harden::{self, AccessList};
use crate::roads::Roads;
use crate::session::{Opened, RunOrder, Session};
use crate::start;
use crate::vault::{Change, Fail, Imported, Rule, Standing, check_name, random_text};

/// What a helper is made of. The real one and the one `prove` builds in memory
/// differ only here.
pub struct Parts {
    /// The folder with the vault, the log, and the files of open runs.
    pub home: PathBuf,
    pub roads: Roads,
    pub person: Arc<dyn Person>,
    /// Where a key belongs, by its name and how it begins.
    pub rule: fn(name: &str, value: &str) -> Option<Rule>,
}

#[derive(Deserialize, Serialize)]
pub enum Order {
    Run(RunOrder),
    /// Stores a key that `scan` found. Answers with its name.
    Put {
        name: String,
        value: Zeroizing<String>,
        rule: Rule,
        provider: Option<String>,
    },
    /// Stores a key under exactly this name. Without a value the person types it
    /// into the window, and `random` makes one that nobody sees.
    Add {
        name: String,
        value: Option<Zeroizing<String>>,
        random: bool,
        rule: Option<Rule>,
        provider: Option<String>,
    },
    Forget {
        name: String,
    },
    /// Returns the real key after the window and Windows Hello.
    Export {
        name: String,
    },
    /// Keeps what `scan` is about to change, so `undo` can find it.
    Remember {
        change: Change,
    },
    LastChange,
    /// Returns the real keys of the last change after the window.
    GiveBack,
    /// Acknowledge only this record. Keep entries that still need undo.
    PutBack {
        id: String,
        remaining: Option<Change>,
    },
    /// Fails unless each key still has this generation and opens.
    Verify {
        keys: BTreeMap<String, String>,
    },
    /// Copies a version 1 vault.
    Import {
        old: PathBuf,
    },
    /// Adds Windows Hello to a vault that the Windows account protects.
    UseHello,
    /// Asks for the recovery code and makes a new Windows Hello key.
    Recover,
    /// Ends the helper and with it every run's keys.
    Lock,
}

pub const UNKNOWN_ANSWER: &str = "The helper answered in a way this version does not know. \
                                  Run hushkey lock, then try again.";

#[derive(Deserialize, Serialize)]
pub enum Reply {
    Run(Opened),
    Stored {
        name: String,
        generation: String,
    },
    Secret(Zeroizing<String>),
    /// Keys by their name, each with its generation.
    Secrets(BTreeMap<String, (String, Zeroizing<String>)>),
    Change(Option<Change>),
    /// Keys that the recovery code did not bring back.
    Lost(Vec<String>),
    Imported(Imported),
    /// The programs of the runs that this ended.
    Locked(Vec<String>),
    Done,
    /// The person said no.
    No(String),
    NoAnswer(String),
    /// Something went wrong. `ask` returns it as an error.
    Error(String),
}

/// A no, or a question that nobody answered. It ends the command with this code.
#[derive(Debug)]
pub struct NotAllowed {
    pub code: i32,
    text: String,
}

impl std::fmt::Display for NotAllowed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for NotAllowed {}

impl Reply {
    /// The reply, if it is one.
    pub fn answered(self) -> Result<Self, Fail> {
        let (code, text) = match self {
            Self::No(text) => (77, text),
            Self::NoAnswer(text) => (75, text),
            reply => return Ok(reply),
        };
        Err(NotAllowed { code, text }.into())
    }
}

impl From<Refusal> for Reply {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::No(text) => Self::No(text),
            Refusal::NoAnswer(text) => Self::NoAnswer(text),
            Refusal::Failed(text) => Self::Error(text),
        }
    }
}

#[derive(Deserialize, Serialize)]
struct Message {
    version: String,
    order: Order,
}

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Sends one order and waits for the answer.
pub fn ask(pipe: &str, order: Order) -> Result<Reply, Fail> {
    Ok(send(pipe, order)?.0)
}

/// Like `ask`, and keeps the connection, which is what keeps a run alive.
pub fn send(pipe: &str, order: Order) -> Result<(Reply, Lines<File>), Fail> {
    let mut helper = Lines::new(start::connect(pipe)?);
    let version = VERSION.to_owned();
    let mut line = Zeroizing::new(serde_json::to_vec(&Message { version, order })?);
    line.push(b'\n');
    helper.get_mut().write_all(&line)?;
    let mut line = Zeroizing::new(String::new());
    // Only a person takes this long. The window can be on another screen.
    let (answered, waiting) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        if waiting.recv_timeout(Duration::from_secs(1)) == Err(RecvTimeoutError::Timeout) {
            eprintln!("hushkey: a window is waiting for your answer.");
        }
    });
    let length = helper.read_line(&mut line);
    drop(answered);
    if length? == 0 {
        return Err("The Hushkey helper ended before it answered. Try again.".into());
    }
    match serde_json::from_str(&line)? {
        Reply::Error(text) => Err(text.into()),
        reply => Ok((reply, helper)),
    }
}

/// Runs the real helper until it is locked or the person signs out.
pub fn main(parts: impl FnOnce() -> Result<Parts, Fail>, pipe: &str) -> Result<(), Fail> {
    if !harden::may_hold_keys() {
        return Err(start::BY_ITSELF.into());
    }
    Helper::start(parts()?, pipe)?.wait();
    Ok(())
}

/// A running helper. Dropping it ends every run and closes the pipe.
pub struct Helper {
    runtime: Option<Runtime>,
    locked: Arc<Notify>,
}

impl Helper {
    /// Listens on `pipe`, such as `\\.\pipe\some-name`. Fails if another helper
    /// already does.
    pub fn start(parts: Parts, pipe: &str) -> Result<Self, Fail> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        let first = {
            let _in_runtime = runtime.enter();
            listen(pipe, true)?
        };
        let locked = Arc::new(Notify::new());
        let office = Arc::new(Office {
            pipe: pipe.to_owned(),
            desk: Desk::new(&parts.home, parts.person),
            runs: parts.home.join("runs"),
            roads: parts.roads,
            rule: parts.rule,
            running: Mutex::default(),
            locked: locked.clone(),
        });
        // Files of runs that ended with the PC.
        std::fs::remove_dir_all(&office.runs).ok();
        runtime.spawn(office.serve(pipe.to_owned(), first));
        Ok(Self {
            runtime: Some(runtime),
            locked,
        })
    }

    /// Returns when someone locked Hushkey.
    pub fn wait(&self) {
        if let Some(runtime) = &self.runtime {
            runtime.block_on(self.locked.notified());
        }
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

/// Only Windows and this user may connect, also from a window that runs as
/// administrator.
fn listen(pipe: &str, first: bool) -> Result<NamedPipeServer, Fail> {
    let user = harden::user()?;
    let list = AccessList::parse(&format!("D:P(A;;GA;;;SY)(A;;GA;;;{user})S:(ML;;NW;;;ME)"))?;
    let mut options = ServerOptions::new();
    options
        .reject_remote_clients(true)
        .first_pipe_instance(first);
    let mut attributes = list.attributes();
    // SAFETY: the attributes and the list outlive the call.
    let server =
        unsafe { options.create_with_security_attributes_raw(pipe, (&raw mut attributes).cast()) };
    server.map_err(|error| format!("The Hushkey helper could not listen ({error}).").into())
}

/// One helper's desk, roads, and runs.
pub struct Office {
    pipe: String,
    pub desk: Arc<Desk>,
    pub runs: PathBuf,
    pub roads: Roads,
    rule: fn(&str, &str) -> Option<Rule>,
    /// The process of each open run's command, and the program it started.
    running: Mutex<BTreeMap<u32, String>>,
    locked: Arc<Notify>,
}

impl Office {
    async fn serve(self: Arc<Self>, pipe: String, mut next: NamedPipeServer) {
        loop {
            let connected = next.connect().await;
            let Ok(after) = listen(&pipe, false) else {
                return self.locked.notify_one();
            };
            let client = std::mem::replace(&mut next, after);
            if connected.is_ok() {
                let office = self.clone();
                tokio::spawn(async move { office.client(client).await.ok() });
            }
        }
    }

    async fn client(self: Arc<Self>, client: NamedPipeServer) -> Result<(), Fail> {
        const LONGEST: u64 = 4 * 1024 * 1024;
        let mut id = 0;
        // SAFETY: the pipe is open, and the call writes one number.
        unsafe { GetNamedPipeClientProcessId(client.as_raw_handle(), &mut id) };
        let (read, mut write) = tokio::io::split(client);
        let mut read = BufReader::new(read);
        let mut line = Zeroizing::new(String::new());
        (&mut read).take(LONGEST).read_line(&mut line).await?;
        let order = open_message(&line, id);
        drop(line);

        let mut session = None;
        let reply = match order {
            Err(error) => Reply::Error(error.to_string()),
            Ok(Order::Run(order)) => {
                let program = file_name(&order.program.to_string_lossy()).to_owned();
                tokio::select! {
                    opened = Session::open(&self, order, id) => match opened {
                        Ok((reply, open)) => {
                            session = Some((open, program));
                            Reply::Run(reply)
                        }
                        Err(refusal) => refusal.into(),
                    },
                    // Someone ended the command while a question was open.
                    _ = read.read_u8() => return Ok(()),
                }
            }
            Ok(Order::Lock) => {
                self.locked.notify_one();
                Reply::Locked(lock(&self.running).values().cloned().collect())
            }
            Ok(order) => {
                let stop = Arc::default();
                let (office, person) = (self.clone(), self.desk.person_until(&stop));
                let work = move || office.other(order, &*person);
                tokio::select! {
                    done = tokio::task::spawn_blocking(work) => {
                        done?.unwrap_or_else(|error| Reply::Error(error.to_string()))
                    }
                    // The vault is busy until its window is closed, too.
                    _ = read.read_u8() => {
                        stop.set();
                        return Ok(());
                    }
                }
            }
        };
        let mut line = Zeroizing::new(serde_json::to_vec(&reply)?);
        line.push(b'\n');
        write.write_all(&line).await?;

        // A run's gate lives exactly as long as this connection. A byte means the
        // command ended. An error or the end of the stream means it was killed.
        // Any other order is over when the other end has read its answer.
        match session {
            None => {
                read.read_u8().await.ok();
            }
            Some((session, program)) => {
                lock(&self.running).insert(id, program);
                let _folder = session.folder;
                let slots = session.slots;
                tokio::select! {
                    () = serve(session.listener, session.socket, session.gate) => {}
                    _ = read.read_u8() => {}
                }
                // The port is closed and no yes counts before the command hears
                // that its run is over.
                drop(slots);
                lock(&self.running).remove(&id);
                write.write_all(b"\n").await?;
            }
        }
        Ok(())
    }

    /// Every order that is not a run.
    fn other(&self, order: Order, person: &dyn Person) -> Result<Reply, Fail> {
        let desk = &self.desk;
        let closed = || Fail::from("Nothing was changed, because the window was closed.");
        let _editing = match order {
            Order::Add { .. } | Order::Forget { .. } | Order::Import { .. } => {
                Some(crate::scan::exclusive(&self.pipe)?)
            }
            _ => None,
        };
        let mut vault = lock(&desk.vault);
        Ok(match order {
            Order::Run(_) | Order::Lock => unreachable!("`client` handles these"),
            Order::Put {
                name,
                value,
                rule,
                provider,
            } => {
                vault.create(person)?;
                let name = vault.put(&name, &value, rule.clone(), provider, person)?;
                let generation = vault.file()?.generation(&name, &rule)?;
                Reply::Stored { name, generation }
            }
            Order::Add {
                name,
                value,
                random,
                rule,
                provider,
            } => {
                check_name(&name)?;
                vault.create(person)?;
                // Whoever types the new value into the window sees the name there.
                let typed = value.is_none() && !random;
                let file = vault.file()?;
                let replaces = file.keys.contains_key(&name);
                if replaces && !typed && !person.may_delete(&name, true)? {
                    return Ok(Reply::No(format!("{name} stays as it is.")));
                }
                let value = match (value, random) {
                    (Some(value), _) => value,
                    (None, true) => random_text(40)?.into(),
                    (None, false) => person.type_in(&name).ok_or_else(closed)?,
                };
                let rule = rule.or_else(|| (self.rule)(&name, &value));
                let rule = rule.unwrap_or_else(|| Rule {
                    env: name.clone(),
                    standing: Standing::NoSite,
                    ..Rule::default()
                });
                vault.add_to(file, &name, &value, rule, provider, person)?;
                desk.close(&name);
                Reply::Done
            }
            Order::Forget { name } => {
                vault.unlock(person)?;
                let file = vault.file()?;
                if file.keys.contains_key(&name) && !person.may_delete(&name, false)? {
                    return Ok(Reply::No(format!("{name} was not deleted.")));
                }
                vault.forget(file, &name)?;
                desk.close(&name);
                Reply::Done
            }
            Order::Export { name } => {
                let file = vault.file()?;
                file.entry(&name)?;
                if !person.may_export(&name, file.has_hello())? {
                    return Ok(Reply::No(format!("{name} was not exported.")));
                }
                Reply::Secret(vault.export(&name, person)?)
            }
            Order::Remember { change } => {
                vault.create(person)?;
                vault.remember(change)?;
                Reply::Done
            }
            Order::LastChange => {
                vault.unlock(person)?;
                Reply::Change(vault.last_change()?)
            }
            Order::GiveBack => {
                vault.unlock(person)?;
                let change = vault.last_change()?.ok_or("There is nothing to undo.")?;
                if !person.may_put_back(&change)? {
                    return Ok(Reply::No("Nothing was put back.".into()));
                }
                // A key that was forgotten since then cannot go back. The others can.
                let kept = vault.file()?.keys;
                let mut keys = BTreeMap::new();
                for name in change.names {
                    if let Some(entry) = kept.get(&name) {
                        let real = vault.open(&name, &format!("Put {name} back"), person)?;
                        keys.insert(name, (entry.generation().to_owned(), real));
                    }
                }
                Reply::Secrets(keys)
            }
            Order::Verify { keys } => {
                vault.unlock(person)?;
                for (name, generation) in keys {
                    let file = vault.file()?;
                    let entry = file.keys.get(&name);
                    if entry.is_none_or(|entry| entry.generation() != generation) {
                        return Err(format!("{name} changed during the move.").into());
                    }
                    vault.open(&name, "Check the move", person)?;
                }
                Reply::Done
            }
            Order::PutBack { id, remaining } => {
                vault.unlock(person)?;
                vault.finish_change(&id, remaining)?;
                Reply::Done
            }
            Order::Import { old } => {
                vault.create(person)?;
                Reply::Imported(vault.import(&old, self.rule, person)?)
            }
            Order::UseHello => {
                vault.use_hello(person)?;
                Reply::Done
            }
            Order::Recover => {
                let code = person.type_code().ok_or_else(closed)?;
                Reply::Lost(vault.recover(&code, person)?)
            }
        })
    }
}

fn open_message(line: &str, from: u32) -> Result<Order, Fail> {
    #[derive(Deserialize)]
    struct Version {
        version: String,
    }
    if !start::is_this_program(from) {
        return Err("Only the hushkey command talks to its helper.".into());
    }
    let same = serde_json::from_str::<Version>(line).is_ok_and(|m| m.version == VERSION);
    match serde_json::from_str::<Message>(line) {
        Ok(message) if same => Ok(message.order),
        Err(error) if same => Err(format!("The helper did not understand: {error}.").into()),
        // A newer command must be able to end an older helper.
        Ok(message) if matches!(message.order, Order::Lock) => Ok(Order::Lock),
        _ => Err("The running helper is another version of Hushkey. Run: hushkey lock".into()),
    }
}
