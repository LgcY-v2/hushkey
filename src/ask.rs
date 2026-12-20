//! Asking a person, once, and remembering what they said.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant, SystemTime};

use tokio::sync::{broadcast, watch};
use zeroize::Zeroizing;

use crate::front::Front;
use crate::hello;
use crate::vault::{self, Allowed, Change, Fail, Root, Rule, Vault};
use crate::window::{self, Answer, Question, Standing};

/// How long a request waits for an answer.
pub const WAIT: Duration = Duration::from_secs(60);
/// After two Nos within this time, the answer is no without a window, until the first
/// of them is older than this.
const QUIET: Duration = Duration::from_secs(600);

/// Everything that needs a person. `AtThisPc` shows the real window and asks
/// Windows Hello. The defaults refuse.
pub trait Person: Send + Sync {
    /// Returns when the person has answered, or soon after `stop` is set.
    fn ask(&self, question: &Question, stop: &Stop) -> Answer;

    fn has_hello(&self) -> bool {
        false
    }
    /// Makes a Windows key called `name` and wraps `secret` with it.
    fn wrap(&self, _name: &str, _secret: &Root) -> Result<Vec<u8>, Fail> {
        Err("Windows Hello is not available.".into())
    }
    /// Asks for a face, a finger, or a PIN.
    fn unwrap(&self, _name: &str, _wrapped: &[u8], _why: &str) -> Result<Root, Fail> {
        Err("Windows Hello is not available.".into())
    }
    /// Shows the recovery code once. True when the person says it is saved. Here and
    /// below, an error says why nobody was asked.
    fn keeps_recovery_code(&self, _code: &str) -> Result<bool, Fail> {
        Ok(false)
    }
    /// True when the person accepts a vault that any of their programs can open,
    /// because this PC has no Windows Hello.
    fn account_only(&self) -> Result<bool, Fail> {
        Ok(false)
    }
    /// The person types or pastes a secret, such as a new key.
    fn type_in(&self, _name: &str) -> Result<Zeroizing<String>, Fail> {
        Err(window::CLOSED.into())
    }
    fn type_code(&self) -> Result<Zeroizing<String>, Fail> {
        Err(window::CLOSED.into())
    }
    /// `then_hello` when Windows Hello asks next.
    fn may_export(&self, _name: &str, _then_hello: bool) -> Result<bool, Fail> {
        Ok(false)
    }
    /// Whether a key may go for good, or give way to a new value.
    fn may_delete(&self, _name: &str, _by_new: bool) -> Result<bool, Fail> {
        Ok(false)
    }
    /// Whether real keys may go back into the files of this change.
    fn may_put_back(&self, _change: &Change) -> Result<bool, Fail> {
        Ok(false)
    }
    /// The same person, for one command. When `stop` is set, its windows close. None
    /// if this person has no windows.
    fn until(&self, _stop: &Arc<Stop>) -> Option<Arc<dyn Person>> {
        None
    }
}

/// The person in front of this PC. The window under a Windows Hello prompt stays
/// for as long as the prompt does.
#[derive(Default)]
pub struct AtThisPc(Arc<Stop>);

impl Person for AtThisPc {
    fn ask(&self, question: &Question, stop: &Stop) -> Answer {
        window::show(question.clone(), stop)
    }
    fn has_hello(&self) -> bool {
        hello::ready()
    }
    fn wrap(&self, name: &str, secret: &Root) -> Result<Vec<u8>, Fail> {
        hello::wrap(&hello::create(name, Front::new().window())?, secret)
    }
    fn unwrap(&self, name: &str, wrapped: &[u8], why: &str) -> Result<Root, Fail> {
        hello::unwrap(name, wrapped, why, Front::new().window())
    }
    fn keeps_recovery_code(&self, code: &str) -> Result<bool, Fail> {
        window::recovery(code, &self.0)
    }
    fn account_only(&self) -> Result<bool, Fail> {
        window::account_only(&self.0)
    }
    fn type_in(&self, name: &str) -> Result<Zeroizing<String>, Fail> {
        window::add(name, &self.0)
    }
    fn type_code(&self) -> Result<Zeroizing<String>, Fail> {
        window::code(&self.0)
    }
    fn may_export(&self, name: &str, then_hello: bool) -> Result<bool, Fail> {
        window::export(name, then_hello, &self.0)
    }
    fn may_delete(&self, name: &str, by_new: bool) -> Result<bool, Fail> {
        window::delete(name, by_new, &self.0)
    }
    fn may_put_back(&self, change: &Change) -> Result<bool, Fail> {
        window::undo(&change.files, &self.0)
    }
    fn until(&self, stop: &Arc<Stop>) -> Option<Arc<dyn Person>> {
        Some(Arc::new(Self(stop.clone())))
    }
}

/// Tells a window that nobody needs its answer any more.
#[derive(Default)]
pub struct Stop(AtomicBool);

impl Stop {
    pub fn set(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_set(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Why a program does not get a key. The program reads this text, and so may
/// the agent that runs it.
#[derive(Clone, Debug, PartialEq)]
pub enum Refusal {
    No(String),
    NoAnswer(String),
    Failed(String),
}

impl Refusal {
    pub fn text(&self) -> &str {
        match self {
            Self::No(text) | Self::NoAnswer(text) | Self::Failed(text) => text,
        }
    }
}

type Outcome = Result<Zeroizing<String>, Refusal>;

/// One key in one run, for one of its sites.
pub struct Slot {
    pub key: String,
    /// Empty for a key that is handed over.
    pub host: String,
    /// What the run began with.
    pub rule: Rule,
    pub standing: Standing,
    now: Mutex<Now>,
}

enum Now {
    Closed,
    Asking(Arc<Asked>),
    Open(Zeroizing<String>),
    /// The run has ended.
    Over,
}

struct Asked {
    at: Instant,
    stop: Stop,
    outcome: watch::Sender<Option<Outcome>>,
}

impl Slot {
    /// The run has ended. A question that still had a request waiting goes away.
    /// An expired one stays, so a person who comes back can say "This project".
    pub fn end(&self) {
        let old = std::mem::replace(&mut *lock(&self.now), Now::Over);
        if let Now::Asking(asked) = old
            && (asked.at.elapsed() < WAIT || self.standing != Standing::StandIn)
        {
            asked.stop.set();
        }
    }

    fn check_run(&self) -> Result<(), Fail> {
        match *lock(&self.now) {
            Now::Over => Err("This run has ended.".into()),
            _ => Ok(()),
        }
    }

    /// Ends a question or a yes, because the key was replaced or forgotten.
    fn close(&self) {
        let mut now = lock(&self.now);
        if let Now::Asking(asked) = &*now {
            asked.stop.set();
        }
        if !matches!(*now, Now::Over) {
            *now = Now::Closed;
        }
    }
}

/// The vault, the person, and every open question.
pub struct Desk {
    home: PathBuf,
    pub vault: Mutex<Vault>,
    pub person: Arc<dyn Person>,
    /// One window at a time.
    turn: tokio::sync::Mutex<()>,
    waiting: AtomicUsize,
    noes: Mutex<HashMap<Allowed, Vec<Instant>>>,
    slots: Mutex<Vec<Weak<Slot>>>,
    changes: broadcast::Sender<String>,
    log: Mutex<()>,
}

impl Desk {
    pub fn new(home: &Path, person: Arc<dyn Person>) -> Arc<Self> {
        Arc::new(Self {
            home: home.to_owned(),
            vault: Mutex::new(Vault::at(home)),
            person,
            turn: tokio::sync::Mutex::new(()),
            waiting: AtomicUsize::new(0),
            noes: Mutex::default(),
            slots: Mutex::default(),
            changes: broadcast::Sender::new(16),
            log: Mutex::default(),
        })
    }

    /// The person, for as long as `stop` is not set.
    pub fn person_until(&self, stop: &Arc<Stop>) -> Arc<dyn Person> {
        let person = self.person.until(stop);
        person.unwrap_or_else(|| self.person.clone())
    }

    pub fn slot(&self, key: &str, host: &str, rule: &Rule) -> Arc<Slot> {
        let slot = Arc::new(Slot {
            key: key.to_owned(),
            host: host.to_owned(),
            rule: rule.clone(),
            standing: match rule.standing {
                vault::Standing::HandedOver => Standing::HandedOver,
                _ if rule.every_time => Standing::EveryTime,
                _ => Standing::StandIn,
            },
            now: Mutex::new(Now::Closed),
        });
        let mut slots = lock(&self.slots);
        slots.retain(|s| s.strong_count() > 0);
        slots.push(Arc::downgrade(&slot));
        slot
    }

    /// Ends every question and every yes for a key that was replaced or forgotten.
    pub fn close(&self, key: &str) {
        for slot in lock(&self.slots).iter().filter_map(Weak::upgrade) {
            if slot.key == key {
                slot.close();
            }
        }
        // Fails only while no WebSocket is open.
        self.changes.send(key.to_owned()).ok();
    }

    /// Names every key that is replaced or forgotten from now on.
    pub fn changes(&self) -> broadcast::Receiver<String> {
        self.changes.subscribe()
    }

    /// What "This project" would remember. Fails if the key no longer has the
    /// rule that the run began with.
    pub fn scope(&self, slot: &Slot, folder: &str, program: String) -> Result<Allowed, Fail> {
        let file = lock(&self.vault).file()?;
        Ok(Allowed {
            key: slot.key.clone(),
            generation: file.generation(&slot.key, &slot.rule)?,
            host: slot.host.clone(),
            folder: folder.to_owned(),
            program,
        })
    }

    /// The real key, after a yes. Requests that arrive while a question is open
    /// share its answer. `question` runs only when a window is needed, and
    /// returns what it shows together with what "This project" would remember.
    pub async fn key(
        self: &Arc<Self>,
        slot: &Arc<Slot>,
        question: impl FnOnce() -> Result<(Question, Allowed), Fail> + Send + 'static,
    ) -> Outcome {
        let mut outcome = {
            let mut now = lock(&slot.now);
            match &*now {
                Now::Open(real) => return Ok(real.clone()),
                Now::Over => return Err(closed()),
                Now::Asking(asked) if asked.at.elapsed() < WAIT => asked.outcome.subscribe(),
                Now::Closed | Now::Asking(_) => {
                    // The old window's request has failed. The new one starts over.
                    if let Now::Asking(old) = &*now {
                        old.stop.set();
                    }
                    let asked = Arc::new(Asked {
                        at: Instant::now(),
                        stop: Stop::default(),
                        outcome: watch::Sender::new(None),
                    });
                    *now = Now::Asking(asked.clone());
                    let outcome = asked.outcome.subscribe();
                    tokio::spawn(self.clone().decide(slot.clone(), asked, question));
                    outcome
                }
            }
        };
        let answered = outcome.wait_for(Option::is_some);
        match tokio::time::timeout(WAIT, answered).await {
            Ok(Ok(outcome)) => outcome.clone().expect("waited for it"),
            Ok(Err(_)) => Err(closed()),
            Err(_) => Err(Refusal::NoAnswer(format!(
                "Nobody answered within {} seconds, so {} was not used. The question is still open \
                 on the screen of this PC. Try again after it is answered.",
                WAIT.as_secs(),
                slot.key
            ))),
        }
    }

    async fn decide(
        self: Arc<Self>,
        slot: Arc<Slot>,
        asked: Arc<Asked>,
        question: impl FnOnce() -> Result<(Question, Allowed), Fail> + Send + 'static,
    ) {
        self.waiting.fetch_add(1, Ordering::Relaxed);
        let outcome = self.clone().outcome(&slot, &asked, question).await;
        self.waiting.fetch_sub(1, Ordering::Relaxed);
        let mut now = lock(&slot.now);
        // The question may have been replaced, or the run may have ended.
        if matches!(&*now, Now::Asking(current) if Arc::ptr_eq(current, &asked)) {
            *now = match &outcome {
                Ok(real) => Now::Open(real.clone()),
                Err(_) => Now::Closed,
            };
        }
        asked.outcome.send_replace(Some(outcome));
    }

    async fn outcome(
        self: Arc<Self>,
        slot: &Arc<Slot>,
        asked: &Arc<Asked>,
        question: impl FnOnce() -> Result<(Question, Allowed), Fail> + Send + 'static,
    ) -> Outcome {
        let found = blocking(question).await;
        let (question, scope) = found.map_err(|error| Refusal::Failed(error.to_string()))?;
        let mut question = Arc::new(question);
        if self.is_quiet(&scope) {
            return Err(said_no(&question));
        }
        // An allowed key does not wait behind someone else's window.
        if let Some(real) = self.remembered(slot, &scope, &question).await? {
            return Ok(real);
        }
        let _turn = self.turn.lock().await;
        if asked.stop.is_set() {
            return Err(closed());
        }
        // "This project" may have been the answer to the window before this one.
        if let Some(real) = self.remembered(slot, &scope, &question).await? {
            return Ok(real);
        }
        if let Some(question) = Arc::get_mut(&mut question) {
            question.waiting = self.waiting.load(Ordering::Relaxed).saturating_sub(1);
        }
        let (desk, slot, asked) = (self.clone(), slot.clone(), asked.clone());
        blocking(move || desk.ask(&slot, &asked.stop, scope, &question)).await
    }

    fn ask(&self, slot: &Slot, stop: &Stop, scope: Allowed, question: &Question) -> Outcome {
        let answer = self.person.ask(question, stop);
        let project = answer == Answer::Project && slot.standing == Standing::StandIn;
        // Everything may have changed while the window was open.
        if stop.is_set() {
            return Err(closed());
        }
        if answer == Answer::No {
            self.add_no(&scope);
            self.note("no", question);
            return Err(said_no(question));
        }
        if answer == Answer::Dismiss {
            self.note("dismissed", question);
            return Err(closed());
        }
        if answer == Answer::NotShown {
            self.note("not shown", question);
            return Err(Refusal::Failed(window::NOT_SHOWN.into()));
        }
        let mut vault = lock(&self.vault);
        let mut open = || -> Result<_, Fail> {
            if project {
                vault.allow(scope.clone())?;
                self.note("yes, this project", question);
            }
            slot.check_run()?;
            let why = format!("Let {} use {}", file_name(&question.program), slot.key);
            let real = vault.open_for(&scope, &why, &*self.person);
            // Canceling Windows Hello is a No, so a program cannot ask forever. After
            // the end of the run it only clears the screen.
            slot.check_run()?;
            let real = real.inspect_err(|_| self.add_no(&scope))?;
            if !project {
                self.note("yes, once", question);
            }
            Ok(real)
        };
        open().map_err(|error| Refusal::Failed(error.to_string()))
    }

    /// Opens the vault, then the key if "This project" covers it.
    async fn remembered(
        self: &Arc<Self>,
        slot: &Arc<Slot>,
        scope: &Allowed,
        question: &Arc<Question>,
    ) -> Result<Option<Zeroizing<String>>, Refusal> {
        let (desk, slot) = (self.clone(), slot.clone());
        let (scope, question) = (scope.clone(), question.clone());
        blocking(move || -> Result<_, Fail> {
            let mut vault = lock(&desk.vault);
            slot.check_run()?;
            let unlocked = vault.unlock(&*desk.person);
            // The touch may have come after the end of the run.
            slot.check_run()?;
            unlocked.inspect_err(|_| desk.add_no(&scope))?;
            if slot.standing != Standing::StandIn || !vault.is_allowed(&scope)? {
                return Ok(None);
            }
            let real = vault.open_for(&scope, "", &*desk.person)?;
            desk.note("used, this project", &question);
            Ok(Some(real))
        })
        .await
        .map_err(|error| Refusal::Failed(error.to_string()))
    }

    fn add_no(&self, scope: &Allowed) {
        let mut noes = lock(&self.noes);
        noes.entry(scope.clone()).or_default().push(Instant::now());
    }

    fn is_quiet(&self, scope: &Allowed) -> bool {
        let mut noes = lock(&self.noes);
        let Some(times) = noes.get_mut(scope) else {
            return false;
        };
        times.retain(|at| at.elapsed() < QUIET);
        times.len() >= 2
    }

    /// Adds a line to `log.jsonl`: when, which key, where, who, what happened.
    pub fn note(&self, what: &str, question: &Question) {
        const LIMIT: u64 = 1024 * 1024;
        let _one_at_a_time = lock(&self.log);
        let path = self.home.join("log.jsonl");
        if std::fs::metadata(&path).is_ok_and(|m| m.len() > LIMIT) {
            std::fs::rename(&path, self.home.join("log.old.jsonl")).ok();
        }
        let at = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let line = serde_json::json!({
            "at": at, "what": what, "key": question.key, "host": question.host,
            "asker": question.asker, "program": question.program, "folder": question.folder,
        });
        let mut options = std::fs::OpenOptions::new();
        // A log that cannot be written must not stop the work.
        if let Ok(mut file) = options.create(true).append(true).open(path) {
            file.write_all(format!("{line}\n").as_bytes()).ok();
        }
    }
}

async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    let done = tokio::task::spawn_blocking(work).await;
    done.unwrap_or_else(|error| std::panic::resume_unwind(error.into_panic()))
}

fn closed() -> Refusal {
    Refusal::Failed("The question was closed before it was answered.".into())
}

fn said_no(question: &Question) -> Refusal {
    let to = match question.host.as_str() {
        "" => String::new(),
        host => format!(" at {host}"),
    };
    Refusal::No(format!(
        "The person at this PC said no to {}{to}. Ask them before you try again.",
        question.key
    ))
}

pub fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}
