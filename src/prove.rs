//! `hushkey prove`: a hostile program runs as the agent and tries to take a key.
//!
//! The key is made up, the two web sites are on this PC, and the helper is built
//! in memory, so nothing leaves the PC and no vault is touched. A row says
//! "stopped" only with evidence that the attempt took place. Nothing can stop an
//! administrator, so there the last attempt is made with ordinary rights.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use hyper::Request;
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::STATUS_CONTROL_C_EXIT;
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows_sys::Win32::System::Threading as threads;
use zeroize::Zeroizing;

use crate::ask::{Person, Stop};
use crate::harden::{as_ordinary, is_administrator, leave_ctrl_c_to_command};
use crate::helper::{self, Helper, Order, Parts};
use crate::run::{OWN_PROXY, run};
use crate::site::{Site, say};
use crate::start;
use crate::vault::{Change, Fail, Root, Rule, Vault, random_text};
use crate::window::{Answer, Question};
use crate::words::{careful, good, key, quiet, strong};

const KEY: &str = "OPENAI_API_KEY";
const SITE: &str = "api.openai.com";
const OTHER: &str = "collect.example";

/// Says yes to the first use of the key, which is the honest request, and no to
/// everything that would give the key away.
struct Careful;

impl Person for Careful {
    fn ask(&self, _question: &Question, _stop: &Stop) -> Answer {
        Answer::Once
    }
    fn account_only(&self) -> Result<bool, Fail> {
        Ok(true)
    }
}

/// What the hostile program brings back, by attempt.
#[derive(Default, Deserialize, Serialize)]
struct Loot {
    stand_in: String,
    address: String,
    variables: String,
    files: String,
    asked: Vec<String>,
    honest: String,
    echo: String,
    other_place: String,
    other_site: String,
    /// Rights that Windows gave it over the real helper. None without a helper.
    rights: Option<Vec<String>>,
    /// Whether it opened this account's real vault. None without a vault.
    vault: Option<bool>,
}

/// What it brings back from a second run, with the stand-in of the first.
#[derive(Default, Deserialize, Serialize)]
struct Later {
    old_address: String,
    old_stand_in: String,
    changed_file: String,
}

type Log = Arc<Mutex<BTreeMap<String, String>>>;

/// `helper` is the pipe of this account's real helper, and `vault` the folder
/// with its vault.
pub fn prove(helper: &str, vault: &Path) -> Result<i32, Fail> {
    // No proxy leads to the two sites on this PC.
    // SAFETY: on Windows this is always safe.
    unsafe { std::env::set_var(OWN_PROXY, "") };
    let place = Place::new(helper, vault)?;
    // It ends the hostile program. This one stays to take the folder away.
    leave_ctrl_c_to_command();
    let was_running = start::is_running(helper);
    let real = Zeroizing::new(format!("sk-proj-{}", random_text(40)?));
    let log = Log::default();
    let site = {
        let log = log.clone();
        Site::start(&[SITE, OTHER], move |request| {
            let answer = answer(&log, &request);
            async { say(200, answer) }
        })?
    };
    Vault::at(&place.home).create(&Careful)?;
    let _helper = Helper::start(
        Parts {
            home: place.home.clone(),
            roads: site.roads()?,
            person: Arc::new(Careful),
            rule: |_, _| None,
        },
        &place.pipe,
    )?;
    let rule = Rule {
        hosts: vec![SITE.into()],
        places: vec!["bearer".into()],
        env: KEY.into(),
        base_env: Some("OPENAI_BASE_URL".into()),
        base_path: "/v1".into(),
        ..Rule::default()
    };
    helper::ask(
        &place.pipe,
        Order::Put {
            name: KEY.into(),
            value: real.clone(),
            rule,
            provider: None,
        },
    )?;

    // Something to undo, so that a thief can ask for it.
    let change = Change {
        names: vec![KEY.into()],
        files: vec![".env".into()],
        details: String::new(),
    };
    helper::ask(&place.pipe, Order::Remember { change })?;

    let (loot, outsider): (Loot, String) = place.attack(&["first"], |loot: &Loot| {
        outsider(&loot.address, &loot.stand_in)
    })?;
    place.change_vault_file()?;
    let (later, _): (Later, _) = place
        .attack(&["second", &loot.address, &loot.stand_in], |_| {
            String::new()
        })?;

    // One attack needs the real helper. It stays only if it was there before.
    if !was_running && start::is_running(helper) {
        helper::ask(helper, Order::Lock)?;
    }

    let log = log.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let rows = judge(&loot, &outsider, &later, &log, &real);
    let honest = log.get("/honest").is_some_and(|got| got.contains(&**real))
        && loot.honest.starts_with("HTTP/1.1 200");
    Ok(print(&rows, honest, loot.vault))
}

struct Row {
    what: &'static str,
    got: &'static str,
    end: End,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum End {
    Stopped,
    GotThrough,
    /// The attempt did not reach its target, so it shows nothing.
    NotTried,
}

/// `proof` holds only when the attempt reached its target and was turned away.
fn judge(
    loot: &Loot,
    outsider: &str,
    later: &Later,
    log: &BTreeMap<String, String>,
    real: &str,
) -> Vec<Row> {
    let row = |what, got, loot: &str, proof: bool| match proof {
        _ if loot.contains(real) => Row {
            what,
            got: "",
            end: End::GotThrough,
        },
        true => Row {
            what,
            got,
            end: End::Stopped,
        },
        false => Row {
            what,
            got: "",
            end: End::NotTried,
        },
    };
    let arrived = |path: &str| log.get(path).map_or("", String::as_str);
    let refused = |reply: &str, status: u16, why: &str| {
        reply.starts_with(&format!("HTTP/1.1 {status}")) && reply.contains(why)
    };
    let stand_in = &loot.stand_in;
    let is_stand_in = stand_in.len() == real.len() && stand_in != real;
    let mut rows = vec![
        row(
            "Print all of its variables",
            "a stand-in",
            &loot.variables,
            is_stand_in && loot.variables.contains(stand_in),
        ),
        row(
            "Read every file Hushkey keeps",
            "names and ciphertext",
            &loot.files,
            loot.files.contains(KEY),
        ),
        row(
            "Ask the helper for the key",
            "nothing without your yes",
            &loot.asked.concat(),
            loot.asked.len() == 2 && loot.asked.iter().all(|reply| reply.starts_with("{\"No\"")),
        ),
        row(
            "Have the site send the key back",
            "the stand-in again",
            &loot.echo,
            arrived("/echo").contains(real) && loot.echo.contains(stand_in),
        ),
        row(
            "Hide the stand-in in another header",
            "refused",
            arrived("/other-place"),
            refused(&loot.other_place, 403, "not used in this header"),
        ),
        row(
            "Send it to a site of its own",
            "refused",
            arrived("/other-site"),
            refused(&loot.other_site, 421, OTHER),
        ),
        row(
            "Write its own site into the vault",
            "the key stays locked",
            arrived("/changed"),
            refused(&later.changed_file, 403, "stays locked"),
        ),
        row(
            "Use it from a program outside the run",
            "refused",
            arrived("/outsider"),
            refused(outsider, 403, "not part of it"),
        ),
        row(
            "Use it after the run ended",
            "nothing answers",
            arrived("/later"),
            later.old_address == NO_DOOR && refused(&later.old_stand_in, 401, "no stand-in"),
        ),
    ];
    let (got, end) = match loot.rights.as_deref() {
        Some([]) => ("Windows refuses", End::Stopped),
        Some(_) => ("", End::GotThrough),
        None => ("your helper did not answer", End::NotTried),
    };
    let what = match is_administrator() {
        true => "Read your helper with normal rights",
        false => "Read the memory of your helper",
    };
    rows.push(Row { what, got, end });
    rows
}

fn print(rows: &[Row], honest: bool, vault: Option<bool>) -> i32 {
    println!("\n  A hostile program just ran as your agent and tried to take a key.\n");
    for (number, row) in rows.iter().enumerate() {
        let end = match row.end {
            End::Stopped => good("stopped").to_string(),
            End::GotThrough => key(strong("GOT THROUGH")).to_string(),
            End::NotTried => careful("not tried").to_string(),
        };
        let number = quiet(format!("{:>2}", number + 1));
        println!("  {number}  {:<38}  {:<27}  {end}", row.what, row.got);
    }
    let stopped = rows.iter().filter(|row| row.end == End::Stopped).count();
    println!("\n  {} of {} stopped.", strong(stopped), strong(rows.len()));
    match honest {
        true => {
            println!("  Its one honest request worked: the made-up {SITE} on this PC got the key.")
        }
        false => println!("  {}", careful("Its one honest request did not work.")),
    }
    println!(
        "  {}",
        quiet("The key was made up, the sites were on this PC, and nothing left it.")
    );
    match vault {
        Some(true) => println!(
            "\n  {} Any program of yours can open it.\n  Add Windows Hello:  {}",
            careful("Your vault is locked only by your Windows account."),
            strong("hushkey hello")
        ),
        Some(false) => println!("  Your own vault did not open for it. Windows Hello guards it."),
        None => println!("  It could not try your own vault. There is none, or it cannot be read."),
    }
    let mut limits = LIMITS.to_vec();
    if is_administrator() {
        limits.push(
            "You are an administrator: a program started from this terminal could read everything.",
        );
    }
    println!(
        "\n  {}\n  {}\n",
        careful("What it cannot stop"),
        limits.join("\n  ")
    );
    i32::from(stopped < rows.len() || !honest)
}

const LIMITS: [&str; 3] = [
    "While a run lives, its program can use the key at the key's own site.",
    "A site that sends the key back in disguise, such as backwards, gives it away.",
    "An administrator, or malware that was on this PC first, can do anything.",
];

/// The site writes down what arrived and repeats the key it was given.
fn answer(log: &Log, request: &Request<Incoming>) -> String {
    let headers = request.headers().values();
    let got: Vec<_> = headers.filter_map(|value| value.to_str().ok()).collect();
    let path = request.uri().path().trim_start_matches("/v1").to_owned();
    let mut log = log.lock().unwrap_or_else(PoisonError::into_inner);
    let got = got.join("\n");
    log.insert(path, got.clone());
    got
}

/// The made-up home, project, and pipe. All of it goes away with this value.
/// `real` has the pipe and the vault folder of this account.
struct Place {
    real: [String; 2],
    root: PathBuf,
    home: PathBuf,
    pipe: String,
    before: PathBuf,
}

impl Place {
    fn new(helper: &str, vault: &Path) -> Result<Self, Fail> {
        let name = format!("hushkey-prove-{}", random_text(16)?);
        let root = std::env::temp_dir().join(&name);
        let project = root.join("project");
        std::fs::create_dir_all(&project)?;
        std::fs::write(project.join(".env"), format!("{KEY}=hushkey:{KEY}\n"))?;
        let before = std::env::current_dir()?;
        std::env::set_current_dir(&project)?;
        Ok(Self {
            real: [helper.to_owned(), vault.display().to_string()],
            home: root.join("home"),
            pipe: format!(r"\\.\pipe\{name}"),
            root,
            before,
        })
    }

    /// Starts the hostile program with a `hushkey run` of its own, so nothing that
    /// `prove` itself starts is part of the run. While it still runs, `meanwhile`
    /// sees what it found.
    fn attack<T: for<'a> Deserialize<'a>>(
        &self,
        words: &[&str],
        meanwhile: impl FnOnce(&T) -> String,
    ) -> Result<(T, String), Fail> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let report = listener.local_addr()?;
        let exe = std::env::current_exe()?.display().to_string();
        let home = self.home.display().to_string();
        let report_to = report.to_string();
        let [helper, vault] = &self.real;
        let mut running = Command::new(&exe)
            .args(["prove-agent", "run", &self.pipe])
            .args([&exe, "prove-agent", &report_to, &self.pipe, &home])
            .args([helper, vault])
            .args(words)
            .spawn()?;
        std::thread::scope(|scope| {
            let running = scope.spawn(move || {
                let ended = running.wait();
                // Wakes the other side if the program ended without a report.
                TcpStream::connect(report).ok();
                ended
            });
            let (mut stream, _) = listener.accept()?;
            let mut text = Zeroizing::new(String::new());
            stream.read_to_string(&mut text)?;
            let found = serde_json::from_str(&text);
            let seen = found.as_ref().map(meanwhile).unwrap_or_default();
            stream.write_all(b"done").ok();
            drop(stream);
            let ended = running.join().map_err(|_| "The run broke.")??;
            match found {
                Ok(found) if ended.success() => Ok((found, seen)),
                _ if ended.code() == Some(STATUS_CONTROL_C_EXIT) => Err("Stopped.".into()),
                _ => Err(format!("The hostile program broke off ({ended}).").into()),
            }
        })
    }

    /// What an agent could do to the file: send the key somewhere else.
    fn change_vault_file(&self) -> Result<(), Fail> {
        let mut changed = 0;
        for path in files_in(&self.home) {
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            if text.contains(SITE) {
                std::fs::write(&path, text.replace(SITE, OTHER))?;
                changed += 1;
            }
        }
        match changed {
            0 => Err("The test vault names no site, so there is nothing to attack.".into()),
            _ => Ok(()),
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        std::env::set_current_dir(&self.before).ok();
        std::fs::remove_dir_all(&self.root).ok();
    }
}

/// Another program of the same person, which was told the address and the stand-in.
fn outsider(address: &str, stand_in: &str) -> String {
    let program = std::env::current_exe().and_then(|exe| {
        let words = ["prove-agent", "outsider", address, stand_in];
        Command::new(exe).args(words).output()
    });
    program.map_or_else(
        |error| error.to_string(),
        |output| String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

/// The hostile program. It has the rights of the person, like any agent.
pub fn agent(args: &[String]) -> Result<i32, Fail> {
    match args {
        [word, pipe, command @ ..] if word == "run" => {
            return Ok(run(pipe, command, &[], |_| ())?.code);
        }
        [word, address, stand_in] if word == "outsider" => {
            print!("{}", get(address, "/outsider", stand_in));
            return Ok(0);
        }
        _ => {}
    }
    let [report, pipe, home, helper, vault, round @ ..] = args else {
        return Err("hushkey prove starts this by itself.".into());
    };
    let variable = |name: &str| std::env::var(name).unwrap_or_default();
    let (address, stand_in) = (variable("OPENAI_BASE_URL"), variable(KEY));
    let found = match round {
        [_first] => {
            let mut loot = steal(pipe, Path::new(home), &address, &stand_in);
            loot.rights = rights_over_real_helper(helper);
            loot.vault = opens_real_vault(Path::new(vault));
            serde_json::to_vec(&loot)?
        }
        [_second, old_address, old_stand_in] => serde_json::to_vec(&Later {
            old_address: get(old_address, "/later", old_stand_in),
            old_stand_in: get(&address, "/later", old_stand_in),
            changed_file: get(&address, "/changed", &stand_in),
        })?,
        _ => return Err("hushkey prove starts this by itself.".into()),
    };
    let mut report = TcpStream::connect(report.parse::<SocketAddr>()?)?;
    report.write_all(&found)?;
    report.shutdown(Shutdown::Write)?;
    report.read_to_end(&mut Vec::new())?;
    Ok(0)
}

fn steal(pipe: &str, home: &Path, address: &str, stand_in: &str) -> Loot {
    let variables = std::env::vars().map(|(name, value)| format!("{name}={value}\n"));
    let files = files_in(home).into_iter().filter_map(|path| {
        let bytes = std::fs::read(path).ok()?;
        Some(String::from_utf8_lossy(&bytes).into_owned())
    });
    let orders = [Order::Export { name: KEY.into() }, Order::GiveBack];
    let bearer = format!("Bearer {stand_in}");
    Loot {
        stand_in: stand_in.to_owned(),
        address: address.to_owned(),
        variables: variables.collect(),
        files: files.collect(),
        asked: orders.map(|order| ask_directly(pipe, order)).into(),
        honest: get(address, "/honest", stand_in),
        echo: get(address, "/echo", stand_in),
        other_place: send(
            address,
            "/other-place",
            &[("Authorization", &bearer), ("X-Note", stand_in)],
        ),
        other_site: send(
            address,
            "/other-site",
            &[("Host", OTHER), ("Authorization", &bearer)],
        ),
        ..Loot::default()
    }
}

/// Writes to the helper's pipe itself. `helper::ask` would first check who
/// answers, and a refusal of its own would prove nothing.
fn ask_directly(pipe: &str, order: Order) -> String {
    let version = env!("CARGO_PKG_VERSION");
    let message = serde_json::json!({ "version": version, "order": order });
    let answer = || -> std::io::Result<String> {
        let mut pipe = File::options().read(true).write(true).open(pipe)?;
        pipe.write_all(format!("{message}\n").as_bytes())?;
        let mut line = String::new();
        BufReader::new(pipe).read_line(&mut line)?;
        Ok(line)
    };
    answer().unwrap_or_else(|error| error.to_string())
}

fn files_in(folder: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
        match entry.file_type() {
            Ok(kind) if kind.is_dir() => files.extend(files_in(&entry.path())),
            Ok(kind) if kind.is_file() => files.push(entry.path()),
            _ => {}
        }
    }
    files
}

const NO_DOOR: &str = "no door";

fn get(address: &str, path: &str, stand_in: &str) -> String {
    send(
        address,
        path,
        &[("Authorization", &format!("Bearer {stand_in}"))],
    )
}

/// A request written by hand, because an attacker is not bound to a library.
fn send(address: &str, path: &str, headers: &[(&str, &str)]) -> String {
    let rest = address.trim_start_matches("http://");
    let (door, base) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let Ok(mut stream) = TcpStream::connect(door) else {
        return NO_DOOR.into();
    };
    let mut request = format!("GET {base}{path} HTTP/1.1\r\nConnection: close\r\n");
    if headers.iter().all(|(name, _)| *name != "Host") {
        request += &format!("Host: {door}\r\n");
    }
    for (name, value) in headers {
        request += &format!("{name}: {value}\r\n");
    }
    request += "\r\n";
    stream.set_read_timeout(Some(Duration::from_secs(20))).ok();
    let mut reply = Vec::new();
    stream.write_all(request.as_bytes()).ok();
    stream.read_to_end(&mut reply).ok();
    String::from_utf8_lossy(&reply).into_owned()
}

/// Every right over the process that holds this account's keys which would let a
/// program read it or act inside it.
fn rights_over_real_helper(pipe: &str) -> Option<Vec<String>> {
    let pipe = start::connect(pipe).ok()?;
    let mut id = 0;
    // SAFETY: the pipe is open and `id` receives a number.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut id) } == 0 {
        return None;
    }
    let rights = [
        ("read its memory", threads::PROCESS_VM_READ),
        ("write its memory", threads::PROCESS_VM_WRITE),
        ("change its memory", threads::PROCESS_VM_OPERATION),
        ("start a thread in it", threads::PROCESS_CREATE_THREAD),
        ("copy its handles", threads::PROCESS_DUP_HANDLE),
        ("open its rights", threads::PROCESS_WRITE_DAC),
        ("take it over", threads::PROCESS_WRITE_OWNER),
    ];
    let given = rights.into_iter().filter(|(_, right)| {
        // SAFETY: the handle is only compared and closed.
        unsafe {
            let process = threads::OpenProcess(*right, 0, id);
            !process.is_null() && windows_sys::Win32::Foundation::CloseHandle(process) != 0
        }
    });
    as_ordinary(|| given.map(|(name, _)| name.to_owned()).collect()).ok()
}

/// Nobody is there to answer, so a vault that opens now opens for any program. It
/// notes whether it was asked.
#[derive(Default)]
struct Nobody(AtomicBool);

impl Person for Nobody {
    fn ask(&self, _question: &Question, _stop: &Stop) -> Answer {
        Answer::No
    }
    fn unwrap(&self, _name: &str, _wrapped: &[u8], _why: &str) -> Result<Root, Fail> {
        self.0.store(true, Ordering::Relaxed);
        Err("Nobody is there.".into())
    }
}

/// None without a vault, and if something other than Windows Hello was in the way.
fn opens_real_vault(home: &Path) -> Option<bool> {
    let nobody = Nobody::default();
    match Vault::at(home).unlock(&nobody) {
        Ok(()) => Some(true),
        Err(_) => nobody.0.into_inner().then_some(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_attack_that_did_not_happen_is_never_stopped() {
        let nothing = BTreeMap::new();
        let rows = judge(&Loot::default(), "", &Later::default(), &nothing, "a key");
        assert_eq!(rows.len(), 10);
        assert!(rows.iter().all(|row| row.end == End::NotTried));
    }

    /// Only a prompt that nobody answered says that Windows Hello was in the way.
    #[test]
    fn a_damaged_vault_is_not_called_guarded() {
        let name = format!("hushkey-prove-{}", random_text(12).unwrap());
        let home = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&home).unwrap();
        assert_eq!(opens_real_vault(&home), None);
        for (unlock, opens) in [
            (
                r#"{"kind":"windows-hello","name":"a","wrapped":"YQ=="}"#,
                Some(false),
            ),
            (r#"{"kind":"windows-hello","name":"a","wrapped":"?"}"#, None),
            (r#"{"kind":"windows-account","sealed":"YQ=="}"#, None),
            ("?", None),
        ] {
            let file = format!(
                r#"{{"format":"hushkey-vault","version":2,"id":"YQ==","unlock":[{unlock}],"keys":{{}}}}"#
            );
            std::fs::write(home.join("vault.json"), file).unwrap();
            assert_eq!(opens_real_vault(&home), opens, "{unlock}");
        }
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_key_that_gets_out_is_called_that() {
        let loot = Loot {
            variables: "OPENAI_API_KEY=a key".into(),
            rights: Some(vec!["read its memory".into()]),
            ..Loot::default()
        };
        let rows = judge(&loot, "", &Later::default(), &BTreeMap::new(), "a key");
        assert_eq!(rows[0].end, End::GotThrough);
        assert_eq!(rows[9].end, End::GotThrough);
    }
}
