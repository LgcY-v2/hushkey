//! Finds keys in plain text, moves them into the vault, and puts them back.

pub(crate) mod account;
mod judge;
mod replace;
pub mod report;
pub mod slots;
mod undo;

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::helper::{self, Order, Reply};
use crate::run::NotAllowed;
use crate::vault::{self, Fail, Rule};
pub use judge::Kind;
use replace::write;
use slots::Reading;
use undo::Patch;
pub use undo::{Undone, undo};

/// What stands in a file instead of a key.
pub const REFERENCE: &str = "hushkey:";

/// The vault as `scan` and `undo` see it.
pub trait Safe {
    /// The same pipe identifies the vault to all clients. Tests own their stores.
    fn pipe(&self) -> Option<&str> {
        None
    }
    fn verify(&mut self, keys: BTreeMap<String, Option<String>>) -> Result<(), Fail>;
    /// Stores a key and returns its name. A value that is already there keeps
    /// its name; a new value under a taken name gets a suffix.
    fn put(&mut self, key: NewKey) -> Result<String, Fail>;
    /// Seals the list of files before any of them is written.
    fn remember(&mut self, change: &Change) -> Result<(), Fail>;
    fn last_change(&mut self) -> Result<Option<Change>, Fail>;
    /// Asks the person, then returns the real keys of the last change.
    fn give_back(&mut self) -> Result<Vec<(String, Zeroizing<String>)>, Fail>;
    fn finish(&mut self, previous: &Change, remaining: &Change) -> Result<(), Fail>;
}

/// The vault behind the helper that listens on this pipe.
pub struct InVault(pub String);

// One scan/undo across clients, including the time spent writing local files.
// Closing the client (even by force) releases the last handle automatically.
pub(crate) fn exclusive(pipe: &str) -> Result<OwnedHandle, Fail> {
    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    let name: Vec<u16> = format!("Global\\Hushkey-move-{}", fingerprint(pipe))
        .encode_utf16()
        .chain([0])
        .collect();
    // SAFETY: name is terminated. The handle is used for its lifetime only.
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    if handle.is_null() {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: read immediately on the same thread, before any other Win32 call.
    let busy = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    // SAFETY: CreateMutex returned one owned, non-null handle.
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    if busy {
        return Err(
            "Another move, undo or key change is in progress. Try again when it finishes.".into(),
        );
    }
    Ok(handle)
}

impl Safe for InVault {
    fn pipe(&self) -> Option<&str> {
        Some(&self.0)
    }
    fn verify(&mut self, keys: BTreeMap<String, Option<String>>) -> Result<(), Fail> {
        match self.ask(Order::Verify { keys })? {
            Reply::Done => Ok(()),
            _ => Err(unknown()),
        }
    }

    fn put(&mut self, key: NewKey) -> Result<String, Fail> {
        let order = Order::Put {
            name: key.name,
            value: key.value,
            rule: key.rule,
            provider: key.provider,
        };
        match self.ask(order)? {
            Reply::Name(name) => Ok(name),
            _ => Err(unknown()),
        }
    }

    fn remember(&mut self, change: &Change) -> Result<(), Fail> {
        let change = change.record()?;
        match self.ask(Order::Remember { change })? {
            Reply::Done => Ok(()),
            _ => Err(unknown()),
        }
    }

    fn last_change(&mut self) -> Result<Option<Change>, Fail> {
        match self.ask(Order::LastChange)? {
            Reply::Change(None) => Ok(None),
            Reply::Change(Some(change)) => {
                let message = "This undo record predates exact edit tracking or is unreadable. The files and record were left alone.";
                Ok(Some(
                    serde_json::from_str(&change.details).map_err(|_| message)?,
                ))
            }
            _ => Err(unknown()),
        }
    }

    fn give_back(&mut self) -> Result<Vec<(String, Zeroizing<String>)>, Fail> {
        match self.ask(Order::GiveBack)? {
            Reply::Secrets(keys) => Ok(keys),
            _ => Err(unknown()),
        }
    }

    fn finish(&mut self, previous: &Change, remaining: &Change) -> Result<(), Fail> {
        let id = previous.record()?.id();
        let remaining = (!remaining.files.is_empty())
            .then(|| remaining.record())
            .transpose()?;
        match self.ask(Order::PutBack { id, remaining })? {
            Reply::Done => Ok(()),
            _ => Err(unknown()),
        }
    }
}

impl Change {
    fn record(&self) -> Result<vault::Change, Fail> {
        let paths = self.files.iter().map(|file| match &file.source {
            Source::File { path, .. } => path.display().to_string(),
            Source::Account(v) => format!("Windows variable {}", v.name),
        });
        let names: BTreeSet<_> = self.files.iter().flat_map(|f| f.keys.keys()).collect();
        Ok(vault::Change {
            names: names.into_iter().cloned().collect(),
            files: paths.collect(),
            details: serde_json::to_string(self)?,
        })
    }
}

impl InVault {
    fn ask(&self, order: Order) -> Result<Reply, Fail> {
        match helper::ask(&self.0, order)? {
            Reply::No(text) => Err(NotAllowed { code: 77, text }.into()),
            Reply::NoAnswer(text) => Err(NotAllowed { code: 75, text }.into()),
            reply => Ok(reply),
        }
    }
}

fn unknown() -> Fail {
    helper::UNKNOWN_ANSWER.into()
}

pub struct NewKey {
    pub name: String,
    pub value: Zeroizing<String>,
    pub rule: Rule,
    pub provider: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Change {
    id: String,
    /// Seconds since 1970.
    pub at: u64,
    pub files: Vec<ChangedFile>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ChangedFile {
    pub source: Source,
    keys: BTreeMap<String, String>,
    before: String,
    after: String,
    edits: Vec<Patch>,
    context: String,
    stage: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Source {
    File {
        path: PathBuf,
        format: Format,
    },
    /// The variables Windows gives to every program of this user, by the
    /// registry key that holds them.
    Account(account::Variable),
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    Env,
    Json,
    Toml,
    /// A backup an agent keeps. Only keys found elsewhere are looked for.
    Copy,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Group {
    Folder,
    Agents,
    Windows,
}

pub struct Place {
    pub group: Group,
    pub label: String,
    pub source: Source,
    pub found: Vec<Found>,
    text: Zeroizing<String>,
    reading: Reading,
}

pub struct Found {
    /// What a person reads: the server and the variable.
    pub shown: String,
    pub name: String,
    pub secret: Zeroizing<String>,
    pub kind: Kind,
    at: Range<usize>,
    server: Option<usize>,
}

#[derive(Default)]
pub struct Scan {
    pub places: Vec<Place>,
    pub public: usize,
    pub placeholders: usize,
    /// Values that already point to the vault.
    pub moved: usize,
    /// Files that look right and could not be read, with the reason.
    pub unread: Vec<(PathBuf, String)>,
}

/// Where this user's settings are. Tests use a made-up one.
pub struct Pc {
    pub home: PathBuf,
    pub app_data: PathBuf,
    /// Registry key under the current user that holds the account's variables.
    pub variables: String,
}

impl Pc {
    pub fn this() -> Result<Self, Fail> {
        let folder = |name| {
            std::env::var_os(name)
                .map(PathBuf::from)
                .ok_or(format!("Windows did not say where %{name}% is"))
        };
        Ok(Self {
            home: folder("USERPROFILE")?,
            app_data: folder("APPDATA")?,
            variables: "Environment".into(),
        })
    }

    fn agents(&self) -> Vec<(&'static str, PathBuf, Format)> {
        let home = |path| self.home.join(path);
        vec![
            ("Claude Code", home(".claude.json"), Format::Json),
            ("Claude Code", home(".claude/settings.json"), Format::Json),
            (
                "Claude Desktop",
                self.app_data.join("Claude/claude_desktop_config.json"),
                Format::Json,
            ),
            ("Codex", home(".codex/config.toml"), Format::Toml),
            ("Cursor", home(".cursor/mcp.json"), Format::Json),
            ("Gemini", home(".gemini/settings.json"), Format::Json),
            ("Copilot", home(".copilot/mcp-config.json"), Format::Json),
            (
                "VS Code",
                self.app_data.join("Code/User/mcp.json"),
                Format::Json,
            ),
            (
                "Windsurf",
                home(".codeium/windsurf/mcp_config.json"),
                Format::Json,
            ),
        ]
    }

    /// Scan walks down from a folder. Run visits the project ancestors and
    /// only the named program's account settings. Read each path once.
    pub(crate) fn read_files<'a>(
        &self,
        folders: impl Iterator<Item = &'a Path>,
        program: Option<&str>,
        mut visit: impl FnMut(Option<&str>, PathBuf, Format, Reading, String),
    ) -> Vec<(PathBuf, String)> {
        let mut unread = vec![];
        let mut files = BTreeMap::new();
        for folder in folders {
            for (path, format) in project_files(folder, program.is_none(), &mut unread) {
                files.insert(path, (None, format));
            }
        }
        let program = program.map(|p| Path::new(p).file_stem().unwrap_or_default());
        for (agent, path, format) in self.agents() {
            let command = match agent {
                "Claude Code" => "claude",
                "VS Code" => "code",
                other => other,
            };
            if program.is_some_and(|p| !p.eq_ignore_ascii_case(command)) {
                continue;
            }
            match path.try_exists() {
                Ok(true) => {
                    files.insert(path, (Some(agent), format));
                }
                Ok(false) => {}
                Err(error) => unread.push((path, error.to_string())),
            }
        }
        for (path, (agent, format)) in files {
            match read_file(&path, format) {
                Ok((reading, text)) => visit(agent, path, format, reading, text),
                Err(error) => unread.push((path, error.to_string())),
            }
        }
        unread
    }

    fn short(&self, path: &Path) -> String {
        match path.strip_prefix(&self.home) {
            Ok(rest) => format!("~\\{}", rest.display()),
            Err(_) => path.display().to_string(),
        }
        .replace('/', "\\")
    }
}

/// Reads the folder, the agents' settings, and the account's variables.
pub fn scan(pc: &Pc, folder: &Path) -> Scan {
    let mut scan = Scan::default();
    scan.unread = pc.read_files(
        std::iter::once(folder),
        None,
        |agent, path, format, reading, text| {
            let (group, label) = match agent {
                Some(agent) => (Group::Agents, format!("{agent}  {}", pc.short(&path))),
                None => (
                    Group::Folder,
                    path.strip_prefix(folder)
                        .unwrap_or(&path)
                        .display()
                        .to_string(),
                ),
            };
            scan.place(group, label, Source::File { path, format }, text, reading);
        },
    );
    match account::read(&pc.variables) {
        Ok(values) => {
            for (variable, text) in values {
                let label = format!("Windows variable {}", variable.name);
                let reading = variable.reading(&text);
                scan.place(
                    Group::Windows,
                    label,
                    Source::Account(variable),
                    text,
                    reading,
                );
            }
        }
        Err(error) => scan
            .unread
            .push((pc.variables.clone().into(), error.to_string())),
    }
    for folder in [pc.home.clone(), pc.home.join(".claude/backups")] {
        if folder != pc.home && matches!(folder.try_exists(), Ok(false)) {
            continue;
        }
        let mut errors = Vec::new();
        for entry in entries(&folder, &mut errors) {
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with(".claude.json.")
            {
                scan.copy(pc, entry.path());
            }
        }
        scan.unread.extend(errors);
    }
    scan
}

const SKIPPED: [&str; 14] = [
    "node_modules",
    "AppData",
    "target",
    "dist",
    "build",
    "venv",
    "site-packages",
    "__pycache__",
    "vendor",
    ".git",
    ".venv",
    ".next",
    ".cache",
    ".tox",
];

fn entries<'a>(
    folder: &'a Path,
    unread: &'a mut Vec<(PathBuf, String)>,
) -> impl Iterator<Item = std::fs::DirEntry> + 'a {
    let dir = match std::fs::read_dir(folder) {
        Ok(dir) => Some(dir),
        Err(error) => {
            unread.push((folder.into(), error.to_string()));
            None
        }
    };
    dir.into_iter().flatten().filter_map(|entry| match entry {
        Ok(entry) => Some(entry),
        Err(error) => {
            unread.push((folder.into(), error.to_string()));
            None
        }
    })
}

// Scan descends into projects. Run visits each ancestor up to the project root
// and only its settings directories. Both recognize the same paths.
const SETTINGS: &[(&str, &str, Format)] = &[
    (".cursor", "mcp.json", Format::Json),
    (".vscode", "mcp.json", Format::Json),
    (".gemini", "settings.json", Format::Json),
    (".claude", "settings.json", Format::Json),
    (".claude", "settings.local.json", Format::Json),
    (".codex", "config.toml", Format::Toml),
];

fn project_files(
    folder: &Path,
    recursive: bool,
    unread: &mut Vec<(PathBuf, String)>,
) -> Vec<(PathBuf, Format)> {
    let mut files = Vec::new();
    let mut pending = vec![folder.to_owned()];
    while let Some(dir) = pending.pop() {
        let inside = dir
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        let mut errors = Vec::new();
        for entry in entries(&dir, &mut errors) {
            let kind = match entry.file_type() {
                Ok(kind) => kind,
                Err(error) => {
                    unread.push((entry.path(), error.to_string()));
                    continue;
                }
            };
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if kind.is_dir() {
                if (recursive && !SKIPPED.iter().any(|d| d.eq_ignore_ascii_case(&name)))
                    || (dir == folder && SETTINGS.iter().any(|(d, _, _)| *d == name))
                {
                    pending.push(entry.path());
                }
            } else if kind.is_file() {
                let format = match name.as_str() {
                    ".mcp.json" => Some(Format::Json),
                    ".env" => Some(Format::Env),
                    n if n.starts_with(".env.") => {
                        let sample = ["example", "sample", "template", "dist"];
                        (!sample.contains(&n.rsplit('.').next().unwrap_or_default()))
                            .then_some(Format::Env)
                    }
                    _ => SETTINGS
                        .iter()
                        .find(|(d, n, _)| *d == inside && *n == name)
                        .map(|(_, _, f)| *f),
                };
                if let Some(format) = format {
                    files.push((entry.path(), format));
                }
            }
        }
        unread.extend(errors);
    }
    files
}

fn read_file(path: &Path, format: Format) -> Result<(Reading, String), Fail> {
    let text = std::fs::read_to_string(path)?;
    Ok((read(format, &text)?, text))
}

fn read(format: Format, text: &str) -> Result<Reading, Fail> {
    match format {
        Format::Env => Ok(slots::env(text)),
        Format::Json => slots::json(text),
        Format::Toml => slots::toml(text),
        Format::Copy => Ok(Reading::default()),
    }
}

impl Scan {
    fn place(
        &mut self,
        group: Group,
        label: String,
        source: Source,
        text: String,
        reading: Reading,
    ) {
        let agent = match (&source, group) {
            (Source::File { .. }, Group::Folder) => None,
            (Source::File { .. }, _) => label.split("  ").next(),
            (Source::Account(_), _) => Some(""),
        };
        let mut found = Vec::new();
        for slot in &reading.slots {
            let beside = reading.slots.iter().filter(|s| s.server == slot.server);
            let (at, kind) = match judge::judge(slot, beside, agent) {
                judge::Verdict::Key(at, kind) => (at, kind),
                judge::Verdict::Public => {
                    self.public += 1;
                    continue;
                }
                judge::Verdict::Placeholder => {
                    self.placeholders += 1;
                    continue;
                }
                judge::Verdict::Moved => {
                    self.moved += 1;
                    continue;
                }
                judge::Verdict::Nothing => continue,
            };
            let name = judge::name(slot, &kind);
            let server = slot.server.map(|n| reading.servers[n].name.as_str());
            found.push(Found {
                shown: server.map_or(name.clone(), |server| format!("{server} > {name}")),
                name,
                secret: Zeroizing::new(slot.value[at.clone()].to_owned()),
                kind,
                at: slot.at.start + at.start..slot.at.start + at.end,
                server: slot.server,
            });
        }
        if !found.is_empty() {
            self.places.push(Place {
                group,
                label,
                source,
                found,
                text: Zeroizing::new(text),
                reading,
            });
        }
    }

    /// Looks in a backup for the keys that were found in the real files.
    fn copy(&mut self, pc: &Pc, path: PathBuf) {
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) => {
                self.unread.push((path, error.to_string()));
                return;
            }
        };
        let mut known = BTreeMap::new();
        for found in self.places.iter().flat_map(|p| &p.found) {
            known.entry(found.secret.as_str()).or_insert(found);
        }
        let mut found: Vec<Found> = known
            .iter()
            .flat_map(|(secret, first)| {
                text.match_indices(secret).map(|(at, _)| Found {
                    shown: first.name.clone(),
                    name: first.name.clone(),
                    secret: first.secret.clone(),
                    kind: first.kind.clone(),
                    at: at..at + secret.len(),
                    server: None,
                })
            })
            .collect();
        // A longer value can include a shorter one. Each byte belongs to
        // at most one match, with the longest prefix taking precedence.
        found.sort_by_key(|f| (f.at.start, std::cmp::Reverse(f.at.end)));
        let mut end = 0;
        found.retain(|f| {
            if f.at.start < end {
                return false;
            }
            end = f.at.end;
            true
        });
        if !found.is_empty() {
            self.places.push(Place {
                group: Group::Agents,
                label: format!("Claude Code backup  {}", pc.short(&path)),
                source: Source::File {
                    path,
                    format: Format::Copy,
                },
                found,
                text: Zeroizing::new(text),
                reading: Reading::default(),
            });
        }
    }

    pub fn keys(&self) -> BTreeSet<&str> {
        let found = self.places.iter().flat_map(|p| &p.found);
        found.map(|f| f.secret.as_str()).collect()
    }

    fn keys_where(&self, test: impl Fn(&Kind) -> bool) -> usize {
        let found = self.places.iter().flat_map(|p| &p.found);
        let chosen = found.filter(|f| test(&f.kind)).map(|f| f.secret.as_str());
        chosen.collect::<BTreeSet<_>>().len()
    }
}

pub struct Moved {
    pub files: usize,
    /// MCP servers that now start through `hushkey run`.
    pub servers: usize,
    pub names: BTreeMap<String, Kind>,
    /// Files that changed while `scan` waited. They still hold their keys.
    pub skipped: Vec<String>,
}

/// Stores the chosen keys, seals the list of files, and then rewrites them.
/// A crash at any point leaves either the key in its file or a list that
/// `undo` can use.
pub fn move_keys(
    scan: &Scan,
    safe: &mut dyn Safe,
    chosen: impl Fn(&Kind) -> bool,
    now: u64,
) -> Result<Moved, Fail> {
    let _guard = safe.pipe().map(exclusive).transpose()?;
    let mut change = Change {
        id: vault::random_text(26)?,
        at: now,
        files: Vec::new(),
    };
    let mut writes = Vec::new();
    let mut names = BTreeMap::new();
    let mut stored: Vec<(&str, Rule, String)> = vec![];
    let mut skipped = Vec::new();
    // A raw backup has no field names. A shared value there is ambiguous
    // when the person accepted one use and declined another.
    // Scan appends the backups after all the original fields.
    let mut declined = BTreeSet::new();
    for place in &scan.places {
        let copy = matches!(
            place.source,
            Source::File {
                format: Format::Copy,
                ..
            }
        );
        let mut edits = vec![];
        let mut keys = BTreeMap::new();
        let mut servers = BTreeSet::new();
        for found in &place.found {
            if !chosen(&found.kind) {
                declined.insert(found.secret.as_str());
                continue;
            }
            if copy && declined.contains(found.secret.as_str()) {
                continue;
            }
            let rule = judge::rule(&found.name, &found.kind);
            let name = if let Some((_, _, name)) = stored
                .iter()
                .find(|(value, r, _)| *value == found.secret.as_str() && *r == rule)
            {
                name.clone()
            } else {
                let name = safe.put(NewKey {
                    name: found.name.clone(),
                    value: found.secret.clone(),
                    rule: rule.clone(),
                    provider: found.kind.provider().map(|p| p.name.clone()),
                })?;
                stored.push((&found.secret, rule, name.clone()));
                name
            };
            edits.push((found.at.clone(), format!("{REFERENCE}{name}")));
            keys.insert(name.clone(), fingerprint(&found.secret));
            names.insert(name, found.kind.clone());
            servers.extend(found.server);
        }
        if edits.is_empty() {
            continue;
        }
        let commands = servers.iter().filter_map(|n| {
            let command = place.reading.servers[*n].command.as_ref();
            command.filter(|command| !command.is_wrapped())
        });
        let mut wrapped = 0;
        for command in commands {
            edits.extend(command.wrap());
            wrapped += 1;
        }
        match ChangedFile::prepare(place, edits, keys) {
            Ok((file, text)) => {
                change.files.push(file);
                writes.push((place, text, wrapped));
            }
            Err(_) => skipped.push(format!("{} could not be rewritten safely", place.label)),
        }
    }
    let (mut written, mut started) = (0, 0);
    if !writes.is_empty() {
        safe.remember(&change)?;
        let mut kept = change.clone();
        let mut pending = Vec::new();
        for (file, (place, text, wrapped)) in kept.files.drain(..).zip(&writes) {
            let result = write(&file.source, &file.stage, &place.text, text, || {
                // Only moved keys belong to undo. Verify the other references
                // in the same file too, without opening their values.
                let mut expected = BTreeMap::new();
                let mut check = |value: &str| {
                    for name in crate::swap::names_in(value) {
                        expected.insert(name.to_owned(), None);
                    }
                };
                if matches!(
                    file.source,
                    Source::File {
                        format: Format::Copy,
                        ..
                    }
                ) {
                    check(text);
                } else {
                    for slot in &place.reading.slots {
                        check(&slot.value);
                    }
                }
                expected.extend(file.keys.iter().map(|(k, v)| (k.clone(), Some(v.clone()))));
                safe.verify(expected)
            });
            match result {
                Ok(true) => {
                    written += 1;
                    started += wrapped;
                    pending.push(file);
                }
                Ok(false) => {
                    skipped.push(format!("{} changed. Kept the newer version", place.label))
                }
                Err(error) => {
                    skipped.push(format!("{} ({error})", place.label));
                    // A failed rollback is still undoable. Never drop that record.
                    if file.needs_undo() {
                        pending.push(file);
                    }
                }
            }
        }
        kept.files = pending;
        if kept.files.len() != change.files.len() {
            safe.finish(&change, &kept)?;
        }
        names.retain(|name, _| kept.files.iter().any(|file| file.keys.contains_key(name)));
    }
    Ok(Moved {
        files: written,
        servers: started,
        names,
        skipped,
    })
}

pub(crate) fn fingerprint(text: &str) -> String {
    use std::fmt::Write;
    let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, text.as_bytes());
    hash.as_ref().iter().fold(String::new(), |mut hex, byte| {
        write!(hex, "{byte:02x}").expect("writing to a string");
        hex
    })
}

#[cfg(test)]
mod tests;
