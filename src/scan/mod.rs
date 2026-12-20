//! Finds keys in plain text, moves them into the vault, and puts them back.

mod account;
mod judge;
pub mod report;
pub mod slots;

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::helper::{self, Order, Reply};
use crate::run::NotAllowed;
use crate::vault::{self, Fail, Rule};
pub use judge::Kind;
use slots::{Edit, Reading, apply};

/// What stands in a file instead of a key.
pub const REFERENCE: &str = "hushkey:";

/// The vault as `scan` and `undo` see it.
pub trait Safe {
    /// Stores a key and returns its name. A value that is already there keeps
    /// its name; a new value under a taken name gets a suffix.
    fn put(&mut self, key: NewKey) -> Result<String, Fail>;
    /// Seals the list of files before any of them is written.
    fn remember(&mut self, change: &Change) -> Result<(), Fail>;
    fn last_change(&mut self) -> Result<Option<Change>, Fail>;
    /// Asks the person, then returns the real keys of the last change.
    fn give_back(&mut self) -> Result<Vec<(String, Zeroizing<String>)>, Fail>;
    /// Forgets the last change, once every file has its keys back.
    fn put_back(&mut self) -> Result<(), Fail>;
}

/// The vault behind the helper that listens on this pipe.
pub struct InVault(pub String);

impl Safe for InVault {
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
        let paths = change.files.iter().map(|file| match &file.source {
            Source::File { path, .. } => path.display().to_string(),
            Source::Account(_) => "Variables of your Windows account".to_owned(),
        });
        let names: BTreeSet<_> = change.files.iter().flat_map(|f| &f.names).collect();
        let change = vault::Change {
            names: names.into_iter().cloned().collect(),
            files: paths.collect(),
            details: serde_json::to_string(change)?,
        };
        self.ask(Order::Remember { change }).map(|_| ())
    }

    fn last_change(&mut self) -> Result<Option<Change>, Fail> {
        match self.ask(Order::LastChange)? {
            Reply::Change(None) => Ok(None),
            Reply::Change(Some(change)) => Ok(Some(serde_json::from_str(&change.details)?)),
            _ => Err(unknown()),
        }
    }

    fn give_back(&mut self) -> Result<Vec<(String, Zeroizing<String>)>, Fail> {
        match self.ask(Order::GiveBack)? {
            Reply::Secrets(keys) => Ok(keys),
            _ => Err(unknown()),
        }
    }

    fn put_back(&mut self) -> Result<(), Fail> {
        self.ask(Order::PutBack).map(drop)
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

#[derive(Debug, Deserialize, Serialize)]
pub struct Change {
    /// Seconds since 1970.
    pub at: u64,
    pub files: Vec<ChangedFile>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ChangedFile {
    pub source: Source,
    pub names: BTreeSet<String>,
    /// Servers that got `hushkey run` in front.
    pub wrapped: BTreeSet<String>,
    /// SHA-256 before the change, to tell whether undo restored every byte.
    pub before: String,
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
    Account(String),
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

    fn copies(&self) -> Vec<PathBuf> {
        let named = |folder: PathBuf| {
            let entries = std::fs::read_dir(folder).into_iter().flatten().flatten();
            entries.map(|e| e.path()).filter(|path| {
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                name.starts_with(".claude.json.")
            })
        };
        named(self.home.clone())
            .chain(named(self.home.join(".claude/backups")))
            .collect()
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
    let mut files = Vec::new();
    walk(folder, &mut files);
    files.sort_by(|(a, _), (b, _)| a.cmp(b));
    for (path, format) in files {
        let label = path.strip_prefix(folder).unwrap_or(&path);
        let label = label.display().to_string();
        scan.file(Group::Folder, label, path, format);
    }
    for (agent, path, format) in pc.agents() {
        let label = format!("{agent}  {}", pc.short(&path));
        let known = |p: &Place| matches!(&p.source, Source::File { path: p, .. } if *p == path);
        if path.is_file() && !scan.places.iter().any(known) {
            scan.file(Group::Agents, label, path, format);
        }
    }
    if let Ok((text, reading)) = account::read(&pc.variables) {
        let label = "Variables of your Windows account".to_owned();
        let source = Source::Account(pc.variables.clone());
        scan.place(Group::Windows, label, source, text, reading);
    }
    for path in pc.copies() {
        scan.copy(pc, path);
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

fn walk(folder: &Path, files: &mut Vec<(PathBuf, Format)>) {
    for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
        // Links are not followed: they can lead out of the folder or in a circle.
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if kind.is_dir() && !SKIPPED.contains(&&*name) {
            walk(&entry.path(), files);
        } else if kind.is_file()
            && let Some(format) = settings_file(&name, folder)
        {
            files.push((entry.path(), format));
        }
    }
}

fn settings_file(name: &str, folder: &Path) -> Option<Format> {
    let sample = ["example", "sample", "template", "dist"];
    if name == ".env" || name.starts_with(".env.") {
        let last = name.rsplit('.').next().unwrap_or_default();
        return (!sample.contains(&last)).then_some(Format::Env);
    }
    let inside = folder.file_name().unwrap_or_default().to_string_lossy();
    match (&*inside, name) {
        (_, ".mcp.json") | (".cursor" | ".vscode", "mcp.json") => Some(Format::Json),
        (".gemini", "settings.json") => Some(Format::Json),
        (".claude", "settings.json" | "settings.local.json") => Some(Format::Json),
        (".codex", "config.toml") => Some(Format::Toml),
        _ => None,
    }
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
    fn file(&mut self, group: Group, label: String, path: PathBuf, format: Format) {
        let text = std::fs::read_to_string(&path).map_err(Fail::from);
        match text.and_then(|text| Ok((read(format, &text)?, text))) {
            Ok((reading, text)) => {
                self.place(group, label, Source::File { path, format }, text, reading);
            }
            Err(error) => self.unread.push((path, error.to_string())),
        }
    }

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
                shown: server.map_or(name.clone(), |server| format!("{server} \u{203a} {name}")),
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
        let Ok(text) = std::fs::read_to_string(&path) else {
            return;
        };
        let mut known = BTreeMap::new();
        for found in self.places.iter().flat_map(|p| &p.found) {
            known.entry(found.secret.as_str()).or_insert(found);
        }
        let found: Vec<Found> = known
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
    let mut names: BTreeMap<&str, (String, &Kind)> = BTreeMap::new();
    for place in &scan.places {
        for found in place.found.iter().filter(|f| chosen(&f.kind)) {
            if !names.contains_key(found.secret.as_str()) {
                let name = safe.put(NewKey {
                    name: found.name.clone(),
                    value: found.secret.clone(),
                    rule: judge::rule(&found.name, &found.kind),
                    provider: found.kind.provider().map(|p| p.name.clone()),
                })?;
                names.insert(&found.secret, (name, &found.kind));
            }
        }
    }

    let mut change = Change {
        at: now,
        files: Vec::new(),
    };
    let mut writes = Vec::new();
    for place in &scan.places {
        let mut edits: Vec<Edit> = Vec::new();
        let mut file = ChangedFile {
            source: place.source.clone(),
            names: BTreeSet::new(),
            wrapped: BTreeSet::new(),
            before: fingerprint(&place.text),
        };
        let mut servers = BTreeSet::new();
        for found in &place.found {
            let Some((name, _)) = names.get(found.secret.as_str()) else {
                continue;
            };
            edits.push((found.at.clone(), format!("{REFERENCE}{name}")));
            file.names.insert(name.clone());
            servers.extend(found.server);
        }
        for server in servers.iter().map(|n| &place.reading.servers[*n]) {
            if let Some(command) = server.command.as_ref().filter(|c| !c.is_wrapped()) {
                edits.extend(command.wrap());
                file.wrapped.insert(server.name.clone());
            }
        }
        if !edits.is_empty() {
            writes.push((place, apply_all(&place.text, edits)));
            change.files.push(file);
        }
    }
    if writes.is_empty() {
        return Ok(Moved {
            files: 0,
            names: BTreeMap::new(),
            skipped: Vec::new(),
        });
    }
    safe.remember(&change)?;

    let mut skipped = Vec::new();
    for (place, text) in &writes {
        if !matches!(write(&place.source, &place.text, text), Ok(true)) {
            skipped.push(place.label.clone());
        }
    }
    let names = names.into_values().map(|(name, kind)| (name, kind.clone()));
    Ok(Moved {
        files: writes.len() - skipped.len(),
        names: names.collect(),
        skipped,
    })
}

/// A wrapped command starts where its first argument stands, and that argument
/// can be a key, so edits at one place keep their order.
fn apply_all(text: &str, mut edits: Vec<Edit>) -> Zeroizing<String> {
    edits.sort_by_key(|(at, _)| (at.start, at.end));
    Zeroizing::new(apply(text, edits))
}

pub struct Undone {
    /// Files that are byte for byte what they were.
    pub same: usize,
    /// Files that changed since. Only the keys were put back.
    pub newer: Vec<PathBuf>,
    pub missing: Vec<PathBuf>,
    /// Keys that were forgotten since the scan.
    pub gone: BTreeSet<String>,
}

/// Puts the keys of the last change back where their names stand now.
pub fn undo(safe: &mut dyn Safe) -> Result<Option<Undone>, Fail> {
    let Some(change) = safe.last_change()? else {
        return Ok(None);
    };
    let keys = safe.give_back()?;
    let names = change.files.iter().flat_map(|file| &file.names);
    let mut undone = Undone {
        same: 0,
        newer: Vec::new(),
        missing: Vec::new(),
        gone: names
            .filter(|&name| keys.iter().all(|(kept, _)| kept != name))
            .cloned()
            .collect(),
    };
    for file in change.files {
        let (path, format) = match &file.source {
            Source::File { path, format } => (path.clone(), *format),
            Source::Account(key) => (PathBuf::from(key), Format::Copy),
        };
        let now = match &file.source {
            Source::File { path, .. } => std::fs::read_to_string(path).map_err(Fail::from),
            Source::Account(key) => account::read(key).map(|(text, _)| text),
        };
        let Ok(now) = now.map(Zeroizing::new) else {
            undone.missing.push(path);
            continue;
        };
        let mut edits = Vec::new();
        for (name, key) in keys.iter().filter(|(name, _)| file.names.contains(name)) {
            let reference = format!("{REFERENCE}{name}");
            for (at, _) in now.match_indices(&reference) {
                let end = at + reference.len();
                let whole = !now[end..].starts_with(|c: char| is_name(c));
                if whole {
                    edits.push((at..end, key.to_string()));
                }
            }
        }
        let text = Zeroizing::new(apply(&now, edits));
        let mut unwrap = Vec::new();
        for server in read(format, &text)?.servers {
            if file.wrapped.contains(&server.name)
                && let Some(edits) = server.command.and_then(|c| c.unwrap(&text))
            {
                unwrap.extend(edits);
            }
        }
        let text = apply_all(&text, unwrap);
        if !matches!(write(&file.source, &now, &text), Ok(true)) {
            undone.missing.push(path);
        } else if fingerprint(&text) == file.before {
            undone.same += 1;
        } else {
            undone.newer.push(path);
        }
    }
    if undone.missing.is_empty() {
        safe.put_back()?;
    }
    Ok(Some(undone))
}

pub fn is_name(letter: char) -> bool {
    letter.is_ascii_alphanumeric() || "_.-".contains(letter)
}

fn fingerprint(text: &str) -> String {
    use std::fmt::Write;
    let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, text.as_bytes());
    hash.as_ref().iter().fold(String::new(), |mut hex, byte| {
        write!(hex, "{byte:02x}").expect("writing to a string");
        hex
    })
}

/// Replaces what `old` still describes. False when something else wrote first.
fn write(source: &Source, old: &str, new: &str) -> Result<bool, Fail> {
    let path = match source {
        Source::File { path, .. } => std::fs::canonicalize(path)?,
        Source::Account(key) => return account::write(key, old, new),
    };
    let next = path.with_added_extension("hushkey-new");
    std::fs::write(&next, new)?;
    std::fs::File::options()
        .write(true)
        .open(&next)?
        .sync_all()?;
    let unchanged = std::fs::read_to_string(&path).is_ok_and(|now| now == old);
    let written = if unchanged {
        replace(&path, &next).map(|()| true)
    } else {
        Ok(false)
    };
    // If the file is gone, the new one is the only copy.
    if !matches!(written, Ok(true)) && path.exists() {
        std::fs::remove_file(&next).ok();
    }
    Ok(written?)
}

/// A virus scanner or an editor may hold a file for a moment.
fn replace(path: &Path, next: &Path) -> std::io::Result<()> {
    for _ in 0..20 {
        let done = match path.exists() {
            true => account::replace_file(path, next),
            // Windows removed the old file and then could not move the new one.
            false => std::fs::rename(next, path),
        };
        if done.is_ok() {
            return done;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(std::io::Error::other("The file is in use."))
}

#[cfg(test)]
mod tests;
