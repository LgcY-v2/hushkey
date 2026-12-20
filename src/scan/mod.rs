//! Finds keys in plain text, moves them into the vault, and puts them back.

pub(crate) mod account;
mod judge;
mod moving;
mod replace;
pub mod report;
mod safe;
pub mod slots;
mod undo;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Range;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::swap::{REFERENCE, references};
use crate::vault::{self, Fail, Rule};
pub use judge::{Kind, SIGNS_IN, is_open_key};
pub use moving::{Moved, move_keys};
use replace::write;
pub(crate) use safe::exclusive;
pub use safe::{InVault, NewKey, Safe, Stored};
use slots::{Reading, Slot, Spelling};
pub use undo::{Change, ChangedFile, Undone, undo};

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

impl Source {
    fn reading(&self, text: &str) -> Result<Reading, Fail> {
        match self {
            Self::File { format, .. } => read(*format, text),
            Self::Account(variable) => Ok(variable.reading(text)),
        }
    }

    /// A backup an agent keeps.
    fn is_backup(&self) -> bool {
        matches!(
            self,
            Self::File {
                format: Format::Copy,
                ..
            }
        )
    }

    /// The text as it is now. None if the file or variable was deleted.
    fn current(&self) -> Result<Option<Zeroizing<String>>, Fail> {
        let text = match self {
            Self::Account(variable) => variable.current()?,
            Self::File { path, .. } => match std::fs::read_to_string(path) {
                Ok(text) => Some(text),
                // A drive that is not connected is only out of reach.
                Err(error)
                    if error.kind() == std::io::ErrorKind::NotFound
                        && path.ancestors().last().is_some_and(Path::exists) =>
                {
                    None
                }
                Err(error) => return Err(error.into()),
            },
        };
        Ok(text.map(Zeroizing::new))
    }
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File { path, .. } => {
                let path = path.display().to_string();
                f.write_str(path.strip_prefix(r"\\?\").unwrap_or(&path))
            }
            Self::Account(variable) => write!(f, "Windows variable {}", variable.name),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    Env,
    Json,
    Toml,
    /// A backup an agent keeps. A key can stand anywhere in its text.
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

impl Place {
    fn new(group: Group, label: String, source: Source, text: String, reading: Reading) -> Self {
        Self {
            group,
            label,
            source,
            found: Vec::new(),
            text: Zeroizing::new(text),
            reading,
        }
    }

    /// Where its text has one of these keys again, outside of what was found already.
    fn copies(&self, known: &BTreeMap<&str, &Found>) -> Vec<Found> {
        let text = &self.text;
        let found = self.found.iter().map(|found| found.at.clone());
        let references = references(text).into_iter().map(|(_, at)| at);
        let taken: Vec<_> = found.chain(references).collect();
        // A password can be a word in the name of a field, such as the path of a project.
        let texts = &self.reading.texts;
        let is_in_text = |at: &Range<usize>| {
            let next = texts.partition_point(|text| text.end < at.end);
            texts.get(next).is_some_and(|text| text.start <= at.start)
        };
        let mut copies = Vec::new();
        for (secret, first) in known {
            let secret = Spelling::WholeFile.spell(secret);
            let all = whole(text, &secret).filter(|at| is_in_text(at) && is_free(at, &taken));
            copies.extend(all.map(|at| Found {
                shown: first.name.clone(),
                name: first.name.clone(),
                secret: first.secret.clone(),
                kind: first.kind.clone(),
                row: 0,
                at,
                spelling: Spelling::WholeFile,
                server: None,
            }));
        }
        // A longer value can include a shorter one. Each byte belongs to
        // at most one match, with the longest prefix taking precedence.
        copies.sort_by_key(|f| (f.at.start, std::cmp::Reverse(f.at.end)));
        let mut end = 0;
        copies.retain(|f| {
            let is_next = f.at.start >= end;
            if is_next {
                end = f.at.end;
            }
            is_next
        });
        copies
    }

    /// One for each value that holds a key. An address can hold its password twice.
    fn rows(&self) -> Vec<&Found> {
        let mut seen = BTreeSet::new();
        let found = self.found.iter();
        found
            .filter(|f| seen.insert((f.row, f.secret.as_str())))
            .collect()
    }
}

pub struct Found {
    /// What a person reads: the server and the variable.
    pub shown: String,
    pub name: String,
    pub secret: Zeroizing<String>,
    pub kind: Kind,
    /// Where the value begins that it was found in. Copies in a backup count as one.
    row: usize,
    at: Range<usize>,
    spelling: Spelling,
    server: Option<usize>,
}

#[derive(Default)]
pub struct Scan {
    pub places: Vec<Place>,
    /// The label and the text of each other file that was read.
    others: Vec<(String, Zeroizing<String>)>,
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
        let mut paths = Vec::new();
        for folder in folders {
            let most = if program.is_none() { usize::MAX } else { 0 };
            let (files, _) = project_files(folder, most, &mut unread);
            paths.extend(files.into_iter().map(|(path, format)| (None, path, format)));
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
                Ok(true) => paths.push((Some(agent), path, format)),
                Ok(false) => {}
                Err(error) => unread.push((path, cannot_read(error))),
            }
        }
        // One file can be reached by several names. The agent's entry comes last
        // and stays, because it says what the file is for.
        let mut files = BTreeMap::new();
        for (agent, path, format) in paths {
            match path.canonicalize() {
                Ok(real) => drop(files.insert(real, (agent, path, format))),
                Err(error) => unread.push((path, cannot_read(error))),
            }
        }
        for (agent, path, format) in files.into_values() {
            match read_file(&path, format) {
                Ok((reading, text)) => visit(agent, path, format, reading, text),
                Err(error) => unread.push((path, cannot_read(error))),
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
    let unread = pc.read_files(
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
            // A link keeps pointing where it points. The file behind it changes.
            let path = match path.is_symlink() {
                true => path.canonicalize().unwrap_or(path),
                false => path,
            };
            let source = Source::File { path, format };
            scan.place(Place::new(group, label, source, text, reading), agent, &[]);
        },
    );
    scan.unread.extend(unread);
    match account::read(&pc.variables) {
        Ok((values, broken)) => {
            let why = "a Windows variable that is not text";
            let broken = broken.into_iter().map(|name| (name.into(), why.into()));
            scan.unread.extend(broken);
            let readings = values.iter().map(|(variable, text)| variable.reading(text));
            let all: Vec<Slot> = readings.flat_map(|reading| reading.slots).collect();
            for (variable, text) in values {
                let label = format!("Windows variable {}", variable.name);
                let reading = variable.reading(&text);
                let source = Source::Account(variable);
                let place = Place::new(Group::Windows, label, source, text, reading);
                scan.place(place, Some(""), &all);
            }
        }
        Err(error) => scan
            .unread
            .push((pc.variables.clone().into(), cannot_read(error))),
    }
    for folder in [pc.home.clone(), pc.home.join(".claude").join("backups")] {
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
                scan.backup(pc, entry.path());
            }
        }
        scan.unread.extend(errors);
    }
    scan.find_copies();
    scan
}

const SKIPPED: [&str; 14] = [
    "node_modules",
    "appdata",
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
            unread.push((folder.into(), cannot_read(error)));
            None
        }
    };
    dir.into_iter().flatten().filter_map(|entry| match entry {
        Ok(entry) => Some(entry),
        Err(error) => {
            unread.push((folder.into(), cannot_read(error)));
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

/// The settings of a folder and of up to `most` folders in it, the nearest first.
/// Also whether these were all.
fn project_files(
    folder: &Path,
    most: usize,
    unread: &mut Vec<(PathBuf, String)>,
) -> (Vec<(PathBuf, Format)>, bool) {
    let recursive = most > 0;
    let mut files = Vec::new();
    let mut pending = VecDeque::from([folder.to_owned()]);
    let mut seen = 0;
    while let Some(dir) = pending.pop_front() {
        if recursive && seen > most {
            return (files, false);
        }
        seen += 1;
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
                    unread.push((entry.path(), cannot_read(error)));
                    continue;
                }
            };
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            let descends = recursive && !SKIPPED.contains(&name.as_str());
            if kind.is_dir() {
                if descends || (dir == folder && SETTINGS.iter().any(|(d, _, _)| *d == name)) {
                    pending.push_back(entry.path());
                }
            } else if kind.is_symlink() && entry.path().is_dir() {
                // A link to a folder can lead anywhere, also in a circle.
                if descends {
                    let why = "a link to another folder, which was not searched";
                    unread.push((entry.path(), why.into()));
                }
            } else {
                let format = match name.as_str() {
                    ".mcp.json" => Some(Format::Json),
                    ".env" => Some(Format::Env),
                    n if n.starts_with(".env.") => {
                        let no_key = ["example", "sample", "template", "dist", "swp"];
                        (!n.split('.').any(|part| no_key.contains(&part))).then_some(Format::Env)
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
    (files, true)
}

/// The `.env` files of a folder and of the folders in it, and what stands in them. Also
/// false if there are more than `most` folders, because then it looked into no others.
/// It follows no link to a folder, and it passes over a folder that it cannot open.
pub(crate) fn env_files_below(
    folder: &Path,
    most: usize,
) -> (
    impl Iterator<Item = (PathBuf, Result<Reading, Fail>)> + use<>,
    bool,
) {
    let (files, is_all) = project_files(folder, most, &mut Vec::new());
    let files = files
        .into_iter()
        .filter(|(_, format)| *format == Format::Env);
    let read = |(path, format): (PathBuf, Format)| {
        let reading = read_file(&path, format).map(|(reading, _)| reading);
        (path, reading)
    };
    (files.map(read), is_all)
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
        // The places of keys in a backup are found by their text.
        Format::Copy => Ok(Reading {
            slots: vec![Slot {
                server: None,
                section: "",
                name: String::new(),
                value: text.to_owned(),
                at: 0..text.len(),
                spelling: Spelling::WholeFile,
            }],
            ..Reading::default()
        }),
    }
}

impl Scan {
    /// Keeps a place that has keys. The site of a key can stand in one of `around`.
    fn place(&mut self, mut place: Place, agent: Option<&str>, around: &[Slot]) {
        let (text, reading) = (&place.text, &place.reading);
        let app = match &place.source {
            Source::File { path, .. } => judge::desktop_app(path, agent),
            Source::Account(_) => None,
        };
        let mut found = Vec::new();
        let live = reading.slots.iter().map(|slot| (slot, ""));
        let notes = reading.notes.iter().map(|slot| (slot, "# "));
        for (slot, mark) in live.chain(notes) {
            let beside = reading.slots.iter().filter(|s| s.server == slot.server);
            let (at, kind) = match judge::judge(slot, beside.chain(around), agent) {
                judge::Verdict::Key(at, kind) => {
                    let server = slot.server.map(|n| &reading.servers[n]);
                    let is_remote = server.is_some_and(|server| server.command.is_none());
                    let is_called = is_remote && slots::ADDRESSES.contains(&&*slot.name);
                    let kind = match app {
                        Some(app) if is_remote => Kind::SentBy(app),
                        None if is_called => {
                            Kind::Stuck("in an address that the agent calls itself")
                        }
                        _ => kind,
                    };
                    (at, kind)
                }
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
            let server = slot.server.map(|n| reading.servers[n].name());
            let shown = match server {
                Some(server) => format!("{server} > {name}"),
                None => format!("{mark}{name}"),
            };
            let secret = &slot.value[at.clone()];
            // Undo has the key and nothing else to write the old bytes from.
            let places = all_places(&slot.value, at).into_iter();
            let places: Option<Vec<_>> = places.map(|at| slot.place(text, &at)).collect();
            let has_odd_args = slot.server.is_some_and(|n| reading.servers[n].has_odd_args);
            let (places, kind) = match places {
                _ if has_odd_args => (None, Kind::Stuck("the args of its server are not a list")),
                None => (
                    None,
                    Kind::Stuck("written in a way that Hushkey cannot move"),
                ),
                places => (places, kind),
            };
            let places = places.unwrap_or_else(|| vec![slot.at.clone()]);
            for at in places {
                found.push(Found {
                    shown: shown.clone(),
                    name: name.clone(),
                    secret: Zeroizing::new(secret.to_owned()),
                    kind: kind.clone(),
                    row: slot.at.start,
                    at,
                    spelling: slot.spelling,
                    server: slot.server,
                });
            }
        }
        if found.is_empty() {
            self.others.push((place.label, place.text));
            return;
        }
        place.found = found;
        self.places.push(place);
    }

    /// Keeps a backup with the keys in its settings.
    fn backup(&mut self, pc: &Pc, path: PathBuf) {
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) => {
                self.unread.push((path, cannot_read(error)));
                return;
            }
        };
        let label = format!("Claude Code backup  {}", pc.short(&path));
        let source = Source::File {
            path: path.clone(),
            format: Format::Copy,
        };
        let new = |reading| {
            let (label, source) = (label.clone(), source.clone());
            Place::new(Group::Agents, label, source, text.clone(), reading)
        };
        let mut settings = Scan::default();
        let texts = match slots::json(&text) {
            Ok(reading) => {
                let texts = reading.texts.clone();
                settings.place(new(reading), Some("Claude Code"), &[]);
                texts
            }
            Err(error) => {
                self.unread.push((path, cannot_read(error)));
                std::iter::once(0..text.len()).collect()
            }
        };
        let mut place = new(Reading {
            texts,
            ..Reading::default()
        });
        place.found = settings.places.into_iter().flat_map(|p| p.found).collect();
        for found in &mut place.found {
            // Nothing starts from a backup, so nothing goes in front of its servers.
            found.server = None;
        }
        self.places.push(place);
    }

    /// Looks for every key that was found, also in another backup, anywhere in the text
    /// of each backup.
    fn find_copies(&mut self) {
        let mut known = BTreeMap::new();
        for found in self.places.iter().flat_map(|place| &place.found) {
            known.entry(found.secret.as_str()).or_insert(found);
        }
        // `12345678` can stand there as a number, and a reference cannot.
        known.retain(|secret, _| secret.parse::<f64>().is_err());
        let copies = |place: &Place| match place.source.is_backup() {
            true => place.copies(&known),
            false => Vec::new(),
        };
        let copies: Vec<_> = self.places.iter().map(copies).collect();
        for (mut place, copies) in std::mem::take(&mut self.places).into_iter().zip(copies) {
            place.found.extend(copies);
            match place.found.is_empty() {
                true => self.others.push((place.label, place.text)),
                false => self.places.push(place),
            }
        }
    }

    pub fn keys(&self) -> BTreeSet<&str> {
        let found = self.places.iter().flat_map(|p| &p.found);
        found.map(|f| f.secret.as_str()).collect()
    }

    /// Whether a place could not be read, or has a key that only the person can move.
    pub fn is_incomplete(&self) -> bool {
        let mut found = self.places.iter().flat_map(|p| &p.found);
        !self.unread.is_empty() || found.any(|f| matches!(f.kind, Kind::Stuck(_)))
    }

    /// One name for each different key.
    fn names_where(&self, test: impl Fn(&Kind) -> bool) -> Vec<&str> {
        let mut seen = BTreeSet::new();
        let found = self.places.iter().flat_map(|p| &p.found);
        found
            .filter(|f| test(&f.kind) && seen.insert(f.secret.as_str()))
            .map(|f| f.name.as_str())
            .collect()
    }
}

/// Where a secret stands in a text. Part of a longer word is something else, and
/// so is a short password such as `admin`.
fn whole<'a>(text: &'a str, secret: &'a str) -> impl Iterator<Item = Range<usize>> {
    let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
    let all = text.match_indices(secret).filter(|_| secret.len() >= 8);
    all.map(|(at, _)| at..at + secret.len())
        .filter(move |at| !text[..at.start].ends_with(part) && !text[at.end..].starts_with(part))
}

/// Where a value holds its key. It can be there more than once, such as in an address
/// that ends in `?password=`, and there a short one counts too.
fn all_places(value: &str, key: Range<usize>) -> Vec<Range<usize>> {
    let secret = &value[key.clone()];
    let named = judge::secrets_in_query(value).into_iter();
    let named = named.filter(|at| &value[at.clone()] == secret);
    let mut all: Vec<_> = whole(value, secret).chain(named).collect();
    // The name of a key in the vault can be the word that is the secret here.
    let taken = references(value).into_iter().map(|(_, at)| at);
    let taken: Vec<_> = taken.chain([key.clone()]).collect();
    all.retain(|at| is_free(at, &taken));
    all.push(key);
    all.sort_by_key(|at| at.start);
    all.dedup();
    all
}

/// Whether a range touches none of these.
fn is_free(at: &Range<usize>, taken: &[Range<usize>]) -> bool {
    taken.iter().all(|t| t.end <= at.start || at.end <= t.start)
}

/// What went wrong, in words for the person.
fn why(error: &Fail) -> String {
    in_words(error, "change")
}

fn cannot_read(error: impl Into<Fail>) -> String {
    in_words(&error.into(), "read")
}

fn in_words(error: &Fail, wanted: &str) -> String {
    let system = error.downcast_ref::<std::io::Error>();
    match system.and_then(std::io::Error::raw_os_error) {
        Some(5) => format!("Windows does not let you {wanted} it"),
        Some(32 | 33) => "another program has it open".into(),
        _ => error.to_string(),
    }
}

pub(crate) fn fingerprint(bytes: impl AsRef<[u8]>) -> String {
    use std::fmt::Write;
    let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes.as_ref());
    hash.as_ref().iter().fold(String::new(), |mut hex, byte| {
        write!(hex, "{byte:02x}").expect("writing to a string");
        hex
    })
}

#[cfg(test)]
mod tests;
