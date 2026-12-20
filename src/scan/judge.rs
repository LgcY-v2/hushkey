//! Decides whether a value is a key and what can be done with it.

use std::collections::BTreeSet;
use std::ops::Range;
use std::path::Path;

use super::slots::{Slot, Spelling};
use crate::providers::{self, Provider};
use crate::swap::references;
use crate::vault::{Rule, Standing};

#[derive(Clone, Debug, PartialEq)]
pub enum Kind {
    /// Programs get a stand-in. The key is sent only to these hosts.
    StandIn {
        provider: &'static Provider,
        hosts: Vec<String>,
    },
    /// The program itself needs the real value.
    HandedOver(Reason),
    /// Nobody knows yet which site it belongs to.
    NoSite,
    /// An agent signs in with it, so it stays.
    SignsIn(&'static str),
    /// This app sends it to a server itself, and nothing can stand in front of
    /// an app that is started from the desktop. So it stays.
    SentBy(&'static str),
    /// Undo could not write it back, or nothing can stand in front of its server.
    Stuck(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Reason {
    InsideAddress,
    UsedByTheProgram,
}

impl Kind {
    pub fn provider(&self) -> Option<&'static Provider> {
        match self {
            Self::StandIn { provider, .. } => Some(provider),
            _ => None,
        }
    }
}

pub enum Verdict {
    /// Which part of the value is the key.
    Key(Range<usize>, Kind),
    Public,
    Placeholder,
    Moved,
    Nothing,
}

/// `agent` names the agent whose settings these are. It is empty for the
/// variables of the Windows account, which every agent reads.
pub fn judge<'a>(
    slot: &Slot,
    beside: impl Iterator<Item = &'a Slot>,
    agent: Option<&str>,
) -> Verdict {
    let value = slot.value.as_str();
    if value.trim().is_empty() {
        return Verdict::Nothing;
    }
    let moved: Vec<_> = references(value).into_iter().map(|(_, at)| at).collect();
    let is_plain = |at: &Range<usize>| moved.iter().all(|m| m.end <= at.start || at.end <= m.start);
    let mut in_address = secrets_in_sign_in(value, &moved);
    in_address.extend(secrets_in_query(value));
    let mut in_address = in_address.into_iter().filter(is_plain);
    if let Some(at) = in_address.next() {
        let is_one = in_address.all(|other| value[other] == value[at.clone()]);
        let kind = match is_one {
            true => Kind::HandedOver(Reason::InsideAddress),
            false => Kind::Stuck("an address with two secrets"),
        };
        return Verdict::Key(at, kind);
    }
    if !moved.is_empty() {
        return Verdict::Moved;
    }
    if value.contains("PRIVATE KEY-----") && !is_placeholder(value) {
        let all = 0..value.len();
        if value.contains("-----END ") {
            return Verdict::Key(all, Kind::HandedOver(Reason::UsedByTheProgram));
        }
        if value.trim_start().starts_with("-----BEGIN ") {
            let why = "a key over several lines without quotes";
            return Verdict::Key(all, Kind::Stuck(why));
        }
    }
    let start = key_start(value);
    let key = &value[start..];
    let at = start..value.len();
    let name = slot.name.to_ascii_uppercase();

    if slot.server.is_none()
        && looks_random(key)
        && let Some(agent) = signs_in(&name, agent)
    {
        return Verdict::Key(at, Kind::SignsIn(agent));
    }
    let provider = providers::find(&name, key).filter(|_| looks_random(key));
    if let Some(provider) = provider {
        let mut hosts = provider.hosts.clone();
        let names = |slot: &&Slot| {
            provider
                .site_vars
                .iter()
                .any(|v| v.eq_ignore_ascii_case(&slot.name))
        };
        let sites = beside.filter(names);
        let sites: BTreeSet<String> = sites.filter_map(|site| host_of(&site.value)).collect();
        // With two sites, only the person knows which one the key is for.
        if sites.len() == 1 {
            hosts.extend(sites);
        }
        let kind = if hosts.is_empty() {
            Kind::NoSite
        } else {
            Kind::StandIn { provider, hosts }
        };
        return Verdict::Key(at, kind);
    }

    let has = |words: &[&str]| words.iter().any(|w| name.contains(w));
    if !names_a_secret(&name) || is_path(value) {
        return Verdict::Nothing;
    }
    let public = [
        "NEXT_PUBLIC_",
        "VITE_",
        "EXPO_PUBLIC_",
        "REACT_APP_",
        "PUBLIC_",
    ];
    if public.iter().any(|p| name.starts_with(p)) || has(&["ANON_KEY", "PUBLISHABLE", "PUBLIC_KEY"])
    {
        return Verdict::Public;
    }
    if is_placeholder(value) {
        return Verdict::Placeholder;
    }
    // Programs sign, decrypt, or log in with these themselves.
    let local = [
        "PASSWORD",
        "PASSWD",
        "PRIVATE_KEY",
        "ENCRYPTION",
        "SIGNING",
        "WEBHOOK",
        "SECRET_KEY_BASE",
        "JWT",
        "SESSION",
        "COOKIE",
        "AUTH_SECRET",
        "AWS_SECRET",
    ];
    if has(&local) {
        return Verdict::Key(0..value.len(), Kind::HandedOver(Reason::UsedByTheProgram));
    }
    if looks_random(key) {
        return Verdict::Key(at, Kind::NoSite);
    }
    Verdict::Nothing
}

/// Whether a variable of this terminal is a key that a stand-in could replace.
pub fn is_open_key(name: &str, value: &str) -> bool {
    let slot = Slot {
        server: None,
        section: "",
        name: name.to_owned(),
        value: value.to_owned(),
        at: 0..value.len(),
        spelling: Spelling::Plain,
    };
    // An agent's own sign-in is for the agent.
    let verdict = judge(&slot, std::iter::empty(), Some(""));
    matches!(verdict, Verdict::Key(_, Kind::StandIn { .. }))
}

/// The app, if it runs without Hushkey and reads this file.
pub fn desktop_app(path: &Path, agent: Option<&str>) -> Option<&'static str> {
    let folder = path.parent().and_then(Path::file_name).unwrap_or_default();
    let is = |name: &str| folder.eq_ignore_ascii_case(name);
    ["Claude Desktop", "Cursor", "VS Code", "Windsurf"]
        .into_iter()
        .find(|app| match *app {
            app if agent == Some(app) => true,
            "Cursor" => is(".cursor"),
            "VS Code" => is(".vscode"),
            _ => false,
        })
}

/// The name a key gets in the vault. It leaves room for a number behind it.
pub fn name(slot: &Slot, kind: &Kind) -> String {
    let variable = |c: char| c.is_ascii_alphanumeric() || c == '_';
    // A reference without a letter would look like a port.
    let usable = slot.name.chars().all(variable) && slot.name.contains(char::is_alphabetic);
    match kind.provider() {
        Some(provider) if !usable || slot.name.eq_ignore_ascii_case("authorization") => {
            provider.vars[0].clone()
        }
        _ if usable => {
            let mut name: String = slot.name.chars().take(90).collect();
            // Behind `://`, a reference has large letters, and `_` if it has a number.
            if *kind == Kind::HandedOver(Reason::InsideAddress) {
                name.make_ascii_uppercase();
                if !name.contains('_') && name.contains(|c: char| c.is_ascii_digit()) {
                    name.push_str("_KEY");
                }
            }
            name
        }
        _ => "KEY".to_owned(),
    }
}

pub fn rule(name: &str, kind: &Kind) -> Rule {
    let standing = match kind {
        Kind::StandIn { provider, hosts } => return provider.rule_for(name, hosts.clone()),
        Kind::HandedOver(_) => Standing::HandedOver,
        Kind::NoSite | Kind::SignsIn(_) | Kind::SentBy(_) | Kind::Stuck(_) => Standing::NoSite,
    };
    Rule {
        env: name.to_owned(),
        standing,
        ..Rule::default()
    }
}

/// Whole words only: `MONKEY` and `KEYBOARD` hold no key. Neither does a name that
/// goes on, such as `DB_PASSWORD_FILE` or `PASSWORD_MIN_LENGTH`.
fn names_a_secret(name: &str) -> bool {
    const SECRETS: [&str; 13] = [
        "KEY",
        "APIKEY",
        "ACCESSKEY",
        "TOKEN",
        "AUTHTOKEN",
        "ACCESSTOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "PAT",
        "CREDENTIAL",
        "CREDENTIALS",
        "AUTHORIZATION",
    ];
    const ABOUT_IT: [&str; 21] = [
        "PATH",
        "FILE",
        "DIR",
        "URL",
        "HOST",
        "NAME",
        "ID",
        "LENGTH",
        "LEN",
        "SIZE",
        "MIN",
        "MAX",
        "LIMIT",
        "TTL",
        "AGE",
        "TIMEOUT",
        "EXPIRES",
        "EXPIRY",
        "EXPIRATION",
        "ROUNDS",
        "ENABLED",
    ];
    let words: Vec<&str> = name.split(|c: char| !c.is_ascii_alphanumeric()).collect();
    // HashiCorp Vault calls a password so. Elsewhere, it is the name of a secret.
    if words.ends_with(&["SECRET", "ID"]) && ["VAULT", "APPROLE"].iter().any(|w| words.contains(w))
    {
        return true;
    }
    let secret = words.iter().rposition(|word| SECRETS.contains(word));
    secret.is_some_and(|at| !words[at..].iter().any(|word| ABOUT_IT.contains(word)))
}

/// Agents by their command and name, and the variables that make them bill an
/// account instead of using the person's own sign-in.
pub const SIGNS_IN: [(&str, &str, &[&str]); 3] = [
    (
        "claude",
        "Claude Code",
        &["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"],
    ),
    ("codex", "Codex", &["OPENAI_API_KEY"]),
    ("gemini", "Gemini", &["GEMINI_API_KEY", "GOOGLE_API_KEY"]),
];

fn signs_in(name: &str, agent: Option<&str>) -> Option<&'static str> {
    let mut agents = SIGNS_IN.iter();
    let (_, owner, _) = agents.find(|(.., variables)| variables.contains(&name))?;
    let is_its_own = match agent? {
        // As Windows variables, these two are for every program.
        "" => !matches!(name, "OPENAI_API_KEY" | "GOOGLE_API_KEY"),
        agent => agent == *owner,
    };
    is_its_own.then_some(owner)
}

/// Skips what stands in front of a key in a header or an argument.
fn key_start(value: &str) -> usize {
    let after = |mark: &str| value.rfind(mark).map(|at| at + mark.len());
    after("Bearer ")
        .or_else(|| value.starts_with("--").then(|| after("=")).flatten())
        .unwrap_or(0)
}

/// `scheme://user:password@host`: where the password stands, and the user if that is
/// a key, as in `https://ghp_...@github.com`. `moved` are the references in this value,
/// and each brings a colon of its own.
fn secrets_in_sign_in(value: &str, moved: &[Range<usize>]) -> Vec<Range<usize>> {
    let Some(start) = value.find("://").map(|at| at + 3) else {
        return Vec::new();
    };
    let host = value[start..].split(['/', '?', '#']).next();
    let Some(end) = host.and_then(|host| host.rfind('@')).map(|at| start + at) else {
        return Vec::new();
    };
    let name = moved.iter().find(|name| name.start == start);
    let behind = name.map_or(start, |name| name.end);
    let colon = value[behind..end].find(':').map_or(end, |at| behind + at);
    let (user, password) = (start..colon, end.min(colon + 1)..end);

    // What services on the web want as the password when the user is the key.
    let is_fixed = ["x", "X", "x-oauth-basic"].contains(&&value[password.clone()]);
    let mut words = value[..start - 3].rsplit(|c: char| !c.is_ascii_alphanumeric());
    let scheme = words.next().unwrap_or_default().to_ascii_lowercase();
    let is_fixed_for_web = is_fixed && ["http", "https"].contains(&&*scheme);
    let is_known = |user: &str| is_fixed_for_web || providers::find("", user).is_some();
    let is_key = |user: &str| looks_random(user) && is_known(user);
    let user = is_key(&value[user.clone()]).then_some(user);
    let is_for_user = is_fixed && (name.is_some() || user.is_some());
    let is_secret = |password: &str| {
        !password.is_empty() && !is_fixed_for_web && !is_for_user && !is_placeholder(password)
    };
    let password = is_secret(&value[password.clone()]).then_some(password);
    user.into_iter().chain(password).collect()
}

/// `?password=...&apiKey=...` behind an address: where the secrets stand.
pub(super) fn secrets_in_query(value: &str) -> Vec<Range<usize>> {
    let address = value.split('#').next().unwrap_or_default();
    let query = address
        .find("://")
        .and_then(|at| Some(at + address[at..].find('?')? + 1));
    let Some(mut at) = query else {
        return Vec::new();
    };
    let mut all = Vec::new();
    for pair in address[at..].split('&') {
        if let Some((name, secret)) = pair.split_once('=') {
            let words = in_words(name);
            let is_password = words.ends_with("PASSWORD");
            let is_public = ["PUBLIC_KEY", "PUBLISHABLE_KEY", "ANON_KEY", "PAGE_TOKEN"];
            let is_key = names_a_secret(&words) && !is_public.iter().any(|w| words.ends_with(w))
                || providers::find("", secret).is_some();
            if is_password && !secret.is_empty() && !is_placeholder(secret)
                || is_key && looks_random(secret)
            {
                all.push(at + name.len() + 1..at + pair.len());
            }
        }
        at += pair.len() + 1;
    }
    all
}

/// `apiKey` and `api-key` as `API_KEY`.
fn in_words(name: &str) -> String {
    let mut words = String::new();
    for c in name.chars() {
        if c.is_ascii_uppercase() && words.ends_with(|c: char| c.is_ascii_lowercase()) {
            words.push('_');
        }
        words.push(if c.is_ascii_alphanumeric() { c } else { '_' });
    }
    words.to_ascii_uppercase()
}

/// The host of an address, with its port if that is not the usual one.
fn host_of(address: &str) -> Option<String> {
    let rest = address.strip_prefix("https://")?;
    let site = rest.split(['/', '?', '#']).next()?;
    let (host, port) = site.split_once(':').unwrap_or((site, "443"));
    let plain = |c: char| c.is_ascii_alphanumeric() || ".-".contains(c);
    if !host.contains('.') || !host.chars().all(plain) {
        return None;
    }
    let host = host.to_ascii_lowercase();
    Some(match port.parse::<u16>().ok()? {
        443 => host,
        port => format!("{host}:{port}"),
    })
}

/// A word that stands for a key, such as `your-key-here`, `<key>`, or `${KEY}`.
fn is_placeholder(value: &str) -> bool {
    const WORDS: [&str; 10] = [
        "null",
        "none",
        "undefined",
        "true",
        "false",
        "postgres",
        "password",
        "secret",
        "root",
        "test",
    ];
    const MARKS: [&str; 6] = [
        "changeme",
        "change-me",
        "change_me",
        "example",
        "placeholder",
        "xxxx",
    ];
    // Short enough to stand in a password by chance.
    const STARTS: [&str; 3] = ["your", "todo", "dummy"];
    let low = value.to_ascii_lowercase();
    let mut words = low.split(|c: char| !c.is_ascii_alphanumeric());
    let in_marks = |(start, end)| value.starts_with(start) && value.ends_with(end);
    let is_variable = |name: &str| {
        let part = |c: char| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_';
        name.starts_with('{') && name.contains('}')
            || name.starts_with('(') && name.contains(')')
            || (!name.starts_with(char::is_numeric) && name.chars().all(part))
    };
    WORDS.contains(&low.as_str())
        || MARKS.iter().any(|mark| low.contains(mark))
        || words.any(|word| STARTS.iter().any(|start| word.starts_with(start)))
        || [("<", ">"), ("%", "%"), ("{{", "}}")]
            .into_iter()
            .any(in_marks)
        || value.strip_prefix('$').is_some_and(is_variable)
}

/// A file that holds the key. A random key can begin with `/` too, but then it has
/// large letters or no second one.
fn is_path(value: &str) -> bool {
    const STARTS: [&str; 13] = [
        "./", "../", "~/", ".\\", "..\\", "~\\", "/etc/", "/home/", "/mnt/", "/opt/", "/run/",
        "/Users/", "/var/",
    ];
    let has_drive = matches!(value.get(1..3), Some(":\\" | ":/"));
    let is_share = value
        .strip_prefix("\\\\")
        .is_some_and(|rest| rest.contains('\\'));
    let is_rooted = value.strip_prefix('/').is_some_and(|rest| {
        let ending = rest.rsplit_once('.').map_or("", |(_, ending)| ending);
        let is_small = |text: &str| !text.contains(|c: char| !c.is_ascii_lowercase());
        (1..=5).contains(&ending.len()) && is_small(ending)
            || rest.contains('/') && !rest.contains(char::is_uppercase)
    });
    has_drive || is_share || is_rooted || STARTS.iter().any(|start| value.starts_with(start))
}

fn looks_random(key: &str) -> bool {
    let mut letters: Vec<char> = key.chars().collect();
    let printable = letters.iter().all(|c| c.is_ascii_graphic());
    letters.sort_unstable();
    letters.dedup();
    let path = key.contains(['\\', ' ']) || key.contains("://") || key.starts_with(['/', '.']);
    key.len() >= 16 && letters.len() >= 10 && printable && !path && !is_placeholder(key)
}
