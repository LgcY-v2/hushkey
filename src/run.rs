//! Starts a command with its keys. It inherits stdin, stdout, and stderr, so its
//! bytes never pass through Hushkey.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::harden::{Together, leave_ctrl_c_to_command};
use crate::helper::{self, Order, Reply, send};
use crate::session::{Opened, RunOrder};
use crate::swap::{names_in, replace_names};
use crate::vault::Fail;

/// What was left after the command.
pub struct Ended {
    pub code: i32,
    /// Keys whose stand-ins lived for this run.
    pub names: Vec<String>,
    /// Names the folder uses that are not in the vault.
    pub missing: Vec<String>,
    /// Keys that go nowhere until someone names their site.
    pub without_site: Vec<String>,
}

/// The command did not start, because nobody allowed a key it needs at once.
#[derive(Debug)]
pub struct NotAllowed {
    pub code: i32,
    pub text: String,
}

impl std::fmt::Display for NotAllowed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for NotAllowed {}

/// Agents and the variables that make them bill an account instead of using the
/// person's own sign-in.
const SIGNS_IN: [(&str, &[&str]); 3] = [
    ("claude", &["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"]),
    ("codex", &["OPENAI_API_KEY"]),
    ("gemini", &["GEMINI_API_KEY", "GOOGLE_API_KEY"]),
];

/// Runs `command` with every key the folder and the environment name, and with
/// the keys in `with`, also those the agent would sign in with. `before` sees
/// what will be missing before the command starts.
pub fn run(
    pipe: &str,
    command: &[String],
    with: &[String],
    before: impl FnOnce(&Ended),
) -> Result<Ended, Fail> {
    let (name, args) = command
        .split_first()
        .ok_or("Name the command to run, such as: hushkey run claude")?;
    let program = find(name).ok_or_else(|| {
        format!(
            "'{name}' was not found on your PATH. For a program in this folder, \
             write .\\{name}"
        )
    })?;
    let folder = std::env::current_dir()?;
    let mut plan = Plan::new(&folder, args, std::env::vars());
    plan.leave_sign_in(name, with);

    let together = Together::new()?;
    let order = RunOrder {
        names: plan.names.iter().chain(with).cloned().collect(),
        signs_in: plan.signs_in.iter().cloned().collect(),
        program: program.clone(),
        arguments: args.join(" "),
        folder: project(&folder).display().to_string(),
        job: together.name.clone(),
    };
    let (reply, mut helper) = send(pipe, Order::Run(order))?;
    let opened = match reply {
        Reply::Run(opened) => opened,
        Reply::No(text) => return Err(NotAllowed { code: 77, text }.into()),
        Reply::NoAnswer(text) => return Err(NotAllowed { code: 75, text }.into()),
        _ => return Err(helper::UNKNOWN_ANSWER.into()),
    };
    let mut ended = Ended {
        code: 1,
        names: opened.values.iter().map(|(name, _)| name.clone()).collect(),
        missing: opened.missing.clone(),
        without_site: opened.without_site.clone(),
    };
    before(&ended);
    add_own_certificates(&opened.trust)?;

    leave_ctrl_c_to_command();
    let fill = |text: &str| {
        replace_names(text, |name| {
            let mut values = opened.values.iter();
            let value = values.find(|(known, _)| *known == text[name.clone()])?;
            Some(value.1.to_string())
        })
    };
    let mut start = Command::new(&program);
    // For .cmd and .bat files the standard library quotes every argument for
    // cmd.exe and refuses the ones that cannot be passed safely.
    start.args(args.iter().map(|arg| fill(arg)));
    for variable in &plan.remove {
        start.env_remove(variable);
    }
    start.envs(settings(&opened, &plan, with, fill));
    let status = start.status();

    helper.get_mut().write_all(b"\n").ok();
    // The answer says that the port is closed. A locked helper gives none.
    helper.read_line(&mut String::new()).ok();
    together.release()?;
    let status =
        status.map_err(|error| format!("{} could not start: {error}.", program.display()))?;
    ended.code = status.code().unwrap_or(1);
    Ok(ended)
}

/// The variables for the program.
fn settings(
    opened: &Opened,
    plan: &Plan,
    with: &[String],
    fill: impl Fn(&str) -> String,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let mut set = |name: &str, value: String| env.insert(name.to_owned(), value);
    for (name, value) in &opened.env {
        let own = std::env::var(name).unwrap_or_default();
        match name.as_str() {
            "NO_PROXY" if !own.is_empty() => set(name, format!("{value},{own}")),
            _ => set(name, value.clone()),
        };
    }
    let first: usize = std::env::var("GIT_CONFIG_COUNT")
        .ok()
        .and_then(|count| count.parse().ok())
        .unwrap_or(0);
    for (n, (name, value)) in (first..).zip(&opened.git) {
        set(&format!("GIT_CONFIG_KEY_{n}"), name.clone());
        set(&format!("GIT_CONFIG_VALUE_{n}"), value.clone());
        set("GIT_CONFIG_COUNT", (n + 1).to_string());
    }
    for (name, address) in &opened.addresses {
        if std::env::var_os(name).is_none() && !plan.variables.contains_key(name) {
            set(name, address.clone());
        }
    }
    for (variable, key) in &opened.vars {
        if with.contains(key) {
            set(variable, fill(&format!("hushkey:{key}")));
        }
    }
    for (variable, value) in &plan.variables {
        if value.contains("hushkey:") {
            set(variable, fill(value));
        }
    }
    env
}

/// Which keys a run needs, and where their names stand.
#[derive(Debug, Default, PartialEq)]
struct Plan {
    names: BTreeSet<String>,
    /// Variables from the environment and from `.env` files. A variable that two
    /// files set differently is left to the program, which knows the file it reads.
    variables: BTreeMap<String, String>,
    remove: Vec<String>,
    signs_in: BTreeSet<String>,
}

impl Plan {
    fn new(folder: &Path, args: &[String], env: impl Iterator<Item = (String, String)>) -> Self {
        let mut plan = Self::default();
        let mut add = |text: &str| {
            plan.names
                .extend(names_in(text).into_iter().map(String::from))
        };
        let mut found: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (path, is_env) in files(folder) {
            let Ok(text) = std::fs::read_to_string(path) else {
                continue;
            };
            if !is_env {
                add(&text);
                continue;
            }
            for (name, value) in text.lines().filter_map(variable) {
                add(value);
                found.entry(name.into()).or_default().insert(value.into());
            }
        }
        for arg in args {
            add(arg);
        }
        for (name, value) in env.filter(|(_, value)| value.contains("hushkey:")) {
            add(&value);
            found.insert(name, BTreeSet::from([value]));
        }
        found.retain(|_, values| values.len() == 1);
        let only = |(name, values): (_, BTreeSet<_>)| Some((name, values.into_iter().next()?));
        plan.variables = found.into_iter().filter_map(only).collect();
        plan
    }

    /// An agent with a sign-in of its own must not find a key in its way.
    fn leave_sign_in(&mut self, program: &str, with: &[String]) {
        let program = Path::new(program).file_stem().unwrap_or_default();
        let known = SIGNS_IN
            .iter()
            .find(|(agent, _)| program.eq_ignore_ascii_case(agent));
        for variable in known.map_or(&[][..], |(_, variables)| variables) {
            let Some(value) = self.variables.get(*variable) else {
                continue;
            };
            let names: Vec<String> = names_in(value).into_iter().map(String::from).collect();
            if names.is_empty() || names.iter().any(|name| with.contains(name)) {
                continue;
            }
            self.signs_in.extend(names);
            self.variables.remove(*variable);
            self.remove.push((*variable).to_owned());
        }
    }
}

/// The files that may name keys, from the folder up to its project, and whether
/// each one holds variables.
fn files(folder: &Path) -> Vec<(PathBuf, bool)> {
    const SETTINGS: [&str; 5] = [
        ".mcp.json",
        ".cursor/mcp.json",
        ".vscode/mcp.json",
        ".codex/config.toml",
        ".gemini/settings.json",
    ];
    const SAMPLES: [&str; 4] = ["example", "sample", "template", "dist"];
    const LONGEST: u64 = 1024 * 1024;
    let project = project(folder);
    let inside = folder.ancestors().take_while(|f| f.starts_with(&project));
    let mut files = Vec::new();
    for folder in inside {
        files.extend(SETTINGS.iter().map(|name| (folder.join(name), false)));
        for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            let mut parts = name.split('.').skip(2);
            if (name == ".env" || name.starts_with(".env."))
                && !parts.any(|part| SAMPLES.contains(&part))
            {
                files.push((entry.path(), true));
            }
        }
    }
    files.retain(|(path, _)| std::fs::metadata(path).is_ok_and(|m| m.len() <= LONGEST));
    files
}

/// The nearest folder above with a `.git`, otherwise the folder itself.
fn project(folder: &Path) -> PathBuf {
    let mut above = folder.ancestors();
    above
        .find(|f| f.join(".git").exists())
        .unwrap_or(folder)
        .to_owned()
}

/// `NAME=value` from a line of a `.env` file.
fn variable(line: &str) -> Option<(&str, &str)> {
    let line = line.trim();
    let (name, value) = line
        .strip_prefix("export ")
        .unwrap_or(line)
        .split_once('=')?;
    let (name, value) = (name.trim(), value.trim());
    let word = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-');
    if name.is_empty() || !name.bytes().all(word) {
        return None;
    }
    let quoted = ['"', '\'', '`'].iter().find_map(|quote| {
        let inner = value.strip_prefix(*quote)?;
        inner.split_once(*quote).map(|(value, _)| value)
    });
    let bare = || value.split(" #").next().unwrap_or_default().trim_end();
    Some((name, quoted.unwrap_or_else(bare)))
}

/// A company's certificates, which the person named in these variables, would
/// otherwise be lost, because Hushkey sets the same ones.
fn add_own_certificates(files: &[PathBuf]) -> Result<(), Fail> {
    const NAMES: [&str; 4] = [
        "NODE_EXTRA_CA_CERTS",
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
    ];
    let own: BTreeSet<_> = NAMES.iter().filter_map(std::env::var_os).collect();
    for text in own.iter().filter_map(|p| std::fs::read(p).ok()) {
        for file in files {
            let mut file = std::fs::OpenOptions::new().append(true).open(file)?;
            file.write_all(&text)?;
            file.write_all(b"\n")?;
        }
    }
    Ok(())
}

/// Finds a program the way a Windows shell does, with two differences: the
/// current folder is not searched, so a project cannot plant its own `npx.cmd`,
/// and only file types that can be started directly count.
pub fn find(name: &str) -> Option<PathBuf> {
    const KINDS: [&str; 4] = ["com", "exe", "bat", "cmd"];
    let given = Path::new(name);
    let known = given
        .extension()
        .is_some_and(|e| KINDS.iter().any(|k| e.eq_ignore_ascii_case(k)));
    let with_kinds = |base: PathBuf| {
        let names = match known {
            true => vec![base],
            false => KINDS
                .iter()
                .map(|k| PathBuf::from(format!("{}.{k}", base.display())))
                .collect(),
        };
        // Store aliases such as `pwsh` are links that `is_file` cannot follow.
        names
            .into_iter()
            .find(|p| p.symlink_metadata().is_ok_and(|m| !m.is_dir()))
    };
    if given.components().count() > 1 {
        return with_kinds(std::path::absolute(given).ok()?);
    }
    std::env::split_paths(&std::env::var_os("PATH")?)
        .filter(|folder| folder.is_absolute())
        .find_map(|folder| with_kinds(folder.join(name)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::random_text;

    struct Project(PathBuf);

    impl Project {
        fn new(files: &[(&str, &str)]) -> Self {
            let name = format!("hushkey-run-{}", random_text(12).unwrap());
            let path = std::env::temp_dir().join(name);
            for (name, text) in files {
                let file = path.join(name);
                std::fs::create_dir_all(file.parent().unwrap()).unwrap();
                std::fs::write(file, text).unwrap();
            }
            Self(path)
        }
        fn plan(&self, folder: &str, args: &[&str], env: &[(&str, &str)]) -> Plan {
            let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
            let env = env.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned()));
            Plan::new(&self.0.join(folder), &args, env)
        }
    }

    impl Drop for Project {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    #[test]
    fn reads_the_lines_of_an_env_file() {
        for (line, want) in [
            ("A=1", Some(("A", "1"))),
            (" export A = \"a b\" # note", Some(("A", "a b"))),
            ("A=b # note", Some(("A", "b"))),
            ("A='b#c'", Some(("A", "b#c"))),
            ("A=", Some(("A", ""))),
            ("# A=1", None),
            ("no value", None),
        ] {
            assert_eq!(variable(line), want, "{line}");
        }
    }

    #[test]
    fn finds_every_name_up_to_the_project() {
        let project = Project::new(&[
            ("../hushkey-outside/.env", "OUT=hushkey:OUTSIDE"),
            ("shop/.git/HEAD", ""),
            ("shop/.env", "DB=postgres://u:hushkey:DB@host/x\nPLAIN=1"),
            ("shop/.env.example", "X=hushkey:SAMPLE"),
            ("shop/.mcp.json", r#"{"a":"Bearer hushkey:MCP"}"#),
            ("shop/web/.env.local", "OPENAI_API_KEY='hushkey:OPENAI'"),
            (".env", "ABOVE=hushkey:ABOVE"),
        ]);
        let env = [("GH_TOKEN", "hushkey:GITHUB"), ("PATH", "x")];
        let plan = project.plan("shop/web", &["--key=hushkey:ARG", "x"], &env);
        let names: Vec<&str> = plan.names.iter().map(String::as_str).collect();
        assert_eq!(names, ["ARG", "DB", "GITHUB", "MCP", "OPENAI"]);
        assert_eq!(plan.variables["OPENAI_API_KEY"], "hushkey:OPENAI");
        assert_eq!(plan.variables["GH_TOKEN"], "hushkey:GITHUB");
        std::fs::remove_dir_all(project.0.with_file_name("hushkey-outside")).unwrap();
    }

    #[test]
    fn leaves_a_variable_alone_when_two_files_disagree() {
        let project = Project::new(&[
            (".env", "STRIPE=hushkey:TEST\nSAME=hushkey:SAME"),
            (".env.production", "STRIPE=hushkey:LIVE\nSAME=hushkey:SAME"),
        ]);
        let plan = project.plan("", &[], &[]);
        assert_eq!(plan.names.len(), 3, "both names still work");
        assert!(!plan.variables.contains_key("STRIPE"));
        assert_eq!(plan.variables["SAME"], "hushkey:SAME");
    }

    #[test]
    fn an_agent_keeps_its_own_sign_in_unless_asked() {
        let project = Project::new(&[(".env", "ANTHROPIC_API_KEY=hushkey:CLAUDE\nB=hushkey:B")]);
        let mut plan = project.plan("", &[], &[]);
        plan.leave_sign_in("C:\\bin\\Claude.exe", &[]);
        assert_eq!(plan.remove, ["ANTHROPIC_API_KEY"]);
        assert!(!plan.variables.contains_key("ANTHROPIC_API_KEY"));
        assert!(plan.names.contains("CLAUDE"), "programs it starts need it");
        assert!(plan.signs_in.contains("CLAUDE"));

        for (program, with) in [("python", vec![]), ("claude", vec!["CLAUDE".to_owned()])] {
            let mut plan = project.plan("", &[], &[]);
            plan.leave_sign_in(program, &with);
            assert!(plan.remove.is_empty() && plan.signs_in.is_empty());
            assert!(plan.variables.contains_key("ANTHROPIC_API_KEY"));
        }
        let mut own = project.plan("", &[], &[]);
        own.variables
            .insert("ANTHROPIC_API_KEY".into(), "their own".into());
        own.leave_sign_in("claude", &[]);
        assert!(own.remove.is_empty(), "a value without a name is theirs");
    }
}
