//! Starts a command with its keys. It inherits stdin, stdout, and stderr, so its
//! bytes never pass through Hushkey.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::harden::{Together, leave_ctrl_c_to_command};
use crate::helper::{self, Order, Reply, send};
use crate::providers;
use crate::scan::slots::Spelling;
use crate::scan::{Format, Pc, SIGNS_IN, account, env_files_below, is_open_key};
use crate::session::{Opened, RunOrder};
use crate::swap::{REFERENCE, names_in, replace_names};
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
    /// Passwords that only files in folders below name, each with its file. Programs
    /// there read the file themselves, so they need a run of their own.
    pub out_of_reach: Vec<(String, PathBuf)>,
}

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
    let mut plan = Plan::new(&Pc::this()?, name, &folder, args, std::env::vars())?;
    for line in &plan.unread {
        eprintln!("hushkey: {line}");
    }
    for variable in &plan.open {
        eprintln!("hushkey: {variable} in this terminal is a real key, and {name} gets it.");
    }
    plan.names.extend(with.iter().cloned());
    plan.below.retain(|name, _| !with.contains(name));
    plan.leave_sign_in(name, with);

    let together = Together::new()?;
    let order = RunOrder {
        names: plan.names.iter().cloned().collect(),
        below: plan.below.keys().cloned().collect(),
        with: with.to_vec(),
        signs_in: plan.signs_in.iter().cloned().collect(),
        program: program.clone(),
        arguments: args.join(" "),
        folder: project(&folder).display().to_string(),
        job: together.name.clone(),
        proxy: own_proxy(),
        no_proxy: std::env::var("NO_PROXY").unwrap_or_default(),
    };
    let (reply, mut helper) = send(pipe, Order::Run(order))?;
    let Reply::Run(opened) = reply.answered()? else {
        return Err(helper::UNKNOWN_ANSWER.into());
    };
    let mut ended = Ended {
        code: 1,
        names: opened.values.iter().map(|(name, _)| name.clone()).collect(),
        missing: opened.missing.clone(),
        without_site: opened.without_site.clone(),
        out_of_reach: Vec::new(),
    };
    for name in &opened.out_of_reach {
        if let Some(file) = plan.below.remove(name) {
            ended.out_of_reach.push((name.clone(), file));
        }
    }
    before(&ended);
    for (variable, keys) in &plan.unsure {
        if opened.handed_over.iter().any(|key| keys.contains(key)) {
            eprintln!(
                "hushkey: {variable} has several values in this folder, so {name} does not get \
                 the password in it. Set the one you want in this terminal first."
            );
        }
    }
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
    let settings = settings(&opened, &plan, with, fill);
    for (variable, value) in &plan.remove {
        start.env_remove(variable);
        // Without Hushkey it would have got this one, and perhaps signed in with it.
        let is_set = settings
            .keys()
            .any(|set| set.eq_ignore_ascii_case(variable));
        if !is_set && std::env::var_os(variable).is_some() {
            eprintln!(
                "hushkey: {name} signs in by itself, so it does not get {variable}. To give it \
                 the key: hushkey run --with {} {name}",
                names_in(value).join(" --with ")
            );
        }
    }
    start.envs(settings);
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

/// A run puts its own address into `HTTPS_PROXY`. There it keeps the person's proxy
/// for a run inside the run, also when there is none.
pub const OWN_PROXY: &str = "HUSHKEY_PROXY";

/// `HTTP_PROXY` comes last. Claude Code uses it for https too, and curl does not.
fn own_proxy() -> String {
    std::env::var(OWN_PROXY).unwrap_or_else(|_| {
        let names = ["HTTPS_PROXY", "ALL_PROXY", "HTTP_PROXY"];
        let mut set = names.iter().filter_map(|name| std::env::var(name).ok());
        set.find(|proxy| !proxy.is_empty()).unwrap_or_default()
    })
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
        if name == "HTTPS_PROXY" {
            set(OWN_PROXY, own_proxy());
        }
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
        let mut from_files = plan.variables.keys().chain(plan.unsure.keys());
        let is_set = from_files.any(|set| set.eq_ignore_ascii_case(name));
        if !is_set && std::env::var_os(name).is_none() {
            set(name, address.clone());
        }
    }
    for (variable, key) in &opened.vars {
        if with.contains(key) {
            set(variable, fill(&format!("hushkey:{key}")));
        }
    }
    for (variable, value) in &plan.variables {
        if value.contains(REFERENCE) {
            let value = fill(value);
            let lines = || value.replace("\\n", "\n").replace("\\r", "\r");
            let is_quoted = plan.quoted.contains(variable);
            set(variable, if is_quoted { lines() } else { value });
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
    /// Those variables, and the keys that their values name.
    unsure: BTreeMap<String, BTreeSet<String>>,
    /// Variables in double quotes, in which `\n` is the end of a line.
    quoted: BTreeSet<String>,
    remove: BTreeMap<String, String>,
    /// The sites where the program signs in by itself.
    signs_in: BTreeSet<String>,
    /// Keys that only `.env` files in the folders below name, each with the first of
    /// them. A program that reads such a file sends `hushkey:NAME` as it stands there,
    /// and the name is enough for the gate. So no variable of the run gets it.
    below: BTreeMap<String, PathBuf>,
    /// Files that Windows did not let us read. They may name a key.
    unread: Vec<String>,
    /// Variables of this terminal that are real keys.
    open: BTreeSet<String>,
}

/// Whether a file that cannot be read as settings names a key all the same.
fn names_a_key(bytes: &[u8]) -> bool {
    !names_in(&String::from_utf8_lossy(bytes)).is_empty()
}

fn names_of(values: &BTreeSet<String>) -> BTreeSet<String> {
    let names = values.iter().flat_map(|value| names_in(value));
    names.map(String::from).collect()
}

impl Plan {
    fn new(
        pc: &Pc,
        program: &str,
        folder: &Path,
        args: &[String],
        env: impl Iterator<Item = (String, String)>,
    ) -> Result<Self, Fail> {
        let mut plan = Self::default();
        let mut add = |text: &str| {
            plan.names
                .extend(names_in(text).into_iter().map(String::from))
        };
        let mut found: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut quoted = BTreeSet::new();
        // For Windows, names in other letters are the same variable.
        let mut spellings = BTreeMap::new();
        let mut first_spelling = |name: String| -> String {
            let spelling = spellings.entry(name.to_ascii_uppercase());
            spelling.or_insert(name).clone()
        };
        let root = project(folder);
        let ancestors = folder.ancestors().take_while(|d| d.starts_with(&root));
        let unread = pc.read_files(ancestors, Some(program), |_, _, format, reading, text| {
            if format != Format::Env {
                add(&text);
            }
            // Of two lines with one name, every reader of these files takes the last.
            let mut last = BTreeMap::new();
            for slot in reading.slots.into_iter().filter(|s| s.server.is_none()) {
                add(&slot.value);
                last.insert(slot.name, (slot.value, slot.spelling));
            }
            for (name, (value, spelling)) in last {
                let name = first_spelling(name);
                if spelling == Spelling::Quotes('"') {
                    quoted.insert(name.clone());
                }
                found.entry(name).or_default().insert(value);
            }
        });
        for (path, why) in unread {
            let line = format!("Could not read {}: {why}", path.display());
            match std::fs::read(&path) {
                // A file that names no key has no say in whether a command starts.
                Ok(bytes) if !names_a_key(&bytes) => {}
                Ok(_) => return Err(line.into()),
                Err(_) => plan.unread.push(line),
            }
        }
        for arg in args {
            add(arg);
        }
        // A terminal that was open when `scan` moved a Windows variable still has
        // the real key under that name, so a name that Windows has now wins over it.
        // A name that the person sets in the terminal wins over both.
        let (account, _) = account::read(&pc.variables)?;
        let account = account.into_iter().map(|(v, value)| (v.name, value));
        let mut open = BTreeSet::new();
        for (name, value) in account.chain(env) {
            let name = first_spelling(name);
            if value.contains(REFERENCE) {
                add(&value);
                quoted.remove(&name);
                found.insert(name, BTreeSet::from([value]));
            } else if is_open_key(&name, &value) {
                open.insert(name);
            }
        }
        for (name, values) in &found {
            if values.len() > 1 {
                plan.unsure.insert(name.clone(), names_of(values));
            }
        }
        found.retain(|_, values| values.len() == 1);
        let only = |(name, values): (_, BTreeSet<_>)| Some((name, values.into_iter().next()?));
        plan.variables = found.into_iter().filter_map(only).collect();
        open.retain(|name| !plan.variables.contains_key(name));
        plan.open = open;
        plan.quoted = quoted;
        // The folder of the person, or a whole drive, is no project.
        if !pc.home.starts_with(&root) && root.parent().is_some() {
            plan.look_below(&root);
        }
        Ok(plan)
    }

    fn look_below(&mut self, root: &Path) {
        /// About two seconds, the first time.
        const MOST: usize = 20_000;
        let (files, is_all) = env_files_below(root, MOST);
        if !is_all {
            self.unread.push(format!(
                "{} has more than {MOST} folders, and not all were searched for names. \
                 A key that is missing now can be named: hushkey run --with NAME",
                root.display()
            ));
        }
        for (path, reading) in files {
            let Ok(reading) = reading else {
                if std::fs::read(&path).map_or(true, |bytes| names_a_key(&bytes)) {
                    self.unread
                        .push(format!("Could not read {}", path.display()));
                }
                continue;
            };
            for slot in reading.slots {
                for name in names_in(&slot.value) {
                    if !self.names.contains(name) && !self.below.contains_key(name) {
                        let file = path.strip_prefix(root).unwrap_or(&path);
                        self.below.insert(name.to_owned(), file.to_owned());
                    }
                }
            }
        }
    }

    /// An agent with a sign-in of its own must not find a key in its way.
    fn leave_sign_in(&mut self, program: &str, with: &[String]) {
        let program = Path::new(program).file_stem().unwrap_or_default();
        let known = SIGNS_IN
            .iter()
            .find(|(agent, ..)| program.eq_ignore_ascii_case(agent));
        for variable in known.map_or(&[][..], |(.., variables)| variables) {
            let provider = providers::find(variable, "");
            self.signs_in
                .extend(provider.iter().flat_map(|p| p.hosts.clone()));
            // For Windows, names in other letters are the same variable.
            let is_in_the_way = |name: &String, value: &mut String| {
                let keys = names_in(value);
                let is_wanted = keys.iter().any(|key| with.iter().any(|name| name == key));
                name.eq_ignore_ascii_case(variable) && !keys.is_empty() && !is_wanted
            };
            let taken = self.variables.extract_if(.., is_in_the_way);
            self.remove.extend(taken);
        }
    }
}

/// The nearest folder above with a `.git`, otherwise the folder itself.
fn project(folder: &Path) -> PathBuf {
    let mut above = folder.ancestors();
    above
        .find(|f| f.join(".git").exists())
        .unwrap_or(folder)
        .to_owned()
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
            Plan::new(&self.pc(), "test", &self.0.join(folder), &args, env).unwrap()
        }
        fn pc(&self) -> Pc {
            Pc {
                home: self.0.join("profile"),
                app_data: self.0.join("appdata"),
                variables: String::new(),
            }
        }
    }

    impl Drop for Project {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    #[test]
    fn run_reads_only_its_agents_account_settings() {
        let project = Project::new(&[
            ("project/.env", "A=hushkey:A"),
            (
                "profile/.claude/settings.json",
                r#"{"env":{"B":"hushkey:B"}}"#,
            ),
            (
                "profile/.gemini/settings.json",
                r#"{"env":{"C":"hushkey:C"}}"#,
            ),
        ]);
        let plan = Plan::new(
            &project.pc(),
            "CLAUDE.exe",
            &project.0.join("project"),
            &[],
            std::iter::empty(),
        )
        .unwrap();
        assert_eq!(plan.names, BTreeSet::from(["A".into(), "B".into()]));
        assert_eq!(plan.variables["B"], "hushkey:B");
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
            ("A=b\t# note", Some(("A", "b"))),
            ("A= # note", Some(("A", ""))),
            ("A=b#c", Some(("A", "b#c"))),
            (r#"A="b\""#, Some(("A", r"b\"))),
            (r#"A="b" c""#, Some(("A", r#"b" c"#))),
            ("export\tA=b", Some(("A", "b"))),
            ("A: b", Some(("A", "b"))),
            ("A: b=c", Some(("A", "b=c"))),
            ("http://x.test/?a=b", None),
        ] {
            let reading = crate::scan::slots::env(line);
            let first = reading
                .slots
                .first()
                .map(|slot| (slot.name.as_str(), slot.value.as_str()));
            assert_eq!(first, want, "{line}");
        }
    }

    #[test]
    fn finds_every_name_up_to_the_project() {
        let project = Project::new(&[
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
    }

    /// `scan` moves the keys of these files too, and what reads them sends the name.
    #[test]
    fn finds_the_names_in_the_folders_below() {
        let project = Project::new(&[
            ("shop/.git/HEAD", ""),
            ("shop/.env", "TOP=hushkey:TOP"),
            (
                "shop/api/.env",
                "TOP=hushkey:TOP\nDB=postgres://u:hushkey:DB@host/x",
            ),
            (
                "shop/web/app/.env.local",
                "ANTHROPIC_API_KEY=hushkey:CLAUDE",
            ),
            ("shop/web/.env.example", "X=hushkey:SAMPLE"),
            ("shop/web/node_modules/x/.env", "X=hushkey:FOREIGN"),
            ("other/.env", "X=hushkey:OTHER"),
        ]);
        let plan = project.plan("shop/web", &[], &[]);
        assert_eq!(plan.names, BTreeSet::from(["TOP".into()]));
        let below: Vec<&str> = plan.below.keys().map(String::as_str).collect();
        assert_eq!(below, ["CLAUDE", "DB"]);
        assert_eq!(plan.below["DB"], Path::new("api/.env"));
        assert!(
            !plan.variables.contains_key("DB"),
            "the program reads its file"
        );

        // In the person's own folder, this would read everything they have.
        let nothing = std::iter::empty();
        let pc = Pc {
            home: project.0.join("shop/web"),
            ..project.pc()
        };
        let plan = Plan::new(&pc, "test", &project.0.join("shop"), &[], nothing).unwrap();
        assert!(plan.below.is_empty());
    }

    /// Programs get what their own reader would make of the file.
    #[test]
    fn a_key_in_double_quotes_gets_its_line_ends() {
        let project = Project::new(&[(
            ".env",
            "PEM=\"hushkey:PEM\"\nPLAIN=hushkey:PEM\nTWICE=hushkey:OLD\nTWICE=hushkey:NEW",
        )]);
        let plan = project.plan("", &[], &[]);
        let fill = |text: &str| text.replace("hushkey:PEM", "a\\nb");
        let env = settings(&Opened::default(), &plan, &[], fill);
        assert_eq!(env["PEM"], "a\nb");
        assert_eq!(env["PLAIN"], "a\\nb");
        assert_eq!(env["TWICE"], "hushkey:NEW", "the last line counts");
        assert!(plan.names.contains("OLD"));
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
    fn names_in_other_letters_are_one_variable() {
        let project = Project::new(&[
            (".env", "Db_Password=hushkey:OLD\nStripe=hushkey:TEST"),
            (".env.production", "STRIPE=hushkey:LIVE"),
        ]);
        let plan = project.plan("", &[], &[("DB_PASSWORD", "hushkey:NEW")]);
        let set: Vec<_> = plan.variables.values().map(String::as_str).collect();
        assert_eq!(set, ["hushkey:NEW"], "what the terminal says wins");
        assert_eq!(plan.unsure.len(), 1);
    }

    /// The address of a key is a help for programs that have none of their own.
    #[test]
    fn an_address_in_a_file_wins_over_the_one_of_hushkey() {
        let name = "HUSHKEY_TEST_BASE_URL";
        let opened = Opened {
            addresses: vec![(name.into(), "http://127.0.0.1:1/K/v1".into())],
            ..Opened::default()
        };
        let own = "hushkey_test_base_url=https://one.test";
        let other = "HUSHKEY_TEST_BASE_URL=https://two.test";
        for (files, is_set) in [
            (vec![(".env", "PORT=1")], true),
            (vec![(".env", own)], false),
            (vec![(".env", own), (".env.local", other)], false),
        ] {
            let plan = Project::new(&files).plan("", &[], &[]);
            let env = settings(&opened, &plan, &[], str::to_owned);
            assert_eq!(env.contains_key(name), is_set, "{files:?}");
        }
    }

    #[test]
    fn an_agent_keeps_its_own_sign_in_unless_asked() {
        // Windows takes both for one variable.
        for variable in ["ANTHROPIC_API_KEY", "Anthropic_Api_Key"] {
            let text = format!("{variable}=hushkey:CLAUDE\nB=hushkey:B");
            let project = Project::new(&[(".env", &text)]);
            let mut plan = project.plan("", &[], &[]);
            plan.leave_sign_in("C:\\bin\\Claude.exe", &[]);
            assert!(plan.remove.keys().eq([variable]));
            assert!(!plan.variables.contains_key(variable));
            assert!(plan.names.contains("CLAUDE"), "programs it starts need it");
            assert_eq!(plan.signs_in, BTreeSet::from(["api.anthropic.com".into()]));

            for (program, with) in [("python", vec![]), ("claude", vec!["CLAUDE".to_owned()])] {
                let mut plan = project.plan("", &[], &[]);
                plan.leave_sign_in(program, &with);
                assert!(plan.remove.is_empty());
                assert!(plan.variables.contains_key(variable));
            }
        }
        let project = Project::new(&[(".env", "ANTHROPIC_API_KEY=hushkey:CLAUDE")]);
        let mut own = project.plan("", &[], &[]);
        own.variables
            .insert("ANTHROPIC_API_KEY".into(), "their own".into());
        own.leave_sign_in("claude", &[]);
        assert!(own.remove.is_empty(), "a value without a name is theirs");
    }

    #[test]
    fn a_terminal_from_before_the_move_passes_on_no_real_key() {
        use crate::scan::account::tests::{create, remove};
        let key = format!("Software\\HushkeyTest-{}", random_text(16).unwrap());
        let reference = "hushkey:TAVILY_API_KEY";
        create(&key, &[("TAVILY_API_KEY", reference), ("PLAIN", "x")]);
        let project = Project::new(&[(".env", "PORT=1")]);
        let pc = Pc {
            variables: key.clone(),
            ..project.pc()
        };
        let unknown = format!("sk-{}-{}", "proj", random_text(40).unwrap());
        let old = [
            ("TAVILY_API_KEY", "tvly-the-real-one"),
            ("OPENAI_API_KEY", &unknown),
            ("PLAIN", "y"),
        ];
        let env = old.map(|(n, v)| (n.to_owned(), v.to_owned())).into_iter();
        let plan = Plan::new(&pc, "test", &project.0, &[], env);
        remove(&key);
        let plan = plan.unwrap();
        assert_eq!(plan.variables["TAVILY_API_KEY"], reference);
        assert_eq!(plan.names, BTreeSet::from(["TAVILY_API_KEY".into()]));
        assert!(!plan.variables.contains_key("PLAIN"));
        // Hushkey does not know this one, so it can only say so.
        assert_eq!(plan.open, BTreeSet::from(["OPENAI_API_KEY".into()]));
    }

    #[test]
    fn a_broken_file_stops_a_run_only_if_it_names_a_key() {
        let broken = r#"{ "servers": { "shop": "#;
        let project = Project::new(&[(".env", "A=hushkey:A"), (".vscode/mcp.json", broken)]);
        let plan = project.plan("", &[], &[]);
        assert_eq!(plan.names, BTreeSet::from(["A".into()]));

        // A port and a half sentence name none.
        let port = r#"{ "servers": { "a": { "args": [], "args": ["http://hushkey:8080"] } } }"#;
        let word = r#"{ "note": "written as hushkey: and a name", "#;
        let project = Project::new(&[(".vscode/mcp.json", port), (".mcp.json", word)]);
        assert!(project.plan("", &[], &[]).names.is_empty());

        let project = Project::new(&[(".mcp.json", r#"{ "env": "hushkey:B", "#)]);
        let nothing = std::iter::empty();
        let plan = Plan::new(&project.pc(), "test", &project.0, &[], nothing);
        let error = plan.err().unwrap().to_string();
        assert!(error.contains(".mcp.json"), "{error}");
    }

    #[test]
    fn run_reads_bom_large_and_claude_settings() {
        let large = format!("#{}\nLARGE=hushkey:LARGE", " ".repeat(1024 * 1024));
        let p = Project::new(&[
            (".env", "\u{feff}FIRST=hushkey:FIRST"),
            (".env.local", &large),
            (".claude/settings.json", r#"{"env":{"A":"hushkey:AGENT"}}"#),
            (
                ".claude/settings.local.json",
                r#"{"env":{"B":"hushkey:LOCAL"}}"#,
            ),
        ]);
        let plan = p.plan("", &[], &[]);
        for name in ["FIRST", "LARGE", "AGENT", "LOCAL"] {
            assert!(plan.names.contains(name), "{name}");
        }
        assert_eq!(plan.variables["FIRST"], "hushkey:FIRST");
    }
}
