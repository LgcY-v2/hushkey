//! The `hushkey` command.

use std::io::Read;
use std::path::PathBuf;
use std::process::exit;
use std::sync::Arc;

use hushkey::ask::AtThisPc;
use hushkey::harden::is_administrator;
use hushkey::helper::{self, NotAllowed, Order, Parts, Reply};
use hushkey::providers;
use hushkey::roads::Roads;
use hushkey::run::run;
use hushkey::scan::{InVault, report};
use hushkey::vault::{Entry, Fail, File, Imported, Rule, Standing};
use hushkey::words::{careful, good, key, quiet, someone_is_there, strong};
use hushkey::{hello, prove, start, window};

const HELP: &str = "
  Your agent uses the key. It never sees it.

  hushkey scan              find keys in plain text, and move them if you want
  hushkey run claude        start anything, with stand-ins in place of its keys
  hushkey add NAME          add a key. You type it into a window
  hushkey list              your keys, and where each one may go
  hushkey prove             let a hostile program try to take a key
  hushkey undo              put the keys of the last scan back
  hushkey log               who asked for which key, and what you said
  hushkey lock              close the vault now

  hushkey help COMMAND      options
                            also: forget, export, hello, recover
";

const MORE: [(&str, &str); 12] = [
    (
        "scan",
        "hushkey scan [--move]\n\n  Looks in this folder, in the settings of your agents, and in the variables of\n  your Windows account. It asks before it moves anything. --move says yes for API\n  keys. Passwords that programs need themselves always wait for a person. The first\n  time, it also copies the keys of an old win-dpapi-agent-vault into the vault.",
    ),
    (
        "run",
        "hushkey run [--with NAME] COMMAND [ARGUMENTS]\n\n  Every hushkey:NAME in this project's .env and settings files, and in the settings\n  of the agent you start, works for the command until it ends. The project is the\n  folder with .git, or this folder if there is none. A password whose .env file\n  is in a folder below does not: start the program that needs it in that folder.\n  --with adds a key that no file names. An agent's own sign-in key, such as\n  ANTHROPIC_API_KEY for claude, goes only to what the agent starts, unless you add\n  it.\n\n  Ends with the code of the command. If that did not start, it is 77 because you\n  said no, 75 because nobody answered, or 1 for anything else.",
    ),
    (
        "add",
        "hushkey add NAME [--site HOST] [--place PLACE] [OPTIONS]\n\n  --site HOST       the only place the key is sent to. Repeat it for more\n  --place PLACE     bearer (normal), token, basic, or header:NAME\n  --read-only       allow only GET and HEAD\n  --every-time      ask for Windows Hello at every use\n  --as-it-is        for secrets a program needs itself, such as a password.\n                    It gets the real value, and you approve each run\n  --random          make a new secret that nobody sees\n  --stdin           read the key from a pipe in place of the window\n\n  Keys of known services need only the name. A few have a site of their own for\n  each account, such as Supabase. Name it with --site.",
    ),
    (
        "list",
        "hushkey list\n\n  Your keys, masked, with where each one may go and which ones programs get as they\n  are.",
    ),
    (
        "prove",
        "hushkey prove\n\n  A made-up key, a made-up site on this PC, and a program that tries to take the\n  key with all the rights you have. Ends with code 1 if one of the ten attempts gets\n  through or could not be made. It also tries to open your own vault without you,\n  and says so in a line of its own.",
    ),
    (
        "undo",
        "hushkey undo\n\n  Opens the window, then writes the keys of the last scan back into their files.\n  Anything else that changed in those files since then stays. It names each place\n  that it could not restore.",
    ),
    (
        "log",
        "hushkey log\n\n  The last 40 answers: yours, those that \"This project\" remembers, and what was\n  stopped. More are in log.jsonl and log.old.jsonl in ~\\.hushkey. What a key was used\n  for is in the account at its site.",
    ),
    (
        "lock",
        "hushkey lock\n\n  Closes the vault now. Every run loses its keys and its connection, so start\n  your agents again afterwards. A program that got a password as it is keeps it.\n  The next use opens the vault again, with Windows Hello if it has that. Without\n  this, it stays open until you sign out of Windows.",
    ),
    (
        "forget",
        "hushkey forget NAME\n\n  Deletes a key from the vault. There is no way back. At its site the key still\n  works until you delete it there.",
    ),
    (
        "export",
        "hushkey export NAME\n\n  Opens the window, then copies the real key to the clipboard. Copy\n  something else when you are done.",
    ),
    (
        "hello",
        "hushkey hello\n\n  Adds Windows Hello to a vault that was made without it. Set it up first, in\n  Settings under Sign-in options. A PIN is enough.",
    ),
    (
        "recover",
        "hushkey recover\n\n  Opens the vault with your recovery code, after you reset your PIN or had the PC\n  repaired. Set up Windows Hello first. You get a new code, and the old one stops\n  working.",
    ),
];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match command(&args) {
        Ok(code) => exit(code),
        Err(error) => {
            eprintln!("hushkey: {error}");
            exit(error.downcast_ref::<NotAllowed>().map_or(1, |n| n.code));
        }
    }
}

fn command(args: &[String]) -> Result<i32, Fail> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        [] | ["help" | "--help" | "-h"] => println!("{HELP}"),
        ["help", command] | [command, "--help" | "-h"] => return Ok(help(command)),
        ["--version" | "-V"] => println!("hushkey {}", env!("CARGO_PKG_VERSION")),
        ["scan"] => return scan(false),
        ["scan", "--move"] => return scan(true),
        ["run" | "exec", ..] => return run_command(&args[1..]),
        ["add" | "set", name, options @ ..] => return add(name, options),
        ["list"] => list()?,
        ["prove"] => return prove::prove(&start::pipe()?, &start::home()?),
        ["prove-agent", ..] => return prove::agent(&args[1..]),
        ["undo"] => return report::undo_command(&mut InVault(start::pipe()?)),
        ["log"] => report::log(&start::home()?)?,
        ["forget" | "delete", name] => {
            tell(Order::Forget {
                name: (*name).into(),
            })?;
            println!("{name} is gone from the vault.");
        }
        ["export", name] => return export(name),
        ["lock"] => {
            let mut running = Vec::new();
            if start::is_running(&start::pipe()?)
                && let Reply::Locked(programs) = tell(Order::Lock)?
            {
                running = programs;
            }
            println!("Locked.");
            if !running.is_empty() {
                let running = running.join(", ");
                println!(
                    "{} {running}",
                    careful("Lost their connection, start them again:")
                );
            }
        }
        ["hello"] => {
            tell(Order::UseHello)?;
            println!("{} Windows Hello opens your vault now.", good("Done."));
        }
        ["recover"] => {
            let reply = tell(Order::Recover)?;
            println!(
                "{} From now on, only the new recovery code works.",
                good("The vault is open again.")
            );
            if let Reply::Lost(names) = reply
                && !names.is_empty()
            {
                println!("Keys that ask every time do not come back with a code. Add them again:");
                let file = File::read(&start::home()?)?;
                for (name, entry) in file.iter().flat_map(|file| &file.keys) {
                    if names.contains(name) {
                        println!("  {}", entry.rule.add_again(name));
                    }
                }
            }
        }
        // Hushkey starts this from an administrator's terminal, and Windows the rest.
        ["start", "helper"] => start::start_for_administrator(&args[1..]),
        ["hatch", waiting, ..] => start::hatch(waiting, &args[2..])?,
        ["helper"] => helper::main(parts, &start::pipe()?)?,
        ["window"] => return Ok(window::serve()),
        ["hello-check"] => hello::check()?,
        [command, ..] => {
            eprintln!(
                "hushkey: '{command}' is not a command, or it needs a name after it. \
                 See: hushkey help"
            );
            return Ok(2);
        }
    }
    Ok(0)
}

fn help(command: &str) -> i32 {
    let command = match command {
        "exec" => "run",
        "set" => "add",
        "delete" => "forget",
        other => other,
    };
    let found = MORE.iter().find(|(name, _)| *name == command);
    match found {
        Some((_, text)) => println!("\n  {text}\n"),
        None => println!("{HELP}"),
    }
    i32::from(found.is_none()) * 2
}

fn parts() -> Result<Parts, Fail> {
    Ok(Parts {
        home: start::home()?,
        roads: Roads::real()?,
        person: Arc::new(AtThisPc::default()),
        rule: |name, value| providers::find(name, value).map(|p| p.rule(name)),
    })
}

fn tell(order: Order) -> Result<Reply, Fail> {
    helper::ask(&start::pipe()?, order)?.answered()
}

fn scan(move_now: bool) -> Result<i32, Fail> {
    if move_now || someone_is_there() {
        import_old_vault()?;
    }
    report::scan_command(move_now, &mut InVault(start::pipe()?))
}

/// Brings over the keys of `win-dpapi-agent-vault`, once. The old file stays.
fn import_old_vault() -> Result<(), Fail> {
    let named = std::env::var_os("DPAPI_VAULT_PATH").map(PathBuf::from);
    let usual = std::env::var_os("USERPROFILE")
        .map(|home| PathBuf::from(home).join(".dpapi-agent-vault/vault.dpapi.json"));
    let Some(old) = named.or(usual).filter(|path| path.is_file()) else {
        return Ok(());
    };
    let done = start::home()?.join("imported");
    if done.exists() {
        return Ok(());
    }
    let reply = tell(Order::Import { old: old.clone() })?;
    if let Reply::Imported(Imported {
        moved,
        without_site,
        conflicts,
    }) = reply
    {
        std::fs::write(done, "")?;
        let all = moved.len() + without_site.len();
        println!(
            "\n  {all} keys of your old vault are in Hushkey now. The old file is still there:"
        );
        println!("  {}", quiet(old.display()));
        if !without_site.is_empty() {
            let names = without_site.join(", ");
            println!("  {} {names}", careful("They need a site before use:"));
        }
        if !conflicts.is_empty() {
            let names = conflicts.join(", ");
            println!(
                "  {} {names}",
                careful("Not brought over, because the name was taken:")
            );
        }
    }
    Ok(())
}

fn run_command(mut command: &[String]) -> Result<i32, Fail> {
    if is_administrator() {
        eprintln!(
            "hushkey: this terminal has administrator rights, so programs started here can read \
             every key. A normal terminal is safer."
        );
    }
    let mut with = Vec::new();
    while let [option, name, rest @ ..] = command
        && option == "--with"
    {
        with.push(name.clone());
        command = rest;
    }
    if let [first, rest @ ..] = command
        && first == "--"
    {
        command = rest;
    }
    let ended = run(&start::pipe()?, command, &with, |before| {
        let nothing = [&before.names, &before.missing, &before.without_site];
        if nothing.iter().all(|names| names.is_empty()) && before.out_of_reach.is_empty() {
            eprintln!(
                "hushkey: nothing here names a key from the vault, so {} starts as it is. \
                 Find keys: hushkey scan",
                command[0]
            );
        }
        for name in &before.missing {
            eprintln!("hushkey: {name} is not in the vault. Add it: hushkey add {name}");
        }
        for (name, file) in &before.out_of_reach {
            eprintln!(
                "hushkey: a program that reads {name} from {} needs the real value. \
                 Start it in its own folder with hushkey run in front.",
                file.display()
            );
        }
        for name in &before.without_site {
            eprintln!(
                "hushkey: {name} has no site yet, so it goes nowhere. \
                 Add it again: hushkey add {name} --site api.example.com"
            );
        }
    })?;
    Ok(ended.code)
}

/// What the options of `add` ask for: the rule, `--random`, and `--stdin`.
fn asked(name: &str, options: &[&str]) -> Result<(Rule, bool, bool), Fail> {
    let mut rule = Rule {
        env: name.into(),
        ..Rule::default()
    };
    let (mut random, mut stdin, mut as_it_is) = (false, false, false);
    let mut options = options.iter();
    while let Some(option) = options.next() {
        let mut value = || options.next().ok_or(format!("{option} needs a value."));
        match *option {
            "--site" => rule.hosts.push(site(value()?)),
            "--place" => rule.places.push((*value()?).into()),
            "--read-only" => rule.read_only = true,
            "--every-time" => rule.every_time = true,
            "--as-it-is" => as_it_is = true,
            "--random" => random = true,
            "--stdin" => stdin = true,
            other => return Err(format!("{other} is not an option of add.").into()),
        }
    }
    let known = providers::find(name, "").map(|p| p.rule(name));
    let has_site = !rule.hosts.is_empty() || known.as_ref().is_some_and(|k| !k.hosts.is_empty());
    if !rule.places.is_empty() && (as_it_is || !has_site) {
        return Err("--place needs a site. Add --site api.example.com.".into());
    }
    if as_it_is {
        rule.standing = Standing::HandedOver;
    } else if !rule.hosts.is_empty() {
        if rule.places.is_empty() {
            rule.places = known.map_or(vec!["bearer".into()], |known| known.places);
        }
    } else if let Some(known) = known {
        rule = Rule {
            places: match rule.places.is_empty() {
                true => known.places,
                false => rule.places,
            },
            read_only: rule.read_only,
            every_time: rule.every_time,
            ..known
        };
    } else {
        rule.standing = Standing::NoSite;
    }
    Ok((rule, random, stdin))
}

fn add(name: &str, options: &[&str]) -> Result<i32, Fail> {
    let (rule, random, stdin) = asked(name, options)?;
    let as_it_is = rule.standing == Standing::HandedOver;
    // The helper can still tell the site from how the key begins.
    let unsure = rule.standing == Standing::NoSite && !rule.read_only && !rule.every_time;
    let value = stdin.then(|| piped(as_it_is)).transpose()?;
    tell(Order::Add {
        name: name.into(),
        value,
        random,
        rule: (!unsure).then_some(rule),
        provider: providers::find(name, "").map(|p| p.name.clone()),
    })?;
    let file = File::read(&start::home()?)?;
    if let Some(entry) = file.as_ref().and_then(|f| f.keys.get(name)) {
        println!("{} {}", good("Saved."), line(name, entry, 0));
        println!(
            "Write {} where a program expects it.",
            key(format!("hushkey:{name}"))
        );
    }
    Ok(0)
}

/// People paste addresses.
fn site(text: &str) -> String {
    let text = text.trim_start_matches("https://");
    text.split('/').next().unwrap_or(text).to_ascii_lowercase()
}

fn piped(exactly: bool) -> Result<zeroize::Zeroizing<String>, Fail> {
    let mut text = zeroize::Zeroizing::new(String::new());
    std::io::stdin().read_to_string(&mut text)?;
    Ok(zeroize::Zeroizing::new(
        without_line_end(&text, exactly).to_owned(),
    ))
}

/// A password may begin or end with a space, or have several lines. Only the
/// line end that the shell adds is taken off. An API key has no spaces.
fn without_line_end(text: &str, exactly: bool) -> &str {
    if !exactly {
        return text.trim();
    }
    let text = text.strip_suffix('\n').unwrap_or(text);
    text.strip_suffix('\r').unwrap_or(text)
}

#[test]
fn a_piped_password_keeps_its_spaces_and_lines() {
    assert_eq!(without_line_end(" pass word \r\n", true), " pass word ");
    assert_eq!(without_line_end("one\ntwo\n\n", true), "one\ntwo\n");
    assert_eq!(without_line_end(" sk-key \r\n", false), "sk-key");
}

#[test]
fn a_key_is_added_again_with_the_rule_it_had() {
    for (name, options) in [
        ("OPENAI_API_KEY", ""),
        ("OPENAI_API_KEY", "--read-only"),
        ("OPENAI_API_KEY", "--site api.example.com"),
        (
            "MY_KEY",
            "--site api.example.com --site b.example.com:8443 --place header:X-Key --read-only",
        ),
        ("DB_PASSWORD", "--as-it-is"),
    ] {
        let rule_of = |line: &str| {
            let words: Vec<&str> = line.split_whitespace().collect();
            assert_eq!(words[..3], ["hushkey", "add", name]);
            asked(name, &words[3..]).unwrap().0
        };
        let rule = rule_of(&format!("hushkey add {name} --every-time {options}"));
        assert_eq!(rule_of(&rule.add_again(name)), rule, "{name} {options}");
    }
    let place = ["--place", "header:X-Test"];
    let (known, ..) = asked("OPENAI_API_KEY", &place).unwrap();
    assert_eq!(
        (&*known.hosts[0], &*known.places),
        ("api.openai.com", &["header:X-Test".into()][..])
    );
    for nowhere in ["MINE", "SUPABASE_SECRET_KEY"] {
        assert!(asked(nowhere, &place).is_err(), "{nowhere} has no site yet");
    }
    let (known, ..) = asked("OPENAI_API_KEY", &["--every-time"]).unwrap();
    let line = known.add_again("OPENAI_API_KEY");
    assert_eq!(line, "hushkey add OPENAI_API_KEY --every-time");
}

fn list() -> Result<(), Fail> {
    let Some(file) = File::read(&start::home()?)?.filter(|f| !f.keys.is_empty()) else {
        println!(
            "\n  The vault is empty. Find your keys:  {}\n",
            strong("hushkey scan")
        );
        return Ok(());
    };
    let width = file.keys.keys().map(|name| name.len()).max().unwrap_or(0);
    println!();
    for (name, entry) in &file.keys {
        println!("  {}", line(name, entry, width));
    }
    let lock = match file.has_hello() {
        true => quiet("Windows Hello guards this vault.").to_string(),
        false => careful("Only your Windows account guards this vault: hushkey hello").to_string(),
    };
    println!("\n  {lock}\n");
    Ok(())
}

fn line(name: &str, entry: &Entry, width: usize) -> String {
    let rule = &entry.rule;
    let to = match rule.standing {
        Standing::StandIn => rule.hosts.join(", "),
        Standing::HandedOver => careful("programs get the real value").to_string(),
        Standing::NoSite => careful("needs its site").to_string(),
    };
    let mut notes = String::new();
    if rule.read_only {
        notes.push_str("  read only");
    }
    if rule.every_time {
        notes.push_str("  asks every time");
    }
    format!(
        "{name:<width$}  {}  {to}{}",
        key(format!("{:<20}", entry.hint)),
        quiet(notes)
    )
}

fn export(name: &str) -> Result<i32, Fail> {
    let Reply::Secret(secret) = tell(Order::Export { name: name.into() })? else {
        return Err(helper::UNKNOWN_ANSWER.into());
    };
    window::copy_key(&secret).ok_or("The clipboard is in use by another program. Try again.")?;
    println!("{name} is on the clipboard. It leaves no trace in the clipboard history.");
    Ok(0)
}
