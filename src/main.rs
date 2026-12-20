mod cert;
mod gate;
mod harden;
mod hello;
mod helper;
mod providers;
mod run;
mod scan;
mod socket;
mod swap;
mod vault;
pub mod window;
mod words;

use std::path::{Path, PathBuf};
use std::process::exit;

use vault::{Fail, Vault};

const USAGE: &str = "Hushkey prototype

  hushkey run --key NAME [--only] -- COMMAND [ARGS]
  hushkey list
  hushkey migrate OLD_VAULT RULES
  hushkey helper

Set HUSHKEY_VAULT and HUSHKEY_PIPE first. Use fake keys only.";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match command(&args) {
        Ok(code) => exit(code),
        Err(error) => {
            eprintln!("hushkey: {error}");
            exit(1);
        }
    }
}

fn setting(name: &str) -> Result<String, Fail> {
    std::env::var(name).map_err(|_| format!("{name} is not set").into())
}

fn command(args: &[String]) -> Result<i32, Fail> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["window"] => return Ok(window::serve()),
        ["--version"] => println!("hushkey {}", env!("CARGO_PKG_VERSION")),
        ["run", rest @ ..] => {
            let split = rest
                .iter()
                .position(|w| *w == "--")
                .ok_or("add a command after --")?;
            let mut ask = helper::Ask {
                keys: Vec::new(),
                only: false,
            };
            let mut options = rest[..split].iter();
            while let Some(option) = options.next() {
                match *option {
                    "--only" => ask.only = true,
                    "--key" => ask
                        .keys
                        .push(options.next().ok_or("--key needs a name")?.to_string()),
                    other => return Err(format!("unknown option '{other}'").into()),
                }
            }
            let start = args.len() - (rest.len() - split - 1);
            return run::run(&setting("HUSHKEY_PIPE")?, &ask, &args[start..]);
        }
        ["list"] => {
            for (name, entry) in &Vault::load(&PathBuf::from(setting("HUSHKEY_VAULT")?))?.keys {
                println!("{name}  {}  {}", entry.hint, entry.rule.hosts.join(", "));
            }
        }
        ["migrate", old, rules] => {
            let to = PathBuf::from(setting("HUSHKEY_VAULT")?);
            let (moved, parked) = Vault::migrate(Path::new(old), &to, Path::new(rules))?;
            println!(
                "{moved} carried over, {} without a host: {}",
                parked.len(),
                parked.join(", ")
            );
        }
        ["helper"] => {
            harden::close_to_same_user()?;
            let vault = PathBuf::from(setting("HUSHKEY_VAULT")?);
            let sessions = vault.with_file_name("s");
            let root = std::env::var_os("HUSHKEY_PROOF_CA").map(PathBuf::from);
            let fake = std::env::var("HUSHKEY_PROOF_PORT")
                .ok()
                .and_then(|p| p.parse().ok());
            let pipe = setting("HUSHKEY_PIPE")?;
            let helper = helper::run(&pipe, vault, sessions, root.as_deref(), fake);
            tokio::runtime::Runtime::new()?.block_on(helper)?;
        }
        _ => {
            eprintln!("{USAGE}");
            return Ok(2);
        }
    }
    Ok(0)
}
