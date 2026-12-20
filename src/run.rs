//! Starts the command. It inherits stdin, stdout and stderr, so its bytes never
//! pass through Hushkey.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;

use crate::harden::{Together, leave_ctrl_c_to_command};
use crate::helper::{Answer, Ask};
use crate::vault::Fail;

pub fn run(pipe: &str, ask: &Ask, command: &[String]) -> Result<i32, Fail> {
    let (name, args) = command.split_first().ok_or("add a command after --")?;
    let program = find(name).ok_or_else(|| format!("'{name}' was not found"))?;

    let mut helper = BufReader::new(connect(pipe)?);
    writeln!(helper.get_mut(), "{}", serde_json::to_string(ask)?)?;
    let mut line = String::new();
    helper.read_line(&mut line)?;
    let env = match serde_json::from_str(&line)? {
        Answer::Env(env) => env,
        Answer::Error(text) => return Err(text.into()),
    };

    let together = Together::new()?;
    leave_ctrl_c_to_command();
    // For .cmd and .bat files the standard library quotes every argument for
    // cmd.exe and refuses the ones that cannot be passed safely.
    let status = Command::new(&program).args(args).envs(env).status();

    helper.get_mut().write_all(b"\n")?;
    line.clear();
    helper.read_line(&mut line)?;
    together.release()?;
    let status =
        status.map_err(|error| format!("could not start {}: {error}", program.display()))?;
    Ok(status.code().unwrap_or(1))
}

fn connect(pipe: &str) -> Result<File, Fail> {
    let start = Instant::now();
    loop {
        match OpenOptions::new().read(true).write(true).open(pipe) {
            Ok(file) => return Ok(file),
            Err(e)
                if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32)
                    && start.elapsed() < Duration::from_secs(5) =>
            {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => return Err(format!("the helper is not running ({error})").into()),
        }
    }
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
        let names = if known {
            vec![base]
        } else {
            KINDS
                .iter()
                .map(|k| PathBuf::from(format!("{}.{k}", base.display())))
                .collect()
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
