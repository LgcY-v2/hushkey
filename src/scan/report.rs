//! What `hushkey scan` and `hushkey undo` print.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};

use super::judge::Reason;
use super::moving::Copies;
use super::{Group, Kind, Moved, Pc, Safe, Scan, Undone, move_keys, scan, undo};
use crate::vault::Fail;
use crate::words::{careful, count, good, key, mask, quiet, someone_is_there, strong};

/// `--move` is for agents and scripts. A person at a terminal is asked.
pub fn scan_command(move_now: bool, safe: &mut dyn Safe) -> Result<i32, Fail> {
    scan_at(&Pc::this()?, &std::env::current_dir()?, move_now, safe)
}

pub(super) fn scan_at(
    pc: &Pc,
    folder: &Path,
    move_now: bool,
    safe: &mut dyn Safe,
) -> Result<i32, Fail> {
    let start = Instant::now();
    let found = scan(pc, folder);
    print_found(&found, start.elapsed());
    let incomplete = found.is_incomplete();

    let movable = found.names_where(|kind| matches!(kind, Kind::StandIn { .. } | Kind::NoSite));
    let movable = movable.len();
    let real = found.names_where(|kind| matches!(kind, Kind::HandedOver(_)));
    if movable + real.len() == 0 {
        return Ok(i32::from(incomplete));
    }
    let person = someone_is_there();
    if !person && !real.is_empty() {
        println!(
            "  Programs need the real value of: {}\n  To move that too, a person runs {}.",
            real.join(", "),
            strong("hushkey scan")
        );
    }
    if !move_now && !person {
        if movable > 0 {
            println!(
                "  Move them into the vault:  {}",
                strong("hushkey scan --move")
            );
        }
        println!("  {}\n", quiet("No key was moved."));
        return Ok(i32::from(incomplete));
    }
    let keys = count(movable, "key", "keys");
    let keys_too = movable > 0
        && (move_now
            || ask(
                &format!("Move {keys} into the vault?"),
                "hushkey undo puts them back",
                true,
            )?);
    let real_too = match real[..] {
        [first, ref others @ ..] if person => {
            let (more, them) = match others.len() {
                0 => (String::new(), "it"),
                more => (format!(" and {}", count(more, "other", "others")), "them"),
            };
            let note = format!("programs you approve still see {them}");
            ask(&format!("Also move {first}{more}?"), &note, false)?
        }
        _ => false,
    };
    if !keys_too && !real_too {
        println!("\n  {}\n", quiet("No key was moved."));
        return Ok(i32::from(incomplete));
    }
    let chosen = |kind: &Kind| match kind {
        Kind::StandIn { .. } | Kind::NoSite => keys_too,
        Kind::HandedOver(_) => real_too,
        Kind::SignsIn(_) | Kind::SentBy(_) | Kind::Stuck(_) => false,
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let moved = move_keys(&found, safe, chosen, now)?;
    let after = scan(pc, folder);
    print_moved(&moved, &found, &after);
    Ok(i32::from(
        incomplete
            || after.is_incomplete()
            || !moved.skipped.is_empty()
            || !moved.unfinished.is_empty(),
    ))
}

/// How many keys stand in plain text after a move. None if nobody knows: a file cannot
/// be read that could be read before, or one that cannot be read is all that is left.
pub(super) fn still_open(before: &Scan, after: &Scan, copies: &Copies) -> Option<usize> {
    let mut left = after.keys();
    left.extend(copies.values().flat_map(BTreeMap::values));
    let was_unread = |path| before.unread.iter().any(|(known, _)| known == path);
    let mut unread = after.unread.iter();
    let is_known = unread.all(|(path, _)| !left.is_empty() && was_unread(path));
    is_known.then_some(left.len())
}

fn ask(question: &str, note: &str, enter_means_yes: bool) -> Result<bool, Fail> {
    let choice = if enter_means_yes {
        "[Enter] yes  [n] no"
    } else {
        "[y] yes  [Enter] no"
    };
    print!("  {question} {}\n  {choice}  ", quiet(note));
    io::stdout().flush()?;
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line)? == 0 {
        return Ok(false);
    }
    println!();
    Ok(match line.trim().to_ascii_lowercase().as_str() {
        "" => enter_means_yes,
        "y" | "yes" => true,
        _ => false,
    })
}

pub(super) fn print_found(found: &Scan, took: Duration) {
    let keys = found.keys().len();
    let time = match took.as_millis() {
        0 => "under 1 ms".to_owned(),
        short @ 1..1000 => format!("{short} ms"),
        _ => format!("{:.1} s", took.as_secs_f64()),
    };
    let time = quiet(time).to_string();
    println!();
    if keys == 0 && !found.unread.is_empty() {
        println!(
            "  {}  {time}",
            careful("No keys found, but not every place could be read.")
        );
    } else if keys == 0 {
        println!("  {}  {time}", good("No keys in plain text."));
        println!(
            "  {}",
            quiet("Looked in this folder, your agents' settings, and your Windows variables.")
        );
    } else {
        let places: usize = found.places.iter().map(|p| p.rows().len()).sum();
        let many = count(places, "place", "places");
        let (what, them) = match keys {
            1 => ("key in plain text", "it"),
            _ => ("keys in plain text", "them"),
        };
        println!(
            "  {} {}, in {many}  {time}",
            key(strong(keys)),
            strong(what)
        );
        println!(
            "  {}",
            quiet(format!(
                "Any program you run, and any agent, can read {them} right now."
            ))
        );
    }

    let all = found.places.iter().flat_map(|p| &p.found);
    let width = all.map(|f| f.shown.chars().count()).max().unwrap_or(0);
    let groups = [
        (Group::Folder, "This folder"),
        (Group::Agents, "Agent settings"),
        (Group::Windows, "Your Windows variables"),
    ];
    let mut seen = BTreeSet::new();
    for (group, title) in groups {
        let mut places = found.places.iter().filter(|p| p.group == group).peekable();
        if places.peek().is_some() {
            println!("\n  {}", quiet(title));
        }
        for place in places {
            // A variable is a place and a name in one.
            if group != Group::Windows {
                println!("  {}", place.label);
            }
            for f in place.rows() {
                let masked = mask(&f.secret);
                let again = if seen.insert(f.secret.as_str()) {
                    ""
                } else {
                    "  same key as above"
                };
                let shown = format!("{:<width$}", f.shown);
                let masked = format!("{masked:<20}");
                println!(
                    "    {shown}  {}  {}{}",
                    key(masked),
                    describe(&f.kind),
                    quiet(again)
                );
            }
        }
    }
    println!();
    let left = [
        (found.public, "public value", "public values"),
        (found.placeholders, "placeholder", "placeholders"),
        (found.moved, "key already moved", "keys already moved"),
    ];
    let left: Vec<String> = left
        .iter()
        .filter(|(number, ..)| *number > 0)
        .map(|(number, one, many)| count(*number, one, many))
        .collect();
    if !left.is_empty() {
        println!("  {}\n", quiet(format!("Left alone: {}.", left.join(", "))));
    }
    for (path, why) in &found.unread {
        println!(
            "  {} {}: {why}",
            careful("Could not be read:"),
            path.display()
        );
    }
}

fn describe(kind: &Kind) -> String {
    match kind {
        Kind::StandIn { provider, .. } => quiet(&provider.name).to_string(),
        Kind::NoSite => careful("needs its site").to_string(),
        Kind::HandedOver(Reason::InsideAddress) => careful("password in an address").to_string(),
        Kind::HandedOver(Reason::UsedByTheProgram) => {
            careful("used by the program itself").to_string()
        }
        Kind::SignsIn(agent) => quiet(format!("{agent} signs in with it, stays")).to_string(),
        Kind::SentBy(app) => quiet(format!("{app} sends it itself, stays")).to_string(),
        Kind::Stuck(why) => careful(format!("{why}, stays")).to_string(),
    }
}

pub(super) fn print_moved(moved: &Moved, before: &Scan, after: &Scan) {
    let copies = moved.copies(after);
    println!();
    for place in &moved.skipped {
        println!("  {} {place}", careful("Not moved:"));
    }
    for place in &moved.unfinished {
        println!("  {} {place}", careful("Stopped halfway:"));
        println!("  Run {} to finish it.", strong("hushkey undo"));
    }
    // A file that is halfway can hold its key in a place that scan does not read.
    if moved.unfinished.is_empty() {
        let left = match still_open(before, after, &copies) {
            Some(0) => good(strong("0".to_owned())),
            Some(some) => key(strong(some.to_string())),
            None => careful(strong("unknown".to_owned())),
        };
        println!(
            "  plain text keys  {} -> {left}",
            strong(before.keys().len())
        );
    }
    let files = moved.files - moved.variables.len();
    println!("  files cleaned    {}", strong(files));
    if !moved.variables.is_empty() {
        println!("  variables        {}", strong(moved.variables.len()));
    }
    if moved.servers > 0 {
        println!(
            "  MCP servers      {} now start through hushkey run. Quit the apps that use\n  \
             {:15}  them, also in the tray, and open them again",
            strong(moved.servers),
            ""
        );
    }
    if moved.files > 0 {
        println!("  undo             hushkey undo");
    }
    println!();

    for (path, why) in &after.unread {
        let path = path.display();
        println!("  {} {path}: {why}", careful("May still hold a key:"));
    }
    if !after.unread.is_empty() {
        println!();
    }

    let mut unused: Vec<_> = moved.stored.keys().map(String::as_str).collect();
    unused.retain(|name| !moved.names.contains_key(*name));
    if !unused.is_empty() {
        let names = unused.join(", ");
        println!(
            "  {} {names}\n",
            careful("In the vault now, though no file was changed for it:")
        );
    }

    for (place, names) in &copies {
        let names: Vec<_> = names.keys().copied().collect();
        println!("  {} {place}", careful("Other text still has a key:"));
        println!("  Replace {} at its site.\n", names.join(", "));
    }

    if !moved.variables.is_empty() {
        println!(
            "  {} {}",
            careful("Programs and terminals that are open now still have the old value of:"),
            moved.variables.join(", ")
        );
        println!("  Close them, this terminal too, and open them again.\n");
    }

    let named = |test: fn(&Kind) -> bool| -> Vec<&str> {
        moved
            .names
            .iter()
            .filter(|(_, kind)| test(kind))
            .map(|(name, _)| name.as_str())
            .collect()
    };
    let unknown = named(|kind| matches!(kind, Kind::NoSite));
    if !unknown.is_empty() {
        println!(
            "  {} {}",
            careful("Needs its site before it can be used:"),
            unknown.join(", ")
        );
        println!("  hushkey add {} --site api.example.com\n", unknown[0]);
    }
    let real = named(|kind| matches!(kind, Kind::HandedOver(_)));
    if !real.is_empty() {
        println!(
            "  {} {}\n",
            careful("Programs get the real value, and you approve each run:"),
            real.join(", ")
        );
    }
    let mut pages: Vec<_> = moved.names.values().filter_map(Kind::provider).collect();
    pages.sort_by_key(|p| &p.name);
    pages.dedup_by_key(|p| &p.name);
    if !pages.is_empty() {
        println!("  Anything could read these keys until now. To be sure, replace them here:");
        for provider in pages {
            println!("    {:<14} {}", provider.name, quiet(&provider.keys_page));
        }
        println!();
    }
    let stay = after.keys().len();
    if !moved.skipped.is_empty() && stay > 0 {
        println!(
            "  To move the rest, run {} again.\n",
            strong("hushkey scan")
        );
    } else if moved.unfinished.is_empty() {
        if stay > 0 {
            println!(
                "  {} {}. {} says where, and why.\n",
                careful("Still in plain text:"),
                count(stay, "key", "keys"),
                strong("hushkey scan")
            );
        }
        println!(
            "  From now on, put hushkey run in front of your agent and of anything else that\n  \
             needs a key, such as:  {}\n",
            strong("hushkey run claude")
        );
    }
}

pub fn undo_command(safe: &mut dyn Safe) -> Result<i32, Fail> {
    if let Some(change) = safe.last_change()? {
        println!("\n  Keys go back to:");
        for file in &change.files {
            println!("  {}", key(&file.source));
        }
    }
    let Some(undone) = undo(safe, print_undone)? else {
        println!("\n  Nothing to undo.\n");
        return Ok(1);
    };
    Ok(i32::from(!undone.is_all()))
}

fn print_undone(undone: &Undone) {
    println!();
    if undone.same > 0 {
        let places = count(undone.same, "place is", "places are");
        println!("  {} {places} exactly as before.", good("Put back."));
    }
    for place in &undone.newer {
        println!("  {} {place}", good("Keys put back, newer changes kept:"));
    }
    for place in &undone.gone {
        println!("  {} {place}", quiet("Not there any more:"));
    }
    for place in &undone.stay {
        println!("  {} {place}", careful("Stays:"));
    }
    for (place, why) in &undone.waiting {
        println!("  {} {place}  {why}", careful("Not put back:"));
    }
    if !undone.waiting.is_empty() {
        println!("  Then run {} again.", strong("hushkey undo"));
    }
    if undone.is_all() && undone.same == 0 && undone.newer.is_empty() {
        println!("  Nothing of that move was left to put back.");
    }
    println!(
        "  {}\n",
        quiet("The keys also stay in the vault. hushkey forget NAME removes one.")
    );
}

/// The lines of both files of the log, newest last.
pub(super) fn log_lines(home: &Path) -> Result<Vec<String>, Fail> {
    let mut lines = Vec::new();
    for file in ["log.old.jsonl", "log.jsonl"] {
        match std::fs::read(home.join(file)) {
            Ok(text) => lines.extend(String::from_utf8_lossy(&text).lines().map(str::to_owned)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("The log could not be read: {error}").into()),
        }
    }
    Ok(lines)
}

/// Who used which key, newest last.
pub fn log(home: &Path) -> Result<(), Fail> {
    const SHOWN: usize = 40;
    let all = log_lines(home)?;
    let lines: Vec<_> = all.iter().filter_map(|line| log_line(line)).collect();
    if all.is_empty() {
        println!("\n  No program has asked for a key yet.\n");
        return Ok(());
    }
    println!();
    if lines.len() < all.len() {
        let broken = count(all.len() - lines.len(), "line", "lines");
        println!(
            "  {}\n",
            careful(format!("{broken} of the log cannot be read."))
        );
    }
    for line in &lines[lines.len().saturating_sub(SHOWN)..] {
        println!("  {line}");
    }
    println!();
    Ok(())
}

/// A line of the log for a person. None if it is not one that Hushkey wrote.
pub(super) fn log_line(line: &str) -> Option<String> {
    let line: serde_json::Value = serde_json::from_str(line).ok()?;
    let word = |name: &str| line[name].as_str();
    let (what, program) = (word("what")?, word("program")?);
    let who = match word("asker") {
        None => program.to_owned(),
        Some(asker) => format!("{asker} > {program}"),
    };
    let at = quiet(local_time(line["at"].as_u64()?)?);
    let (name, host) = (key(word("key")?), word("host")?);
    Some(format!("{at}  {what:<9}  {name}  {host}  {who}"))
}

/// `2026-12-20 03:41`, in this PC's time zone. None if Windows knows no such time.
fn local_time(seconds: u64) -> Option<String> {
    // Windows counts 100 ns steps since 1601.
    let ticks = seconds
        .checked_add(11_644_473_600)?
        .checked_mul(10_000_000)?;
    let file_time = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let (mut world, mut local) = (SYSTEMTIME::default(), SYSTEMTIME::default());
    // SAFETY: plain values in, plain values out.
    let is_known = unsafe {
        FileTimeToSystemTime(&file_time, &mut world) != 0
            && SystemTimeToTzSpecificLocalTime(std::ptr::null(), &world, &mut local) != 0
    };
    let SYSTEMTIME {
        wYear,
        wMonth,
        wDay,
        wHour,
        wMinute,
        ..
    } = local;
    is_known.then(|| format!("{wYear}-{wMonth:02}-{wDay:02} {wHour:02}:{wMinute:02}"))
}
