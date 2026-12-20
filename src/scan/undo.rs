//! Puts keys back where a move took them out. The record of a move holds names,
//! places, and fingerprints, never a key.

use super::*;
use crate::swap::{names_in, references, replace_names};
use slots::{Edit, Slot, Spelling, apply};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Change {
    pub(super) id: String,
    /// Seconds since 1970.
    pub at: u64,
    pub files: Vec<ChangedFile>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ChangedFile {
    pub source: Source,
    /// The keys that went from here into the vault, and which version of each.
    pub(super) names: BTreeMap<String, String>,
    /// References to these keys that stood here before the move. They belong to an
    /// earlier move or to the person.
    earlier: BTreeSet<Reference>,
    /// The ones that this move wrote.
    ours: BTreeSet<Reference>,
    /// Fingerprints of the whole text before and after the move.
    pub(super) before: String,
    pub(super) after: String,
    /// Takes the text of `after` back to the text of `before`, byte for byte.
    inverse: Vec<Patch>,
    /// MCP servers that this move put `hushkey run` in front of.
    pub(super) wrapped: Vec<Vec<String>>,
    /// The folder beside the file that holds both versions during a write.
    pub(super) stage: String,
    /// The last write of an undo, sealed before it happens.
    pub(super) begun: Option<Begun>,
    /// Folders of earlier writes in which someone else saved something.
    strange: BTreeSet<PathBuf>,
}

/// One `hushkey:NAME` in a file, told apart from others by the line it stands in.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct Reference {
    key: String,
    field: String,
    /// The fingerprint of the line. In JSON, where a program can write the file anew in
    /// another layout, it is the one of the value.
    line: String,
    /// Which one of those that are the same up to here.
    n: usize,
}

impl Reference {
    fn is_in_line_of(&self, other: &Self) -> bool {
        self.key == other.key && self.field == other.field && self.line == other.line
    }
}

#[derive(PartialEq)]
enum Whose {
    Earlier,
    Ours,
    Unclear,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct Begun {
    /// Fingerprints of the text that undo found and of the one it writes.
    pub from: String,
    pub to: String,
    /// What stays in the file, and why.
    stay: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct Patch {
    at: Range<usize>,
    inserted: String,
    old: Old,
}

/// What stood there.
#[derive(Clone, Debug, Deserialize, Serialize)]
enum Old {
    /// The vault has it, and it was spelled like this.
    Key(Spelling),
    Text(String),
}

/// The name of each key, its version in the vault, and the key.
pub(super) type Keys = BTreeMap<String, (String, Zeroizing<String>)>;

impl Patch {
    /// The name and the spelling of the key that stood there.
    fn key(&self) -> Option<(&str, Spelling)> {
        match self.old {
            Old::Key(spelling) => Some((self.inserted.strip_prefix(REFERENCE)?, spelling)),
            Old::Text(_) => None,
        }
    }
}

impl ChangedFile {
    /// Fails if undo could not give back every byte.
    pub(super) fn prepare(
        place: &Place,
        edits: Vec<Edit>,
        keys: &Keys,
        wrapped: Vec<Vec<String>>,
    ) -> Result<(Self, Zeroizing<String>), Fail> {
        if matches!(&place.source, Source::File { path, .. } if path.to_str().is_none()) {
            return Err("its name is not valid text".into());
        }
        let mut inverse = Vec::new();
        let text = slots::edit(&place.text, edits, |was, at, inserted| {
            let old = match place.found.iter().find(|found| found.at == was) {
                Some(found) => Old::Key(found.spelling),
                None => Old::Text(place.text[was].to_owned()),
            };
            inverse.push(Patch { at, inserted, old });
        })?;
        let text = Zeroizing::new(text);
        let mut file = Self {
            source: place.source.clone(),
            names: keys
                .iter()
                .map(|(name, (version, _))| (name.clone(), version.clone()))
                .collect(),
            earlier: BTreeSet::new(),
            ours: BTreeSet::new(),
            before: fingerprint(&*place.text),
            after: fingerprint(&*text),
            inverse,
            wrapped,
            stage: vault::random_text(26)?,
            begun: None,
            strange: BTreeSet::new(),
        };
        let reading = place.source.reading(&text)?;
        let starts_through_us = |path: &Vec<String>| {
            let server = reading.servers.iter().find(|server| server.path == *path);
            let command = server.and_then(|server| server.command.as_ref());
            command.and_then(slots::Command::unwrap).is_some()
        };
        let is_wrapped = file.wrapped.iter().all(starts_through_us);
        let values = reading.values();
        for ((_, slot), found) in values.iter().zip(file.references(&text, &values)) {
            for (at, reference) in found {
                let at = slot.place(&text, &at);
                let mut patches = file.inverse.iter();
                let is_ours = patches.any(|patch| Some(&patch.at) == at.as_ref());
                let list = if is_ours {
                    &mut file.ours
                } else {
                    &mut file.earlier
                };
                list.insert(reference);
            }
        }
        let written = file.inverse.iter().filter_map(Patch::key).count();
        if !is_wrapped || file.ours.len() != written || file.old_bytes(&text, keys)?.is_none() {
            return Err("it has a spelling that Hushkey could not put back".into());
        }
        Ok((file, text))
    }

    /// The references to the keys of this file in each of its values.
    fn references(
        &self,
        text: &str,
        values: &[(String, Slot)],
    ) -> Vec<Vec<(Range<usize>, Reference)>> {
        let (mut seen, mut lines) = (BTreeMap::new(), BTreeMap::new());
        let mut in_value = |(field, slot): &(String, Slot)| {
            let mut all = references(&slot.value);
            all.retain(|(name, _)| self.names.contains_key(*name));
            let number = |(name, at): (&str, Range<usize>)| {
                let line = match self.source {
                    Source::File {
                        format: Format::Json,
                        ..
                    } => slot.at.clone(),
                    _ => line(text, &slot.place(text, &at).unwrap_or(slot.at.clone())),
                };
                let known = lines.entry((line.start, line.end));
                let line = known.or_insert_with(|| fingerprint(&text[line]));
                let mut reference = Reference {
                    key: name.to_owned(),
                    field: field.clone(),
                    line: line.clone(),
                    n: 0,
                };
                let count = seen.entry(reference.clone()).or_insert(0);
                *count += 1;
                reference.n = *count;
                (at, reference)
            };
            all.into_iter().map(number).collect()
        };
        values.iter().map(&mut in_value).collect()
    }

    /// Who wrote each reference that stands in the file now. `all` are all of them.
    ///
    /// Lines that stand as the move left them come first. What is missing says whose a
    /// changed line is. Its name does not, because two lines can have changed names.
    fn whose<'a>(&'a self, all: &'a [&Reference]) -> impl Fn(&Reference) -> Whose + 'a {
        let count = move |one: &Reference| {
            let is_same = |other: &&Reference| other.is_in_line_of(one);
            let now = all.iter().filter(|other| other.is_in_line_of(one));
            (
                self.earlier.iter().filter(is_same).count(),
                self.ours.iter().filter(is_same).count(),
                now.count(),
            )
        };
        let keys_missing = |known: &'a BTreeSet<Reference>| -> BTreeSet<&'a str> {
            let is_missing = |one: &&Reference| {
                let (before, written, now) = count(one);
                now < before + written
            };
            let missing = known.iter().filter(is_missing);
            missing.map(|one| one.key.as_str()).collect()
        };
        let earlier = keys_missing(&self.earlier);
        let ours = keys_missing(&self.ours);
        let is_more = |key: &str| {
            let known = self.earlier.iter().chain(&self.ours);
            let known = known.filter(|one| one.key == key).count();
            all.iter().filter(|one| one.key == key).count() > known
        };
        move |this| match count(this) {
            (before, written, now) if now == before + written => {
                match self.earlier.contains(this) {
                    true => Whose::Earlier,
                    false => Whose::Ours,
                }
            }
            (before, 0, now) if now < before => Whose::Earlier,
            (0, written, now) if now < written => Whose::Ours,
            // Lines that are the same. With one more or less, nothing says which is which.
            (1.., ..) => Whose::Unclear,
            _ if !earlier.contains(&*this.key) => Whose::Ours,
            (_, 0, _) if !ours.contains(&*this.key) && !is_more(&this.key) => Whose::Earlier,
            _ => Whose::Unclear,
        }
    }

    /// The text of `now` with the keys back in it, and what stays there.
    ///
    /// A file that is as the move left it gets its old bytes. In any other, the
    /// references of this move become keys, wherever they stand by now.
    pub(super) fn restored(
        &self,
        now: &str,
        keys: &Keys,
    ) -> Result<(Zeroizing<String>, Vec<String>), Fail> {
        if fingerprint(now) == self.after
            && let Some(text) = self.old_bytes(now, keys)?
        {
            return Ok((text, Vec::new()));
        }
        let values = |text: &str| Ok::<_, Fail>(self.source.reading(text)?.values());
        let mut text = Zeroizing::new(now.to_owned());
        let mut all = values(now).map_err(|why| format!("{why} Repair it first."))?;
        let (mut deleted, mut unfit) = (BTreeSet::new(), BTreeSet::new());
        let mut unclear = BTreeSet::new();
        let found = self.references(now, &all);
        let found: Vec<Vec<&Reference>> = found
            .iter()
            .map(|value| value.iter().map(|(_, reference)| reference).collect())
            .collect();
        let everywhere = found.concat();
        let whose = self.whose(&everywhere);
        for (index, found) in found.iter().enumerate() {
            let slot = &all[index].1;
            let mut found = found.iter();
            let (mut edits, mut names) = (Vec::new(), Vec::new());
            let wanted = replace_names(&slot.value, |at| {
                let name = &slot.value[at.clone()];
                let (name, version) = self.names.get_key_value(name)?;
                match whose(found.next()?) {
                    Whose::Earlier => return None,
                    Whose::Unclear => {
                        unclear.insert(name);
                        return None;
                    }
                    Whose::Ours => {}
                }
                let Some((now, key)) = keys.get(name) else {
                    deleted.insert(name);
                    return None;
                };
                names.push(name);
                let place = slot.place(&text, &(at.start - REFERENCE.len()..at.end));
                let place = place.filter(|at| {
                    let before = &text[..at.start];
                    self.fits(before, name, key, now == version, slot.spelling)
                })?;
                edits.push((place, slot.spelling.spell(key)));
                Some(match slot.spelling {
                    Spelling::WholeFile => slot.spelling.spell(key),
                    _ => key.to_string(),
                })
            });
            if names.is_empty() {
                continue;
            }
            let is_whole = edits.len() == names.len();
            let next = Zeroizing::new(apply(&text, edits)?);
            match values(&next) {
                Ok(read)
                    if is_whole && read.len() == all.len() && read[index].1.value == wanted =>
                {
                    (text, all) = (next, read);
                }
                _ => unfit.extend(names),
            }
        }
        let mut stay = Vec::new();
        for name in self.names.keys() {
            let in_values = || -> usize { all.iter().map(|(_, s)| count(&s.value, name)).sum() };
            let why = if deleted.contains(name) {
                "because you deleted the key"
            } else if unfit.contains(name) {
                "because Hushkey cannot write this key there safely. Put it there yourself"
            } else if unclear.contains(name) {
                "because Hushkey cannot tell whether it was there before the move"
            } else if count(&text, name) > in_values() {
                "in a comment or a setting that Hushkey does not change"
            } else {
                continue;
            };
            stay.push(format!("{REFERENCE}{name}, {why}"));
        }
        let text = self.unwrapped(now, text, &mut stay)?;
        Ok((text, stay))
    }

    /// Whether a key means the same in an `.env` file when it is written there. The
    /// readers of these files do not agree on some letters, so a key with one of them
    /// goes back only to where it stood. Behind a `\`, any first letter could get
    /// another meaning.
    fn fits(&self, before: &str, name: &str, key: &str, is_same: bool, spelling: Spelling) -> bool {
        let is_env = matches!(
            self.source,
            Source::File {
                format: Format::Env,
                ..
            }
        );
        let is_special = |c: char| "\"'`\\#$".contains(c) || c.is_whitespace() || c.is_control();
        let mut stood = self.inverse.iter().filter_map(Patch::key);
        let mut stood_so = || is_same && stood.any(|old| old == (name, spelling));
        !is_env || !before.ends_with('\\') && (!key.contains(is_special) || stood_so())
    }

    /// The text from before the move. None if it needs a key that is gone or new.
    fn old_bytes(&self, now: &str, keys: &Keys) -> Result<Option<Zeroizing<String>>, Fail> {
        let old = |patch: &Patch| match (&patch.old, patch.key()) {
            (Old::Text(text), _) => Some(text.clone()),
            (_, key) => {
                let (name, spelling) = key?;
                Some(spelling.spell(&keys.get(name)?.1))
            }
        };
        let edits = self.inverse.iter().map(|p| Some((p.at.clone(), old(p)?)));
        let Some(edits) = edits.collect() else {
            return Ok(None);
        };
        let text = Zeroizing::new(apply(now, edits)?);
        Ok((fingerprint(&*text) == self.before).then_some(text))
    }

    /// Takes `hushkey run` away from the servers that need nothing from it now.
    /// `found` is the text before the keys went back.
    fn unwrapped(
        &self,
        found: &str,
        mut text: Zeroizing<String>,
        stay: &mut Vec<String>,
    ) -> Result<Zeroizing<String>, Fail> {
        let servers = |text: &str| Ok::<_, Fail>(self.source.reading(text)?.servers);
        for path in &self.wrapped {
            let servers = servers(&text)?;
            let server = servers.iter().find(|server| server.path == *path);
            let server = server.filter(|server| server.is_wrapped_for_nothing());
            let command = server.and_then(|server| server.command.as_ref());
            if let Some(edits) = command.and_then(slots::Command::unwrap) {
                let plain = Zeroizing::new(apply(&text, edits)?);
                if self.source.reading(&plain).is_ok() {
                    text = plain;
                }
            }
        }
        let before = servers(found)?;
        let servers = servers(&text)?;
        let is_there = |path: &Vec<String>| servers.iter().any(|server| server.path == *path);
        let has_new_name = !self.wrapped.iter().all(is_there);
        for server in servers.iter().filter(|s| s.is_wrapped_for_nothing()) {
            // A copy under another name lost its last reference just now.
            let named_a_key =
                |old: &slots::Server| old.path == server.path && !old.is_wrapped_for_nothing();
            let is_copy = before.iter().any(named_a_key);
            if is_copy || has_new_name || self.wrapped.contains(&server.path) {
                let name = server.name();
                stay.push(format!(
                    "hushkey run in front of {name}. Take it away there if {name} needs no key"
                ));
            }
        }
        Ok(text)
    }

    /// Whether the file may still hold what this move wrote. Not knowing is a yes.
    pub(super) fn needs_undo(&self) -> bool {
        let holds_it = match self.source.current() {
            Ok(Some(text)) => fingerprint(&*text) != self.before,
            Ok(None) => false,
            Err(_) => true,
        };
        holds_it || replace::pending(&self.source, &self.stage)
    }
}

/// The whole line of a reference. The space in front of it can be all that tells it
/// from another one.
fn line(text: &str, at: &Range<usize>) -> Range<usize> {
    let ends = ['\r', '\n'];
    let start = text[..at.start].rfind(ends).map_or(0, |end| end + 1);
    let end = text[at.end..].find(ends).map_or(text.len(), |n| at.end + n);
    start..end
}

fn count(text: &str, name: &str) -> usize {
    let all = names_in(text).into_iter();
    all.filter(|other| *other == name).count()
}

#[derive(Default)]
pub struct Undone {
    /// Places that are exactly as before.
    pub same: usize,
    /// Places with the keys back in and everything else as it was found.
    pub newer: Vec<String>,
    /// Files and variables that are not there any more.
    pub gone: Vec<String>,
    /// What this undo leaves behind for good, and why.
    pub stay: Vec<String>,
    /// Places that wait for the next undo, and why.
    pub waiting: Vec<(String, String)>,
}

impl Undone {
    /// Whether nothing is left to do or to know.
    pub fn is_all(&self) -> bool {
        self.gone.is_empty() && self.stay.is_empty() && self.waiting.is_empty()
    }
}

/// `report` hears the result while the vault still has the record. If the terminal
/// closes before, the next undo says the same again.
pub fn undo(safe: &mut dyn Safe, report: impl FnOnce(&Undone)) -> Result<Option<Undone>, Fail> {
    let _guard = safe.pipe().map(exclusive).transpose()?;
    let Some(mut change) = safe.last_change()? else {
        return Ok(None);
    };
    let keys = safe.give_back()?;
    let mut out = Undone::default();
    let mut waiting = Vec::new();
    for index in 0..change.files.len() {
        if let Err(error) = put_back(index, &mut change, &keys, safe, &mut out) {
            let file = change.files[index].clone();
            out.waiting.push((file.source.to_string(), why(&error)));
            waiting.push(file);
        }
    }
    report(&out);
    if waiting.is_empty() || waiting.len() < change.files.len() {
        let remaining = Change {
            files: waiting,
            ..change.clone()
        };
        safe.finish(&change, &remaining)?;
    }
    Ok(Some(out))
}

/// An error is one that ends by itself or that the person can end, such as a program
/// that has the file open.
fn put_back(
    index: usize,
    change: &mut Change,
    keys: &Keys,
    safe: &mut dyn Safe,
    out: &mut Undone,
) -> Result<(), Fail> {
    let file = &change.files[index];
    let label = file.source.to_string();
    let mut strange = file.strange.clone();
    strange.extend(replace::resume(file)?);
    out.stay.extend(strange.iter().map(|folder| {
        let folder = folder.display();
        format!("{folder}, because it holds what someone else saved there. It can have a key in it")
    }));
    let now = match file.source.current() {
        Ok(Some(now)) => now,
        Ok(None) => {
            // Agents throw their old backups away.
            if !file.source.is_backup() {
                out.gone.push(label);
            }
            return Ok(());
        }
        Err(error) if is_no_text(&error) => {
            out.stay
                .push(format!("{label}, because it is not UTF-8 text any more"));
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let found = fingerprint(&*now);
    let begun = file.begun.as_ref().filter(|begun| begun.to == found);
    let (text, stay) = if let Some(begun) = begun {
        // An undo wrote this and ended before it could say so.
        (now.clone(), begun.stay.clone())
    } else if found == file.before {
        (now.clone(), Vec::new())
    } else {
        file.restored(&now, keys)?
    };
    let target = fingerprint(&*text);
    if target != found {
        // If the terminal closes after the write, the next undo has to know this
        // text as its own. So the vault hears of it first.
        let mut sealed = change.clone();
        let next = &mut sealed.files[index];
        next.stage = vault::random_text(26)?;
        next.strange = strange;
        next.begun = Some(Begun {
            from: found,
            to: target.clone(),
            stay: stay.clone(),
        });
        safe.finish(change, &sealed)?;
        *change = sealed;
        let file = &change.files[index];
        if !write(&file.source, &file.stage, &now, &text, || Ok(()))? {
            return Err("it changed just now".into());
        }
    }
    let file = &change.files[index];
    if target == file.before {
        out.same += 1;
    } else if file.begun.as_ref().is_some_and(|b| b.to == target) {
        out.newer.push(label.clone());
    }
    let stay = stay.into_iter().map(|line| format!("{label}  {line}"));
    out.stay.extend(stay);
    Ok(())
}

fn is_no_text(error: &Fail) -> bool {
    let error = error.downcast_ref::<std::io::Error>();
    error.is_some_and(|error| error.kind() == std::io::ErrorKind::InvalidData)
}
