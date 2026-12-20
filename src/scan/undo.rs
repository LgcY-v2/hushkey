//! Puts keys back where a move took them out. The record of a move holds names,
//! places, and fingerprints, never a key.

use super::*;
use crate::swap::{names_in, replace_names};
use slots::{Edit, Spelling, apply};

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
    /// The keys that went from here into the vault. For each reference to one, from
    /// the first to the last, whether this move wrote it or it stood there before.
    pub(super) names: BTreeMap<String, Vec<bool>>,
    /// Fingerprints of the whole text before and after the move.
    pub(super) before: String,
    pub(super) after: String,
    /// Takes the text of `after` back to the text of `before`, byte for byte.
    inverse: Vec<Patch>,
    /// MCP servers that this move put `hushkey run` in front of.
    pub(super) wrapped: Vec<Vec<String>>,
    /// The folder beside the file that holds both versions during a write.
    pub(super) stage: String,
    /// The write of an undo, sealed before it happens.
    pub(super) begun: Option<Begun>,
    /// Folders of earlier writes in which someone else saved something.
    strange: BTreeSet<PathBuf>,
}

/// Fingerprints of the text that an undo found and of the one it writes.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct Begun {
    pub from: String,
    pub to: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct Patch {
    at: Range<usize>,
    inserted: String,
    /// What stood there. Nothing for a key, because the vault has it.
    literal: Option<String>,
}

type Keys = BTreeMap<String, Zeroizing<String>>;

/// Where each `hushkey:NAME` stands in a value.
fn references(value: &str) -> Vec<Range<usize>> {
    let mut all = Vec::new();
    replace_names(value, |name| {
        all.push(name.start - REFERENCE.len()..name.end);
        None
    });
    all
}

fn count(text: &str, name: &str) -> usize {
    let all = names_in(text).into_iter();
    all.filter(|other| *other == name).count()
}

impl ChangedFile {
    pub(super) fn prepare(
        place: &Place,
        edits: Vec<Edit>,
        names: BTreeSet<String>,
        wrapped: Vec<Vec<String>>,
    ) -> Result<(Self, Zeroizing<String>), Fail> {
        let mut inverse = Vec::new();
        let text = Zeroizing::new(slots::edit(
            &place.text,
            edits,
            |at, original, inserted| {
                let literal = (!inserted.starts_with(REFERENCE)).then(|| original.to_owned());
                inverse.push(Patch {
                    at,
                    inserted,
                    literal,
                });
            },
        )?);
        place.source.reading(&text)?;
        let mut all: BTreeMap<_, _> = names.into_iter().map(|name| (name, vec![])).collect();
        for slot in place.source.values(&text) {
            for at in references(&slot.value) {
                if let Some(of_it) = all.get_mut(&slot.value[at.start + REFERENCE.len()..at.end]) {
                    let at = slot.place(&text, &at);
                    of_it.push(inverse.iter().any(|patch| patch.at == at));
                }
            }
        }
        let file = Self {
            source: place.source.clone(),
            names: all,
            before: fingerprint(&*place.text),
            after: fingerprint(&*text),
            inverse,
            wrapped,
            stage: vault::random_text(26)?,
            begun: None,
            strange: BTreeSet::new(),
        };
        Ok((file, text))
    }

    /// The text of `now` with the keys back in it. `stay` hears what is left.
    ///
    /// A file that is as the move left it gets its old bytes. In any other, the
    /// references of this move become keys, wherever they stand by now.
    fn restored(
        &self,
        now: &str,
        keys: &Keys,
        stay: &mut Vec<String>,
    ) -> Result<Zeroizing<String>, Fail> {
        if fingerprint(now) == self.after
            && let Some(text) = self.old_bytes(now, keys)?
        {
            return Ok(text);
        }
        let mut text = Zeroizing::new(now.to_owned());
        let mut values = self.source.values(now);
        let total = |name| values.iter().map(|slot| count(&slot.value, name)).sum();
        let total: BTreeMap<_, usize> = self.names.keys().map(|n| (n, total(n))).collect();
        let mut passed: BTreeMap<_, usize> = BTreeMap::new();
        let (mut deleted, mut unfit) = (BTreeSet::new(), BTreeSet::new());
        for index in 0..values.len() {
            let slot = &values[index];
            let (mut edits, mut here) = (Vec::new(), Vec::new());
            let wanted = replace_names(&slot.value, |at| {
                let (name, ours) = self.names.get_key_value(&slot.value[at.clone()])?;
                let passed = passed.entry(name).or_default();
                *passed += 1;
                // With one more or one less, nobody can say which is whose.
                if ours.len() == total[name] && !ours[*passed - 1] {
                    return None;
                }
                let Some(key) = keys.get(name) else {
                    deleted.insert(name);
                    return None;
                };
                let at = at.start - REFERENCE.len()..at.end;
                edits.push((slot.place(&text, &at), slot.spell(key)));
                here.push(name);
                Some(match slot.spelling {
                    Spelling::WholeFile => slot.spell(key),
                    _ => key.to_string(),
                })
            });
            if edits.is_empty() {
                continue;
            }
            let next = Zeroizing::new(apply(&text, edits)?);
            let read = self.source.values(&next);
            // A key that was replaced since then can have a letter that ends the
            // value there.
            if read.len() == values.len() && read[index].value == wanted {
                (text, values) = (next, read);
            } else {
                unfit.extend(here);
            }
        }
        for name in self.names.keys() {
            let why = if deleted.contains(name) {
                "because you deleted the key"
            } else if unfit.contains(name) {
                "because the key has a letter that cannot stand there. Put it there yourself"
            } else if count(&text, name) > values.iter().map(|s| count(&s.value, name)).sum() {
                "in a part of the file that Hushkey does not change"
            } else {
                continue;
            };
            stay.push(format!("{REFERENCE}{name}, {why}"));
        }
        self.unwrapped(text, stay)
    }

    /// The text from before the move. None if it needs a key that is gone or new.
    fn old_bytes(&self, now: &str, keys: &Keys) -> Result<Option<Zeroizing<String>>, Fail> {
        let values = self.source.values(now);
        let old = |patch: &Patch| match &patch.literal {
            Some(text) => Some(text.clone()),
            None => {
                let key = keys.get(patch.inserted.strip_prefix(REFERENCE)?)?;
                let slot = values.iter().find(|s| s.at.contains(&patch.at.start))?;
                Some(slot.spell(key))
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
    fn unwrapped(
        &self,
        mut text: Zeroizing<String>,
        stay: &mut Vec<String>,
    ) -> Result<Zeroizing<String>, Fail> {
        // The keys go back also into a file that someone left broken.
        let servers = |text: &str| self.source.reading(text).unwrap_or_default().servers;
        for path in &self.wrapped {
            let servers = servers(&text);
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
        let servers = servers(&text);
        let is_there = |path: &Vec<String>| servers.iter().any(|server| server.path == *path);
        let has_new_name = !self.wrapped.iter().all(is_there);
        for server in servers.iter().filter(|s| s.is_wrapped_for_nothing()) {
            if has_new_name || self.wrapped.contains(&server.path) {
                let name = server.name();
                stay.push(format!(
                    "hushkey run in front of {name}, which needs no key from it now. \
                     Take it away there"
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

pub fn undo(safe: &mut dyn Safe) -> Result<Option<Undone>, Fail> {
    let _guard = safe.pipe().map(exclusive).transpose()?;
    let Some(mut change) = safe.last_change()? else {
        return Ok(None);
    };
    let keys = safe.give_back()?.into_iter().collect();
    let mut out = Undone::default();
    let mut waiting = Vec::new();
    for index in 0..change.files.len() {
        if let Err(error) = put_back(index, &mut change, &keys, safe, &mut out) {
            let file = change.files[index].clone();
            out.waiting.push((file.source.to_string(), why(&error)));
            waiting.push(file);
        }
    }
    if waiting.is_empty() || waiting.len() < change.files.len() {
        let remaining = Change {
            files: waiting,
            ..change.clone()
        };
        safe.finish(&change, &remaining)?;
    }
    Ok(Some(out))
}

/// An error is one that can go away, such as a program that has the file open.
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
    let mut stay = Vec::new();
    let text = match found == file.before {
        true => now.clone(),
        false => file.restored(&now, keys, &mut stay)?,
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
