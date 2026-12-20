//! Puts keys back where a move took them out. The record of a move holds names,
//! places, and fingerprints, never a key.

use super::*;
use crate::swap::replace_names;
use slots::{Edit, apply};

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
    /// The keys that went from here into the vault.
    pub(super) names: BTreeSet<String>,
    /// Fingerprints of the whole text.
    pub(super) before: String,
    pub(super) after: String,
    /// Takes the text of `after` back to the text of `before`, byte for byte.
    /// Empty once an undo has begun to write a text that is neither.
    inverse: Vec<Patch>,
    /// MCP servers that this move put `hushkey run` in front of.
    pub(super) wrapped: Vec<Vec<String>>,
    /// The folder beside the file that holds both versions during a write.
    pub(super) stage: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct Patch {
    at: Range<usize>,
    inserted: String,
    /// What stood there. Nothing for a key, because the vault has it.
    literal: Option<String>,
}

type Keys = BTreeMap<String, Zeroizing<String>>;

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
        let file = Self {
            source: place.source.clone(),
            names,
            before: fingerprint(&*place.text),
            after: fingerprint(&*text),
            inverse,
            wrapped,
            stage: vault::random_text(26)?,
        };
        Ok((file, text))
    }

    /// The text of `now` with the keys back in it. `stay` hears what is left.
    ///
    /// A file that is as the move left it gets its old bytes. In any other, each
    /// reference to a key of this move becomes the key, wherever it stands by now.
    fn restored(
        &self,
        now: &str,
        keys: &Keys,
        stay: &mut Vec<String>,
    ) -> Result<Zeroizing<String>, Fail> {
        if !self.inverse.is_empty() && fingerprint(now) == self.after {
            let old = |patch: &Patch| match &patch.literal {
                Some(text) => Some(text.clone()),
                None => {
                    let name = patch.inserted.strip_prefix(REFERENCE)?;
                    Some(keys.get(name)?.to_string())
                }
            };
            let edits = self.inverse.iter().map(|p| Some((p.at.clone(), old(p)?)));
            if let Some(edits) = edits.collect() {
                return Ok(Zeroizing::new(apply(now, edits)?));
            }
        }
        let mut deleted = BTreeSet::new();
        let text = Zeroizing::new(replace_names(now, |at| {
            let name = self.names.get(&now[at])?;
            let key = keys.get(name);
            if key.is_none() {
                deleted.insert(name);
            }
            key.map(|key| key.to_string())
        }));
        let deleted = deleted.into_iter();
        stay.extend(deleted.map(|name| format!("{REFERENCE}{name}, because you deleted the key")));
        self.unwrapped(text, stay)
    }

    /// Takes `hushkey run` away from the servers that need nothing from it now.
    fn unwrapped(
        &self,
        text: Zeroizing<String>,
        stay: &mut Vec<String>,
    ) -> Result<Zeroizing<String>, Fail> {
        // The keys go back also into a file that someone left broken.
        let servers = self.source.reading(&text).unwrap_or_default().servers;
        let mut edits = Vec::new();
        for server in servers.iter().filter(|s| self.wrapped.contains(&s.path)) {
            let command = server.command.as_ref().filter(|c| c.is_wrapped());
            let Some(command) = command.filter(|_| !server.reads_the_vault) else {
                continue;
            };
            match command.unwrap() {
                Some(both) => edits.extend(both),
                None => stay.push(format!(
                    "hushkey run in front of {}, because its start was changed",
                    server.name()
                )),
            }
        }
        let plain = Zeroizing::new(apply(&text, edits)?);
        let is_sound = self.source.reading(&plain).is_ok();
        Ok(if is_sound { plain } else { text })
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
    if let Some(folder) = replace::resume(file)? {
        out.stay.push(format!(
            "{}, because it holds what someone else saved there",
            folder.display()
        ));
    }
    let now = match file.source.current() {
        Ok(Some(now)) => now,
        Ok(None) => {
            out.gone.push(label);
            return Ok(());
        }
        Err(error) if is_no_text(&error) => {
            out.stay
                .push(format!("{label}, because it is not UTF-8 text any more"));
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let was_begun = file.inverse.is_empty();
    let found = fingerprint(&*now);
    let mut stay = Vec::new();
    let text = match found == file.before {
        true => now.clone(),
        false => file.restored(&now, keys, &mut stay)?,
    };
    let target = fingerprint(&*text);
    let is_same = target == file.before && !was_begun;
    if target != found {
        // If the terminal closes after the write, the next undo has to know this
        // text as restored. So the vault hears of it first.
        let mut sealed = change.clone();
        let next = &mut sealed.files[index];
        next.stage = vault::random_text(26)?;
        if !is_same {
            next.inverse.clear();
            next.before = target;
            next.after = found.clone();
        }
        safe.finish(change, &sealed)?;
        *change = sealed;
        let file = &change.files[index];
        if !write(&file.source, &file.stage, &now, &text, || Ok(()))? {
            return Err("it changed just now".into());
        }
    }
    if is_same {
        out.same += 1;
    } else if was_begun || now != text {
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
