//! Puts keys back where a move took them out. The record of a move holds names,
//! places, and fingerprints, never a key.

use super::*;
use crate::swap::{names_in, replace_names};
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
    /// The moved keys and their fingerprints.
    pub(super) keys: BTreeMap<String, String>,
    /// Fingerprints of the whole text.
    pub(super) before: String,
    pub(super) after: String,
    /// Takes the text of `after` back to the text of `before`, byte for byte.
    inverse: Vec<Patch>,
    /// Where the keys stood, for a file that someone changed since then.
    fields: Vec<Field>,
    /// MCP servers that this move put `hushkey run` in front of.
    pub(super) wrapped: Vec<String>,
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

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct Field {
    server: Option<String>,
    name: String,
    key: String,
}

type Keys = BTreeMap<String, Zeroizing<String>>;

impl ChangedFile {
    pub(super) fn prepare(
        place: &Place,
        edits: Vec<Edit>,
        keys: BTreeMap<String, String>,
        wrapped: Vec<String>,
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
        let reading = place.source.reading(&text)?;
        let field = |patch: &Patch| {
            let inside = |s: &&Slot| s.at.start <= patch.at.start && patch.at.end <= s.at.end;
            let slot = reading.slots.iter().find(inside)?;
            Some(Field {
                server: reading.server(slot).map(String::from),
                name: slot.name.clone(),
                key: patch.inserted.strip_prefix(REFERENCE)?.to_owned(),
            })
        };
        let moved = inverse.iter().filter(|patch| patch.literal.is_none());
        let fields = moved.map(field).collect::<Option<_>>();
        let file = Self {
            source: place.source.clone(),
            keys,
            before: fingerprint(&*place.text),
            after: fingerprint(&*text),
            fields: fields.ok_or("a key would stand where nobody reads it")?,
            inverse,
            wrapped,
            stage: vault::random_text(26)?,
        };
        Ok((file, text))
    }

    /// The text of `now` with the keys back in it. Names the keys that cannot go back.
    fn restored(
        &self,
        now: &str,
        keys: &Keys,
        stay: &mut Vec<String>,
    ) -> Result<Zeroizing<String>, Fail> {
        let real = |name: &str| {
            let same =
                |key: &&Zeroizing<String>| self.keys.get(name) == Some(&fingerprint(&***key));
            keys.get(name).filter(same).map(|key| key.to_string())
        };
        let all_there = self.keys.keys().all(|name| real(name).is_some());
        let edits = if all_there && fingerprint(now) == self.after {
            let old = |patch: &Patch| match &patch.literal {
                Some(text) => Some(text.clone()),
                None => real(patch.inserted.strip_prefix(REFERENCE)?),
            };
            let edits = self.inverse.iter().map(|p| Some((p.at.clone(), old(p)?)));
            edits
                .collect::<Option<_>>()
                .ok_or("The record is damaged.")?
        } else {
            self.edits_for(now, real, stay)?
        };
        let text = Zeroizing::new(apply(now, edits)?);
        self.source.reading(&text)?;
        Ok(text)
    }

    /// The edits for a file that looks different by now. A key goes back to the
    /// same variable of the same server, wherever that stands.
    fn edits_for(
        &self,
        now: &str,
        real: impl Fn(&str) -> Option<String>,
        stay: &mut Vec<String>,
    ) -> Result<Vec<Edit>, Fail> {
        let reading = self.source.reading(now)?;
        let mut expected: BTreeMap<&Field, usize> = BTreeMap::new();
        for field in &self.fields {
            *expected.entry(field).or_default() += 1;
        }
        let mut edits: Vec<Edit> = Vec::new();
        let mut done = BTreeSet::new();
        for (field, count) in expected {
            let name = &field.key;
            let slots = reading.slots.iter().filter(|slot| {
                slot.name == field.name && reading.server(slot) == field.server.as_deref()
            });
            let found: Vec<_> = slots.flat_map(|slot| references(slot, name)).collect();
            // One of them is the person's own, and nothing says which.
            if found.len() > count {
                return Err(format!("{REFERENCE}{name} stands in it more than once").into());
            }
            match real(name) {
                _ if found.is_empty() => continue,
                Some(key) => edits.extend(found.into_iter().map(|at| (at, key.clone()))),
                None => stay.push(format!(
                    "{REFERENCE}{name}, because the key was deleted or replaced"
                )),
            }
            done.insert(name.as_str());
        }
        for name in names_in(now) {
            if self.keys.contains_key(name) && done.insert(name) {
                stay.push(format!("{REFERENCE}{name}, because someone moved it"));
            }
        }
        // A server that still reads from the vault needs `hushkey run`.
        for (number, server) in reading.servers.iter().enumerate() {
            let command = server.command.as_ref().filter(|c| c.is_wrapped());
            let (true, Some(command)) = (self.wrapped.contains(&server.name), command) else {
                continue;
            };
            let mut slots = reading.slots.iter().filter(|s| s.server == Some(number));
            let reads_on = slots.any(|slot| {
                let names = names_in(&slot.value);
                let back = edits
                    .iter()
                    .filter(|(at, _)| slot.at.start <= at.start && at.end <= slot.at.end);
                names.len() > back.count()
            });
            if !reads_on {
                let changed = || format!("the start of {} was changed", server.name);
                edits.extend(command.unwrap().ok_or_else(changed)?);
            }
        }
        Ok(edits)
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

/// Where `hushkey:name` stands in a file, inside this value.
fn references(slot: &Slot, name: &str) -> Vec<Range<usize>> {
    let mut found = Vec::new();
    replace_names(&slot.value, |at| {
        if slot.value[at.clone()] == *name {
            let start = slot.at.start + at.start - REFERENCE.len();
            found.push(start..slot.at.start + at.end);
        }
        None
    });
    found
}

#[derive(Default)]
pub struct Undone {
    /// Files that are exactly as before.
    pub same: usize,
    /// Files with the keys back in and everything else as it was found.
    pub newer: Vec<String>,
    /// References that this undo leaves in a file for good, and why.
    pub stay: Vec<String>,
    /// Files that wait for the next undo, and why.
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
        if let Err(why) = put_back(index, &mut change, &keys, safe, &mut out) {
            let file = change.files[index].clone();
            out.waiting.push((file.source.to_string(), why.to_string()));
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

fn put_back(
    index: usize,
    change: &mut Change,
    keys: &Keys,
    safe: &mut dyn Safe,
    out: &mut Undone,
) -> Result<(), Fail> {
    let file = &change.files[index];
    replace::resume(file)?;
    let Some(now) = file.source.current()? else {
        return Ok(());
    };
    let found = fingerprint(&*now);
    if found == file.before {
        out.same += 1;
        return Ok(());
    }
    let mut stay = Vec::new();
    let text = file.restored(&now, keys, &mut stay)?;
    let (label, target) = (file.source.to_string(), fingerprint(&*text));
    let is_same = target == file.before;
    if target != found {
        // If the terminal closes after the write, the next undo has to know this
        // text as restored. So the vault hears of it first.
        if !is_same {
            let mut sealed = change.clone();
            sealed.files[index].before = target;
            sealed.files[index].after = found;
            safe.finish(change, &sealed)?;
            *change = sealed;
        }
        let file = &change.files[index];
        if !write(&file.source, &file.stage, &now, &text, || Ok(()))? {
            return Err("it changed just now".into());
        }
        match is_same {
            true => out.same += 1,
            false => out.newer.push(label.clone()),
        }
    }
    let stay = stay.into_iter().map(|line| format!("{label}  {line}"));
    out.stay.extend(stay);
    Ok(())
}
