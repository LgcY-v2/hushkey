//! Record the inverse at the time we know exactly what we changed.
//! The record contains references, never the values they replaced.

use super::*;
use slots::{Edit, apply};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct Patch {
    at: Range<usize>,
    inserted: String,
    /// Only wrapper edits need literal text. A reference gets its key from the vault.
    literal: Option<String>,
}

impl Source {
    fn path(&self) -> PathBuf {
        match self {
            Self::File { path, .. } => path.clone(),
            Self::Account(v) => PathBuf::from(&v.key).join(&v.name),
        }
    }

    fn reading(&self, text: &str) -> Result<Reading, Fail> {
        match self {
            Self::File { format, .. } => read(*format, text),
            Self::Account(v) => Ok(v.reading(text)),
        }
    }

    fn current(&self) -> Result<Zeroizing<String>, Fail> {
        Ok(Zeroizing::new(match self {
            Self::File { path, .. } => std::fs::read_to_string(path)?,
            Self::Account(v) => v.current()?,
        }))
    }
}

impl ChangedFile {
    pub(super) fn prepare(
        place: &Place,
        edits: Vec<Edit>,
        keys: BTreeMap<String, String>,
    ) -> Result<(Self, Zeroizing<String>), Fail> {
        let mut patches = vec![];
        let text = Zeroizing::new(slots::edit(
            &place.text,
            edits,
            |at, original, inserted| {
                let literal = (!inserted.starts_with(REFERENCE)).then(|| original.to_owned());
                patches.push(Patch {
                    at,
                    inserted,
                    literal,
                });
            },
        )?);
        let source = place.source.clone();
        let reading = source.reading(&text)?;
        let context = context(&reading, &patches);
        Ok((
            Self {
                source,
                keys,
                before: fingerprint(&place.text),
                after: fingerprint(&text),
                edits: patches,
                context,
                stage: vault::random_text(26)?,
            },
            text,
        ))
    }

    pub(super) fn needs_undo(&self) -> bool {
        self.source
            .current()
            .is_ok_and(|text| fingerprint(&text) == self.after)
            || replace::pending(&self.source, &self.stage)
    }

    fn restore(
        &self,
        keys: &BTreeMap<String, Zeroizing<String>>,
        out: &mut Undone,
        checkpoint: impl FnOnce(String, String) -> Result<(), Fail>,
    ) -> Result<(), Fail> {
        let path = self.source.path();
        replace::resume(self)?;
        let now = self.source.current()?;
        let hash = fingerprint(&now);
        if hash == self.before {
            out.same += 1;
            return Ok(());
        }
        let newer = hash != self.after;
        if newer {
            let reading = self.source.reading(&now)?;
            if self.context.is_empty() || context(&reading, &self.edits) != self.context {
                return Err("The original fields changed.".into());
            }
        }
        let mut edits = vec![];
        for patch in &self.edits {
            if now.get(patch.at.clone()) != Some(patch.inserted.as_str()) {
                return Err("Field changed.".into());
            }
            let original = match &patch.literal {
                Some(text) => text.clone(),
                None => {
                    let name = patch
                        .inserted
                        .strip_prefix(REFERENCE)
                        .ok_or("Invalid reference.")?;
                    let key = keys
                        .get(name)
                        .filter(|v| self.keys.get(name) == Some(&fingerprint(v)));
                    let Some(key) = key else {
                        out.gone.insert(name.to_owned());
                        return Err("A key was forgotten or changed.".into());
                    };
                    key.to_string()
                }
            };
            edits.push((patch.at.clone(), original));
        }
        let text = Zeroizing::new(apply(&now, edits)?);
        self.source.reading(&text)?;
        if !newer && fingerprint(&text) != self.before {
            return Err("Original bytes did not match.".into());
        }
        // A retry after a lost acknowledgement must also recognize a restored
        // file with unrelated edits. Seal its exact target before writing.
        if newer {
            checkpoint(hash, fingerprint(&text))?;
        }
        if !write(&self.source, &self.stage, &now, &text, || Ok(()))? {
            return Err("Changed during undo.".into());
        }
        if newer {
            out.newer.push(path);
        } else {
            out.same += 1;
        }
        Ok(())
    }
}

/// A different file can contain the same reference at the same offset. Require
/// the original variable, server and whole field. Backups have no fields, so
/// only the exact moved version is eligible for automatic undo.
fn context(reading: &Reading, edits: &[Patch]) -> String {
    let mut fields = Vec::new();
    for patch in edits.iter().filter(|p| p.literal.is_none()) {
        let Some(slot) = reading
            .slots
            .iter()
            .find(|s| s.at.start <= patch.at.start && s.at.end >= patch.at.end)
        else {
            return String::new();
        };
        // An identical assignment inserted above the old one could have
        // taken its exact offset. Only a unique field identifies the edit.
        if reading
            .slots
            .iter()
            .filter(|s| {
                s.server == slot.server
                    && s.name == slot.name
                    && (!s.name.is_empty() || s.value == slot.value)
            })
            .count()
            != 1
        {
            return String::new();
        }
        let server = slot.server.map(|i| &reading.servers[i].name);
        fields.push((server, &slot.name, &slot.value, slot.at.start));
    }
    let servers: Vec<_> = reading
        .servers
        .iter()
        .map(|s| (&s.name, s.command.as_ref().map(|c| &c.text)))
        .collect();
    fingerprint(&format!("{servers:?}{fields:?}"))
}

#[derive(Default)]
pub struct Undone {
    pub same: usize,
    pub newer: Vec<PathBuf>,
    pub missing: Vec<PathBuf>,
    pub gone: BTreeSet<String>,
}

pub fn undo(safe: &mut dyn Safe) -> Result<Option<Undone>, Fail> {
    let _guard = safe.pipe().map(exclusive).transpose()?;
    let Some(change) = safe.last_change()? else {
        return Ok(None);
    };
    let keys = safe.give_back()?.into_iter().collect();
    let mut out = Undone::default();
    let mut journal = change.clone();
    let mut pending = Vec::new();
    for (index, file) in change.files.iter().enumerate() {
        let result = file.restore(&keys, &mut out, |after, before| {
            let mut revised = journal.clone();
            revised.files[index].before = before;
            revised.files[index].after = after;
            safe.finish(&journal, &revised)?;
            journal = revised;
            Ok(())
        });
        if result.is_err() {
            out.missing.push(file.source.path());
            pending.push(journal.files[index].clone());
        }
    }
    if pending.len() != journal.files.len() {
        let remaining = Change {
            files: pending,
            ..journal.clone()
        };
        safe.finish(&journal, &remaining)?;
    }
    Ok(Some(out))
}
