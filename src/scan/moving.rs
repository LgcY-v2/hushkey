//! Moves keys from files and variables into the vault.

use super::*;

#[derive(Default)]
pub struct Moved {
    pub files: usize,
    /// MCP servers that now start through `hushkey run`.
    pub servers: usize,
    pub names: BTreeMap<String, Kind>,
    /// Everything that the vault took, also for a place that did not change then.
    pub stored: BTreeMap<String, Zeroizing<String>>,
    /// Windows variables. Programs that are open still have the old value.
    pub variables: Vec<String>,
    /// Places that still hold their keys, and why.
    pub skipped: Vec<String>,
    /// Places that only `hushkey undo` can finish, and why.
    pub unfinished: Vec<String>,
}

/// Keys of the vault by the place that still has them, each with its name.
pub type Copies<'a> = BTreeMap<&'a str, BTreeMap<&'a str, &'a str>>;

impl Moved {
    /// Where the moved keys still stand outside of settings, such as in an old chat.
    /// `after` was read after the move, because files can change during it.
    pub fn copies<'a>(&'a self, after: &'a Scan) -> Copies<'a> {
        // One name for each key.
        let names: BTreeMap<&str, &str> = self.stored.iter().map(|(n, s)| (&***s, &**n)).collect();
        let others = after
            .others
            .iter()
            .map(|(label, text)| (label, text, &[][..]));
        let places = after
            .places
            .iter()
            .map(|p| (&p.label, &p.text, &p.found[..]));
        let mut copies = Copies::new();
        for (label, text, found) in others.chain(places) {
            for (secret, name) in &names {
                let escaped = Zeroizing::new(Spelling::Escapes.spell(secret));
                let holds = |secret: &str| whole(text, secret).next().is_some();
                let is_setting = found.iter().any(|found| found.secret.as_str() == *secret);
                if !is_setting && (holds(secret) || holds(&escaped)) {
                    copies.entry(label).or_default().insert(name, secret);
                }
            }
        }
        copies
    }
}

/// A place and what it will look like.
struct Draft<'a> {
    place: &'a Place,
    file: ChangedFile,
    text: Zeroizing<String>,
    names: BTreeMap<String, Kind>,
}

/// Stores the chosen keys, seals the list of places, and then rewrites them.
/// A crash at any point leaves either the key in its file or a list that
/// `undo` can use.
pub fn move_keys(
    scan: &Scan,
    safe: &mut dyn Safe,
    chosen: impl Fn(&Kind) -> bool,
    now: u64,
) -> Result<Moved, Fail> {
    let _guard = safe.pipe().map(exclusive).transpose()?;
    let mut moved = Moved::default();
    let drafts = drafts(scan, safe, chosen, &mut moved)?;
    if drafts.is_empty() {
        return Ok(moved);
    }
    let change = Change {
        id: vault::random_text(26)?,
        at: now,
        files: drafts.iter().map(|draft| draft.file.clone()).collect(),
    };
    safe.remember(&change)?;
    let mut kept = Change {
        files: Vec::new(),
        ..change.clone()
    };
    for draft in drafts {
        let (file, label) = (draft.file, &draft.place.label);
        let check = || safe.verify(file.names.clone());
        let old = &draft.place.text;
        let why = match write(&file.source, &file.stage, old, &draft.text, check) {
            Ok(true) => {
                moved.files += 1;
                moved.servers += file.wrapped.len();
                if let Source::Account(variable) = &file.source {
                    moved.variables.push(variable.name.clone());
                }
                moved.names.extend(draft.names);
                kept.files.push(file);
                continue;
            }
            Err(error) if file.needs_undo() => {
                moved.unfinished.push(format!("{label}  {}", why(&error)));
                kept.files.push(file);
                continue;
            }
            Ok(false) => "it changed just now".to_owned(),
            Err(error) => why(&error),
        };
        moved.skipped.push(format!("{label}  {why}"));
    }
    if kept.files.len() < change.files.len() {
        safe.finish(&change, &kept)?;
    }
    Ok(moved)
}

fn drafts<'a>(
    scan: &'a Scan,
    safe: &mut dyn Safe,
    chosen: impl Fn(&Kind) -> bool,
    moved: &mut Moved,
) -> Result<Vec<Draft<'a>>, Fail> {
    let all = || scan.places.iter().flat_map(|place| &place.found);
    let chosen = |kind: &Kind| !matches!(kind, Kind::Stuck(_)) && chosen(kind);
    let declined: BTreeSet<&str> = all()
        .filter(|found| !chosen(&found.kind))
        .map(|found| found.secret.as_str())
        .collect();
    // The same key under the same rule gets one name.
    let mut all_stored: Vec<(&str, Rule, Stored)> = Vec::new();
    let mut drafts: Vec<Draft> = Vec::new();
    for place in &scan.places {
        let is_backup = place.source.is_backup();
        // A backup does not say whose value it is, so a declined one stays in it.
        let stays = |secret: &str| is_backup && declined.iter().any(|d| secret.contains(d));
        let mut edits = Vec::new();
        let (mut names, mut keys) = (BTreeMap::new(), undo::Keys::new());
        let mut servers = BTreeSet::new();
        for found in &place.found {
            if !chosen(&found.kind) || stays(&found.secret) {
                continue;
            }
            let rule = judge::rule(&found.name, &found.kind);
            let known = all_stored
                .iter()
                .find(|(secret, r, _)| *secret == found.secret.as_str() && *r == rule);
            let Stored { name, generation } = match known {
                Some((_, _, stored)) => stored.clone(),
                None => {
                    let stored = safe.put(NewKey {
                        name: found.name.clone(),
                        value: found.secret.clone(),
                        rule: rule.clone(),
                        provider: found.kind.provider().map(|p| p.name.clone()),
                    })?;
                    let secret = found.secret.clone();
                    moved.stored.insert(stored.name.clone(), secret);
                    all_stored.push((&found.secret, rule, stored.clone()));
                    stored
                }
            };
            edits.push((found.at.clone(), format!("{REFERENCE}{name}")));
            keys.insert(name.clone(), (generation, found.secret.clone()));
            names.insert(name, found.kind.clone());
            servers.extend(found.server);
        }
        if edits.is_empty() {
            continue;
        }
        let mut wrapped = Vec::new();
        for server in servers.iter().map(|n| &place.reading.servers[*n]) {
            if let Some(command) = server.command.as_ref().filter(|c| !c.is_wrapped()) {
                edits.extend(command.wrap());
                wrapped.push(server.path.clone());
            }
        }
        match ChangedFile::prepare(place, edits, &keys, wrapped) {
            Ok((file, text)) => drafts.push(Draft {
                place,
                file,
                text,
                names,
            }),
            Err(error) => moved.skipped.push(format!("{}  {error}", place.label)),
        }
    }
    Ok(drafts)
}
