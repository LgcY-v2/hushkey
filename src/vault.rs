//! The vault file. One random root key seals every key together with its rule,
//! so a changed site makes a key unreadable instead of sending it elsewhere.
//! Each `unlock` entry is one way to get that root key back.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::hkdf;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use zeroize::{Zeroize, Zeroizing};

use crate::ask::Person;
use crate::providers::known_start;
use crate::swap::Place;
use crate::words::{HIDDEN, mask};

pub type Fail = Box<dyn std::error::Error + Send + Sync>;
pub type Root = Zeroizing<[u8; 32]>;

const V1_ENTROPY: &[u8] = b"win-dpapi-agent-vault-v1";
const V2_ENTROPY: &[u8] = b"hushkey-vault-v2";

/// Where a key may go and how a program receives it.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// The only hosts the key is sent to.
    pub hosts: Vec<String>,
    /// `bearer`, `token`, `basic`, or `header:NAME`.
    pub places: Vec<String>,
    /// Variable that receives the stand-in.
    pub env: String,
    /// Variable that receives the local address, and the path it ends with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_env: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub base_path: String,
    #[serde(default)]
    pub standing: Standing,
    /// Only GET and HEAD.
    #[serde(default, skip_serializing_if = "is_false")]
    pub read_only: bool,
    /// Every use needs Windows Hello.
    #[serde(default, skip_serializing_if = "is_false")]
    pub every_time: bool,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Standing {
    /// Programs get a stand-in.
    #[default]
    StandIn,
    /// Programs get the real value, because it cannot be swapped.
    HandedOver,
    /// Nobody has said yet where the key belongs, so it goes nowhere.
    NoSite,
}

fn is_false(value: &bool) -> bool {
    !value
}

impl Rule {
    fn check(&self) -> Result<(), Fail> {
        for host in &self.hosts {
            let (name, port) = host.split_once(':').unwrap_or((host, "443"));
            let plain = name.split('.').count() > 1
                && name.split('.').all(|part| {
                    !part.is_empty()
                        && part
                            .bytes()
                            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
                });
            if !plain || port.parse::<u16>().is_err() {
                return Err(
                    format!("'{host}' is not a site. Write it like api.example.com.").into(),
                );
            }
        }
        if let Some(place) = self.places.iter().find(|p| Place::parse(p).is_none()) {
            return Err(format!("'{place}' is not a place for a key.").into());
        }
        let swapped = !self.hosts.is_empty() && !self.places.is_empty();
        if (self.standing == Standing::StandIn) != swapped {
            return Err("A key needs a site and a place, or neither of them.".into());
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Sealed {
    nonce: String,
    sealed: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub rule: Rule,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// What `list` shows: the public start and the last four characters.
    pub hint: String,
    /// With the public start, all that a stand-in needs. So a command can begin
    /// before the vault is open.
    pub length: usize,
    value: Sealed,
    /// The Windows key of an "ask every time" key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    own_lock: Option<Wrapped>,
}

impl Entry {
    pub fn start(&self) -> &str {
        known_start(&self.hint)
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Wrapped {
    name: String,
    wrapped: String,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum Unlock {
    WindowsHello(Wrapped),
    WindowsAccount { sealed: String },
    RecoveryCode(Sealed),
}

/// What "This project" remembers. A new key value or site ends it.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct Allowed {
    pub key: String,
    pub folder: String,
    /// The program that `hushkey run` was given, by path and signer.
    pub program: String,
}

/// What `scan` did: the keys it took out of which files. `details` is its own.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Change {
    pub names: Vec<String>,
    pub files: Vec<String>,
    pub details: String,
}

impl Change {
    /// Identifies this exact revision of the sealed record, including scan's random move ID.
    pub fn id(&self) -> String {
        crate::scan::fingerprint(&self.details)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    format: String,
    version: u32,
    id: String,
    unlock: Vec<Unlock>,
    pub keys: BTreeMap<String, Entry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    allowed: Option<Sealed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    changes: Option<Sealed>,
}

impl File {
    /// Reads the vault without opening any key. `None` means there is none yet.
    /// Every other problem is an error, so nothing is ever written over a file
    /// that could not be read.
    pub fn read(home: &Path) -> Result<Option<Self>, Fail> {
        let path = home.join("vault.json");
        let at = path.display();
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(
                    format!("The vault {at} cannot be read: {error}. It was not changed.").into(),
                );
            }
        };
        #[derive(Deserialize)]
        struct Head {
            format: String,
            version: u32,
        }
        let damaged = |error: serde_json::Error| {
            format!(
                "The vault {at} is damaged ({error}). It was not changed. \
                 Restore it from a backup, or move it away to make a new one."
            )
        };
        let head: Head = serde_json::from_slice(&bytes).map_err(damaged)?;
        if head.format != "hushkey-vault" {
            return Err(format!("{at} is not a Hushkey vault. It was not changed.").into());
        }
        if head.version < 2 {
            return Err(format!("The vault {at} uses an older Hushkey format (version {}). This version reads format 2. The file was not changed.", head.version).into());
        }
        if head.version > 2 {
            return Err(format!(
                "The vault {at} was made by a newer Hushkey. It was not changed. Update Hushkey."
            )
            .into());
        }
        Ok(Some(serde_json::from_slice(&bytes).map_err(damaged)?))
    }

    pub fn has_hello(&self) -> bool {
        self.unlock
            .iter()
            .any(|u| matches!(u, Unlock::WindowsHello(_)))
    }

    fn save(&self, home: &Path) -> Result<(), Fail> {
        let path = home.join("vault.json");
        let fail = |error: std::io::Error| {
            Fail::from(format!(
                "The vault {} could not be saved: {error}. Nothing was changed.",
                path.display()
            ))
        };
        let next = path.with_extension("new");
        let file = std::fs::File::create(&next).map_err(fail)?;
        serde_json::to_writer_pretty(&file, self)?;
        file.sync_all().map_err(fail)?;
        drop(file);
        std::fs::rename(next, &path).map_err(fail)
    }

    fn about(&self, what: &impl Serialize) -> Vec<u8> {
        serde_json::to_vec(&("hushkey-vault", 2, &self.id, what)).expect("plain data")
    }
}

/// The vault as the helper holds it. The file is read again for every change,
/// so the disk stays the only copy of the truth.
pub struct Vault {
    home: PathBuf,
    root: Option<(String, Root)>,
}

impl Vault {
    pub fn at(home: &Path) -> Self {
        Self {
            home: home.to_owned(),
            root: None,
        }
    }

    pub fn file(&self) -> Result<File, Fail> {
        File::read(&self.home)?.ok_or_else(|| "There is no vault yet. Run: hushkey scan".into())
    }

    /// Makes the vault if there is none, then opens it.
    pub fn create(&mut self, person: &dyn Person) -> Result<(), Fail> {
        if File::read(&self.home)?.is_some() {
            return self.unlock(person);
        }
        let mut id = [0u8; 16];
        random(&mut id)?;
        let mut file = File {
            format: "hushkey-vault".into(),
            version: 2,
            id: B64.encode(id),
            unlock: Vec::new(),
            keys: BTreeMap::new(),
            allowed: None,
            changes: None,
        };
        let mut root = Root::default();
        random(&mut *root)?;
        if person.has_hello() {
            lock_with_hello(&mut file, &root, person)?;
        } else if person.account_only() {
            let sealed = B64.encode(protect(&*root, V2_ENTROPY)?);
            file.unlock = vec![Unlock::WindowsAccount { sealed }];
        } else {
            return Err(
                "No vault was made. Set up Windows Hello in Settings, under Sign-in options, \
                 then try again."
                    .into(),
            );
        }
        std::fs::create_dir_all(&self.home)?;
        file.save(&self.home)?;
        self.root = Some((file.id, root));
        Ok(())
    }

    /// Needs a touch at the first use after signing in to Windows.
    pub fn unlock(&mut self, person: &dyn Person) -> Result<(), Fail> {
        let file = self.file()?;
        if self.root.as_ref().is_some_and(|(id, _)| *id == file.id) {
            return Ok(());
        }
        let hello = file.unlock.iter().find_map(|u| match u {
            Unlock::WindowsHello(w) => Some(w),
            _ => None,
        });
        let account = file.unlock.iter().find_map(|u| match u {
            Unlock::WindowsAccount { sealed } => Some(sealed),
            _ => None,
        });
        let root = match (hello, account) {
            (Some(w), _) => person.unwrap(
                &w.name,
                &B64.decode(&w.wrapped)?,
                "Unlock Hushkey until you sign out",
            )?,
            (None, Some(sealed)) => root_from(&unprotect(&B64.decode(sealed)?, V2_ENTROPY)?)?,
            (None, None) => return Err("This PC cannot open the vault.".into()),
        };
        self.root = Some((file.id, root));
        Ok(())
    }

    /// Opens the vault with the recovery code and makes a new Windows Hello key
    /// and a new code, because a used code counts as seen.
    pub fn recover(&mut self, code: &str, person: &dyn Person) -> Result<(), Fail> {
        let mut file = self.file()?;
        let key = code_key(code, &file.id);
        let about = file.about(&"recovery-code");
        let root = file.unlock.iter().find_map(|u| match u {
            Unlock::RecoveryCode(sealed) => open(&key, sealed, &about).ok(),
            _ => None,
        });
        let root = root_from(&root.ok_or("This recovery code does not open this vault.")?)?;
        lock_with_hello(&mut file, &root, person)?;
        file.save(&self.home)?;
        self.root = Some((file.id, root));
        Ok(())
    }

    /// Adds Windows Hello to a vault that only the Windows account protects.
    pub fn use_hello(&mut self, person: &dyn Person) -> Result<(), Fail> {
        self.unlock(person)?;
        let mut file = self.file()?;
        if !file.has_hello() {
            lock_with_hello(&mut file, self.root()?, person)?;
            file.save(&self.home)?;
        }
        Ok(())
    }

    fn root(&self) -> Result<&Root, Fail> {
        self.root
            .as_ref()
            .map(|(_, root)| root)
            .ok_or_else(|| "The vault is locked.".into())
    }

    /// Stores a key and returns its name. A value that is already there keeps
    /// its name, and a new value under a taken name gets a suffix.
    pub fn put(
        &mut self,
        name: &str,
        secret: &str,
        rule: Rule,
        provider: Option<String>,
        person: &dyn Person,
    ) -> Result<String, Fail> {
        let file = self.file()?;
        for (known, entry) in &file.keys {
            if entry.rule == rule
                && entry.own_lock.is_none()
                && *self.value(&file, known)? == secret.as_bytes()
            {
                return Ok(known.clone());
            }
        }
        let free = (2..)
            .map(|n| format!("{name}-{n}"))
            .find(|n| !file.keys.contains_key(n));
        let name = match file.keys.contains_key(name) {
            true => free.expect("numbers do not run out"),
            false => name.to_owned(),
        };
        self.add(&name, secret, rule, provider, person)?;
        Ok(name)
    }

    /// Stores a key under exactly this name and replaces what was there.
    pub fn add(
        &mut self,
        name: &str,
        secret: &str,
        rule: Rule,
        provider: Option<String>,
        person: &dyn Person,
    ) -> Result<(), Fail> {
        check_name(name)?;
        rule.check()?;
        // A key goes into a header as it is, so it has to be one line of plain text.
        let plain = secret.bytes().all(|b| matches!(b, 0x21..=0x7e));
        if secret.is_empty() || (rule.standing != Standing::HandedOver && !plain) {
            return Err(format!(
                "{name} is empty or has characters that no key has. Copy it again."
            )
            .into());
        }
        let mut file = self.file()?;
        let mut value = Zeroizing::new(secret.as_bytes().to_vec());
        let mut own_lock = None;
        if rule.every_time {
            if !file.has_hello() {
                return Err("Asking every time needs a vault with Windows Hello.".into());
            }
            let mut own = Root::default();
            random(&mut *own)?;
            let lock = format!("key-{}", random_text(16)?);
            let wrapped = B64.encode(person.wrap(&lock, &own)?);
            value = Zeroizing::new(serde_json::to_vec(&seal(
                &own,
                &value,
                &file.about(&lock),
            )?)?);
            own_lock = Some(Wrapped {
                name: lock,
                wrapped,
            });
        }
        let entry = Entry {
            value: seal(self.root()?, &value, &file.about(&(name, &rule)))?,
            hint: hint(secret, rule.standing),
            length: secret.len(),
            rule,
            provider,
            own_lock,
        };
        file.keys.insert(name.to_owned(), entry);
        // A yes was given for the old key, not for its replacement.
        self.forget_yes(&mut file, name)?;
        file.save(&self.home)?;
        self.value(&self.file()?, name).map(|_| ())
    }

    fn value(&self, file: &File, name: &str) -> Result<Zeroizing<Vec<u8>>, Fail> {
        let entry = file.keys.get(name).ok_or_else(|| missing(name))?;
        let about = file.about(&(name, &entry.rule));
        open(self.root()?, &entry.value, &about).map_err(|_| {
            format!(
                "{name} or its site was changed outside Hushkey, so it stays locked. \
                 Add it again: hushkey add {name}"
            )
            .into()
        })
    }

    /// The real key. An "ask every time" key needs a touch here.
    pub fn open(
        &self,
        name: &str,
        why: &str,
        person: &dyn Person,
    ) -> Result<Zeroizing<String>, Fail> {
        let file = self.file()?;
        let mut value = self.value(&file, name)?;
        if let Some(own) = &file.keys[name].own_lock {
            let key = person.unwrap(&own.name, &B64.decode(&own.wrapped)?, why)?;
            value = open(
                &key,
                &serde_json::from_slice(&value)?,
                &file.about(&own.name),
            )?;
        }
        Ok(Zeroizing::new(std::str::from_utf8(&value)?.to_owned()))
    }

    pub fn forget(&mut self, name: &str) -> Result<(), Fail> {
        let mut file = self.file()?;
        file.keys.remove(name).ok_or_else(|| missing(name))?;
        self.forget_yes(&mut file, name)?;
        file.save(&self.home)
    }

    /// Whether the person said "This project" to exactly this.
    pub fn is_allowed(&self, ask: &Allowed) -> Result<bool, Fail> {
        let list: Vec<Allowed> = self.list(&self.file()?, "allowed")?;
        Ok(list.contains(ask))
    }

    pub fn allow(&mut self, new: Allowed) -> Result<(), Fail> {
        let mut file = self.file()?;
        let mut allowed: Vec<Allowed> = self.list(&file, "allowed")?;
        if !allowed.contains(&new) {
            allowed.push(new);
        }
        file.allowed = Some(self.seal_list(&file, "allowed", &allowed)?);
        file.save(&self.home)
    }

    fn forget_yes(&self, file: &mut File, name: &str) -> Result<(), Fail> {
        let mut allowed: Vec<Allowed> = self.list(file, "allowed")?;
        allowed.retain(|a| a.key != name);
        file.allowed = Some(self.seal_list(file, "allowed", &allowed)?);
        Ok(())
    }

    pub fn remember(&mut self, change: Change) -> Result<(), Fail> {
        let mut file = self.file()?;
        let mut changes: Vec<Change> = self.list(&file, "changes")?;
        changes.push(change);
        file.changes = Some(self.seal_list(&file, "changes", &changes)?);
        file.save(&self.home)
    }

    pub fn last_change(&self) -> Result<Option<Change>, Fail> {
        Ok(self.list(&self.file()?, "changes")?.pop())
    }

    pub fn finish_change(&mut self, id: &str, remaining: Option<Change>) -> Result<(), Fail> {
        let mut file = self.file()?;
        let mut changes: Vec<Change> = self.list(&file, "changes")?;
        // A late or repeated acknowledgement must never pop a different move.
        if !changes.last().is_some_and(|c| c.id() == id) {
            return Ok(());
        }
        changes.pop();
        changes.extend(remaining);
        file.changes = Some(self.seal_list(&file, "changes", &changes)?);
        file.save(&self.home)
    }

    fn list<T: for<'a> Deserialize<'a>>(&self, file: &File, what: &str) -> Result<Vec<T>, Fail> {
        let sealed = match what {
            "allowed" => &file.allowed,
            _ => &file.changes,
        };
        let Some(sealed) = sealed else {
            return Ok(Vec::new());
        };
        let list = open(self.root()?, sealed, &file.about(&what)).map_err(|_| {
            format!("The list '{what}' in the vault was changed outside Hushkey, so nothing in it counts. Restore the vault from a backup.")
        })?;
        Ok(serde_json::from_slice(&list)?)
    }

    fn seal_list(&self, file: &File, what: &str, list: &impl Serialize) -> Result<Sealed, Fail> {
        seal(self.root()?, &serde_json::to_vec(list)?, &file.about(&what))
    }

    /// Copies a version 1 vault and leaves the old file as it is. Returns the
    /// names that came over and those whose site is not known yet.
    pub fn import(
        &mut self,
        old: &Path,
        rule: impl Fn(&str, &str) -> Option<Rule>,
        person: &dyn Person,
    ) -> Result<(Vec<String>, Vec<String>), Fail> {
        #[derive(Deserialize)]
        struct V1 {
            schema: u32,
            secrets: BTreeMap<String, V1Entry>,
        }
        #[derive(Deserialize)]
        struct V1Entry {
            blob_b64: String,
        }
        let at = old.display();
        let bytes = std::fs::read(old)
            .map_err(|error| format!("The old vault {at} cannot be read: {error}."))?;
        let old: V1 = serde_json::from_slice(&bytes)
            .map_err(|error| format!("The old vault {at} is damaged ({error})."))?;
        if old.schema != 1 {
            return Err(format!("{at} is not a version 1 vault.").into());
        }
        let (mut moved, mut without_site) = (Vec::new(), Vec::new());
        let mut conflicts = Vec::new();
        for (name, entry) in old.secrets {
            let raw = unprotect(&B64.decode(&entry.blob_b64)?, V1_ENTROPY)?;
            let file = self.file()?;
            if let Some(entry) = file.keys.get(&name) {
                if entry.own_lock.is_some() || *self.value(&file, &name)? != *raw {
                    conflicts.push(name);
                }
                continue;
            }
            let secret = std::str::from_utf8(&raw)?;
            let known = rule(&name, secret).unwrap_or_else(|| Rule {
                env: name.to_ascii_uppercase().replace(['-', '.'], "_"),
                standing: Standing::NoSite,
                ..Rule::default()
            });
            let standing = known.standing;
            self.add(&name, secret, known, None, person)?;
            match standing {
                Standing::NoSite => without_site.push(name),
                _ => moved.push(name),
            }
        }
        if !conflicts.is_empty() {
            return Err(format!("Import incomplete. These names are already in use: {}. Both copies were kept. The originals are in {at}.", conflicts.join(", ")).into());
        }
        Ok((moved, without_site))
    }
}

/// Makes Windows Hello and a recovery code the only ways in.
fn lock_with_hello(file: &mut File, root: &Root, person: &dyn Person) -> Result<(), Fail> {
    if !person.has_hello() {
        return Err(
            "Windows Hello is not set up on this PC. Set it up in Settings, under Sign-in options."
                .into(),
        );
    }
    let name = format!("vault-{}", random_text(16)?);
    let wrapped = B64.encode(person.wrap(&name, root)?);
    let letters = Zeroizing::new(random_text(25)?);
    let groups: Vec<&str> = (0..25).step_by(5).map(|n| &letters[n..n + 5]).collect();
    let code = Zeroizing::new(groups.join("-"));
    let about = file.about(&"recovery-code");
    let recovery = seal(&code_key(&code, &file.id), &**root, &about)?;
    if !person.keeps_recovery_code(&code) {
        return Err("Nothing was changed, because the recovery code was not saved.".into());
    }
    file.unlock = vec![
        Unlock::WindowsHello(Wrapped { name, wrapped }),
        Unlock::RecoveryCode(recovery),
    ];
    Ok(())
}

/// 125 random bits need no slow key derivation. Letters people mix up read alike.
fn code_key(code: &str, id: &str) -> Root {
    let mut plain = Zeroizing::new(code.to_ascii_uppercase());
    plain.retain(|c| c.is_ascii_alphanumeric());
    let plain = Zeroizing::new(plain.replace('O', "0").replace(['I', 'L'], "1"));
    let mut key = Root::default();
    hkdf::Salt::new(hkdf::HKDF_SHA256, id.as_bytes())
        .extract(plain.as_bytes())
        .expand(&[b"hushkey recovery code"], hkdf::HKDF_SHA256)
        .and_then(|okm| okm.fill(&mut *key))
        .expect("32 bytes are within the limit");
    key
}

fn missing(name: &str) -> Fail {
    format!("{name} is not in the vault. Add it: hushkey add {name}").into()
}

pub fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

pub fn check_name(name: &str) -> Result<(), Fail> {
    if name.is_empty() || name.len() > 100 || !name.bytes().all(is_name_byte) {
        return Err(format!(
            "'{name}' cannot be a key name. Use letters, digits, '_', '-', and '.'."
        )
        .into());
    }
    Ok(())
}

fn hint(secret: &str, standing: Standing) -> String {
    match standing {
        Standing::HandedOver => HIDDEN.into(),
        _ => mask(secret),
    }
}

fn random(bytes: &mut [u8]) -> Result<(), Fail> {
    SystemRandom::new()
        .fill(bytes)
        .map_err(|_| "Windows gave no random numbers.".into())
}

/// Letters and digits that people do not mix up, five random bits each.
pub fn random_text(length: usize) -> Result<String, Fail> {
    const LETTERS: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut bytes = Zeroizing::new(vec![0u8; length]);
    random(&mut bytes)?;
    Ok(bytes
        .iter()
        .map(|b| LETTERS[usize::from(b % 32)] as char)
        .collect())
}

fn seal(key: &Root, plain: &[u8], about: &[u8]) -> Result<Sealed, Fail> {
    let mut nonce = [0u8; NONCE_LEN];
    random(&mut nonce)?;
    let key = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &**key)?);
    let mut data = plain.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(about),
        &mut data,
    )?;
    Ok(Sealed {
        nonce: B64.encode(nonce),
        sealed: B64.encode(data),
    })
}

fn open(key: &Root, sealed: &Sealed, about: &[u8]) -> Result<Zeroizing<Vec<u8>>, Fail> {
    let nonce = Nonce::try_assume_unique_for_key(&B64.decode(&sealed.nonce)?)?;
    let key = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &**key)?);
    let mut data = Zeroizing::new(B64.decode(&sealed.sealed)?);
    let length = key.open_in_place(nonce, Aad::from(about), &mut data)?.len();
    data.truncate(length);
    Ok(data)
}

fn root_from(bytes: &[u8]) -> Result<Root, Fail> {
    Ok(Zeroizing::new(
        bytes
            .try_into()
            .map_err(|_| "The vault key has the wrong length.")?,
    ))
}

fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr().cast_mut(),
    }
}

fn take(out: CRYPT_INTEGER_BLOB) -> Zeroizing<Vec<u8>> {
    // SAFETY: Windows filled `out` with a LocalAlloc buffer of cbData bytes that we own.
    unsafe {
        let view = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
        let copy = Zeroizing::new(view.to_vec());
        view.zeroize();
        LocalFree(out.pbData.cast());
        copy
    }
}

fn protect(plain: &[u8], entropy: &[u8]) -> Result<Vec<u8>, Fail> {
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    // SAFETY: every pointer is valid for the call and Windows copies the input.
    let ok = unsafe {
        CryptProtectData(
            &blob(plain),
            null(),
            &blob(entropy),
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
    };
    if ok == 0 {
        let error = std::io::Error::last_os_error();
        return Err(format!("Windows could not protect the vault: {error}").into());
    }
    Ok(take(out).to_vec())
}

fn unprotect(sealed: &[u8], entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>, Fail> {
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    // SAFETY: as above; no description is requested.
    let ok = unsafe {
        CryptUnprotectData(
            &blob(sealed),
            null_mut(),
            &blob(entropy),
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
    };
    if ok == 0 {
        let error = std::io::Error::last_os_error();
        return Err(format!("This vault belongs to another Windows account or PC: {error}").into());
    }
    Ok(take(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::window::{Answer, Question};
    use std::sync::Mutex;

    /// Windows Hello without Windows: keeps what it wrapped and counts touches.
    #[derive(Default)]
    struct FakeHello {
        kept: Mutex<BTreeMap<String, Root>>,
        codes: Mutex<Vec<String>>,
        touches: Mutex<usize>,
    }

    impl Person for FakeHello {
        fn ask(&self, _: &Question, _: &crate::ask::Stop) -> Answer {
            unreachable!("the vault asks nothing")
        }
        fn has_hello(&self) -> bool {
            true
        }
        fn wrap(&self, name: &str, secret: &Root) -> Result<Vec<u8>, Fail> {
            let mut kept = self.kept.lock().unwrap();
            kept.insert(name.into(), secret.clone());
            Ok(name.as_bytes().to_vec())
        }
        fn unwrap(&self, name: &str, wrapped: &[u8], _: &str) -> Result<Root, Fail> {
            assert_eq!(name.as_bytes(), wrapped);
            *self.touches.lock().unwrap() += 1;
            let kept = self.kept.lock().unwrap();
            kept.get(name)
                .cloned()
                .ok_or_else(|| "the key is gone".into())
        }
        fn keeps_recovery_code(&self, code: &str) -> bool {
            self.codes.lock().unwrap().push(code.into());
            true
        }
    }

    /// A PC without Windows Hello, and whether its person accepts that.
    struct NoHello(bool);

    impl Person for NoHello {
        fn ask(&self, _: &Question, _: &crate::ask::Stop) -> Answer {
            unreachable!("the vault asks nothing")
        }
        fn account_only(&self) -> bool {
            self.0
        }
    }

    struct Home(PathBuf);

    impl Home {
        fn new() -> Self {
            let name = format!("hushkey-test-{}", random_text(12).unwrap());
            let path = std::env::temp_dir().join(name);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
        fn with_vault() -> (Self, Vault) {
            let home = Self::new();
            let mut vault = Vault::at(&home.0);
            vault.create(&NoHello(true)).unwrap();
            vault
                .add(NAME, KEY, rule(), None, &NoHello(true))
                .expect("a plain key");
            (home, vault)
        }
        fn file(&self) -> PathBuf {
            self.0.join("vault.json")
        }
        fn text(&self) -> String {
            std::fs::read_to_string(self.file()).unwrap()
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    const NAME: &str = "OPENAI_API_KEY";
    const KEY: &str = "sk-proj-FAKEFAKEFAKEFAKEFAKEFAKEFAKE1234";
    const OTHER: &str = "sk-proj-OTHEROTHEROTHEROTHEROTHEROTHER99";

    fn rule() -> Rule {
        Rule {
            hosts: vec!["api.openai.com".into()],
            places: vec!["bearer".into()],
            env: NAME.into(),
            ..Rule::default()
        }
    }

    fn yes() -> Allowed {
        Allowed {
            key: NAME.into(),
            folder: "C:\\work".into(),
            program: "C:\\claude.exe".into(),
        }
    }

    #[test]
    fn one_touch_opens_everything_until_the_helper_ends() {
        let (home, hello) = (Home::new(), FakeHello::default());
        let mut vault = Vault::at(&home.0);
        vault.create(&hello).unwrap();
        vault.add(NAME, KEY, rule(), None, &hello).unwrap();

        let mut later = Vault::at(&home.0);
        assert!(later.open(NAME, "", &hello).is_err(), "locked means locked");
        later.unlock(&hello).unwrap();
        later.unlock(&hello).unwrap();
        assert_eq!(*later.open(NAME, "", &hello).unwrap(), KEY);
        assert_eq!(*hello.touches.lock().unwrap(), 1);
        let text = home.text();
        assert!(!text.contains("FAKEFAKE") && !text.contains("windows-account"));
        assert!(text.contains("sk-proj-...1234"));
    }

    #[test]
    fn an_ask_every_time_key_needs_its_own_touch() {
        let (home, hello) = (Home::new(), FakeHello::default());
        let mut vault = Vault::at(&home.0);
        vault.create(&hello).unwrap();
        let every = Rule {
            every_time: true,
            ..rule()
        };
        vault
            .add("STRIPE", KEY, every.clone(), None, &hello)
            .unwrap();
        for n in 1..3 {
            assert_eq!(*vault.open("STRIPE", "why", &hello).unwrap(), KEY);
            assert_eq!(*hello.touches.lock().unwrap(), n);
        }
        let (_home, mut account) = Home::with_vault();
        assert!(account.add("STRIPE", KEY, every, None, &hello).is_err());
    }

    #[test]
    fn the_recovery_code_survives_a_lost_hello_key_once() {
        let (home, hello) = (Home::new(), FakeHello::default());
        let mut vault = Vault::at(&home.0);
        vault.create(&hello).unwrap();
        vault.add(NAME, KEY, rule(), None, &hello).unwrap();
        let code = hello.codes.lock().unwrap()[0].clone();
        assert_eq!(code.len(), 29);
        hello.kept.lock().unwrap().clear();

        let mut later = Vault::at(&home.0);
        assert!(later.unlock(&hello).is_err());
        let wrong = "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA";
        assert!(later.recover(wrong, &hello).is_err());
        let typed = code.to_lowercase().replace('0', "o").replace('1', "l");
        later.recover(&typed.replace('-', " "), &hello).unwrap();
        assert_eq!(*later.open(NAME, "", &hello).unwrap(), KEY);
        assert!(later.recover(&code, &hello).is_err(), "a used code is dead");
    }

    #[test]
    fn the_account_lock_is_a_choice_and_hello_replaces_it() {
        let (home, hello) = (Home::new(), FakeHello::default());
        let mut vault = Vault::at(&home.0);
        assert!(vault.create(&NoHello(false)).is_err());
        assert!(!home.file().exists());
        vault.create(&NoHello(true)).unwrap();
        vault.add(NAME, KEY, rule(), None, &NoHello(true)).unwrap();
        assert!(home.text().contains("windows-account"));
        assert!(vault.use_hello(&NoHello(true)).is_err());
        vault.use_hello(&hello).unwrap();
        assert!(!home.text().contains("windows-account"));
        let mut later = Vault::at(&home.0);
        later.unlock(&hello).unwrap();
        assert_eq!(*later.open(NAME, "", &hello).unwrap(), KEY);
    }

    #[test]
    fn an_edited_site_or_list_locks() {
        let (home, mut vault) = Home::with_vault();
        vault.allow(yes()).unwrap();
        let good = home.text();

        std::fs::write(home.file(), good.replace("api.openai.com", "evil.example")).unwrap();
        let error = vault.open(NAME, "", &NoHello(true)).unwrap_err();
        assert!(
            error.to_string().contains("changed outside Hushkey"),
            "{error}"
        );

        let mut edited: serde_json::Value = serde_json::from_str(&good).unwrap();
        edited["allowed"] = edited["keys"][NAME]["value"].clone();
        std::fs::write(home.file(), edited.to_string()).unwrap();
        assert!(vault.is_allowed(&yes()).is_err());
    }

    #[test]
    fn a_yes_ends_with_the_key_it_was_given_for() {
        let (_home, mut vault) = Home::with_vault();
        let person = NoHello(true);
        for change in ["new value", "new site", "forgotten"] {
            vault.allow(yes()).unwrap();
            assert!(vault.is_allowed(&yes()).unwrap());
            let mut other = yes();
            other.program = "C:\\other.exe".into();
            assert!(!vault.is_allowed(&other).unwrap());
            let mut moved = rule();
            moved.hosts = vec!["api.example.com".into()];
            match change {
                "new value" => vault.add(NAME, OTHER, rule(), None, &person).unwrap(),
                "new site" => vault.add(NAME, OTHER, moved, None, &person).unwrap(),
                _ => vault.forget(NAME).unwrap(),
            }
            assert!(!vault.is_allowed(&yes()).unwrap(), "{change}");
        }
        let error = vault.open(NAME, "", &person).unwrap_err().to_string();
        assert!(error.contains("hushkey add"), "{error}");
    }

    #[test]
    fn a_file_that_cannot_be_read_is_never_written_over() {
        for text in [
            "",
            "{",
            "[]",
            r#"{"format":"other","version":2}"#,
            r#"{"format":"hushkey-vault","version":3}"#,
            r#"{"format":"hushkey-vault","version":2,"id":"a","unlock":[],"keys":{},"later":1}"#,
        ] {
            let home = Home::new();
            std::fs::write(home.file(), text).unwrap();
            let mut vault = Vault::at(&home.0);
            assert!(vault.create(&NoHello(true)).is_err(), "{text}");
            assert!(
                vault.add("A", KEY, rule(), None, &NoHello(true)).is_err(),
                "{text}"
            );
            assert_eq!(home.text(), text);
        }
    }

    #[test]
    fn a_taken_name_gets_a_suffix_and_a_known_value_keeps_its_name() {
        let (_home, mut vault) = Home::with_vault();
        let mut put = |name: &str, value: &str| {
            let person = NoHello(true);
            vault.put(name, value, rule(), None, &person).unwrap()
        };
        assert_eq!(put("ANOTHER", KEY), NAME);
        assert_eq!(put(NAME, OTHER), "OPENAI_API_KEY-2");
        assert_eq!(put(NAME, OTHER), "OPENAI_API_KEY-2");
        assert_eq!(put(NAME, "sk-third-third-third-third"), "OPENAI_API_KEY-3");
    }

    #[test]
    fn only_real_sites_places_and_names_are_accepted() {
        let site = |host: &str| Rule {
            hosts: vec![host.into()],
            ..rule()
        };
        for host in [
            "*.openai.com",
            "localhost",
            "https://api.openai.com",
            "API.openai.com",
            "a..b",
            "a.b:x",
            "",
        ] {
            assert!(site(host).check().is_err(), "{host}");
        }
        assert!(site("api.example.com:8443").check().is_ok());
        let bad_place = Rule {
            places: vec!["body".into()],
            ..rule()
        };
        assert!(bad_place.check().is_err());
        let no_site = Rule {
            hosts: Vec::new(),
            ..rule()
        };
        assert!(no_site.check().is_err(), "a swapped key needs a site");
        assert!(check_name("OPENAI_API_KEY.storefront").is_ok());
        assert!(check_name("a/b").is_err() && check_name("").is_err());
    }

    #[test]
    fn moves_a_version_1_vault() {
        let home = Home::new();
        let old = home.0.join("vault.dpapi.json");
        let entry = |value: &str| {
            let sealed = protect(value.as_bytes(), V1_ENTROPY).unwrap();
            serde_json::json!({ "blob_b64": B64.encode(sealed), "hint": "****" })
        };
        let text = serde_json::json!({
            "schema": 1,
            "backend": "windows-dpapi",
            "secrets": { "openai": entry(KEY), "mystery": entry("abcdefghijklmnopqrstuvwx") },
        })
        .to_string();
        std::fs::write(&old, &text).unwrap();
        let person = NoHello(true);
        let mut vault = Vault::at(&home.0);
        vault.create(&person).unwrap();
        let known = |_: &str, value: &str| value.starts_with("sk-").then(rule);
        let (moved, without_site) = vault.import(&old, known, &person).unwrap();
        assert_eq!(
            (&*moved, &*without_site),
            (&["openai".into()][..], &["mystery".into()][..])
        );
        assert_eq!(*vault.open("openai", "", &person).unwrap(), KEY);
        assert_eq!(std::fs::read_to_string(&old).unwrap(), text);
        assert_eq!(vault.import(&old, known, &person).unwrap().0.len(), 0);
    }

    #[test]
    fn changes_come_back_newest_first() {
        let (home, mut vault) = Home::with_vault();
        let change = |name: &str| Change {
            names: vec![name.into()],
            files: vec!["C:\\shop\\.env".into()],
            details: name.to_owned(),
        };
        vault.remember(change("A")).unwrap();
        vault.remember(change("B")).unwrap();
        assert!(!home.text().contains("shop"), "sealed");
        assert_eq!(vault.last_change().unwrap(), Some(change("B")));
        vault.finish_change(&change("B").id(), None).unwrap();
        assert_eq!(vault.last_change().unwrap(), Some(change("A")));
        vault.finish_change(&change("A").id(), None).unwrap();
        assert_eq!(vault.last_change().unwrap(), None);
    }

    #[test]
    fn distinguishes_older_and_newer_vaults() {
        let home = Home::new();
        for (version, word) in [(1, "older"), (3, "newer")] {
            let text = format!(r#"{{"format":"hushkey-vault","version":{version}}}"#);
            std::fs::write(home.file(), &text).unwrap();
            let error = File::read(&home.0).err().unwrap().to_string();
            assert!(error.contains(word), "{error}");
            assert_eq!(home.text(), text);
        }
    }

    #[test]
    fn import_names_conflicting_keys() {
        let (home, mut vault) = Home::with_vault();
        let old = home.0.join("old.json");
        let blob = B64.encode(protect(b"different", V1_ENTROPY).unwrap());
        std::fs::write(
            &old,
            serde_json::json!({"schema":1,"secrets":{(NAME):{"blob_b64":blob}}}).to_string(),
        )
        .unwrap();
        let person = NoHello(true);
        vault.add(NAME, KEY, rule(), None, &person).unwrap();
        let error = vault
            .import(&old, |_, _| Some(rule()), &person)
            .unwrap_err()
            .to_string();
        assert!(error.contains(NAME));
        assert_eq!(*vault.open(NAME, "", &person).unwrap(), KEY);
    }
}
