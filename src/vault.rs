//! The vault file. Version 2 seals every key together with its rule, so a
//! changed host list makes the key unreadable instead of sending it elsewhere.

use std::collections::BTreeMap;
use std::path::Path;
use std::ptr::{null, null_mut};

use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use zeroize::{Zeroize, Zeroizing};

pub type Fail = Box<dyn std::error::Error + Send + Sync>;

const V1_ENTROPY: &[u8] = b"win-dpapi-agent-vault-v1";
const V2_ENTROPY: &[u8] = b"hushkey-vault-v2";

/// Which hosts a key belongs to and how programs receive it.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct Rule {
    pub hosts: Vec<String>,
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
}

/// What a program gets when it asks for the key.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Standing {
    #[default]
    StandIn,
    HandedOver,
    NoSite,
}

#[derive(Deserialize, Serialize)]
pub struct Entry {
    pub rule: Rule,
    pub hint: String,
    nonce: String,
    sealed: String,
}

/// How the vault key is wrapped. `WindowsHello` joins this list in the product.
#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum Unlock {
    WindowsAccount { sealed: String },
}

#[derive(Deserialize, Serialize)]
pub struct Vault {
    format: String,
    version: u32,
    id: String,
    unlock: Vec<Unlock>,
    pub keys: BTreeMap<String, Entry>,
}

#[derive(Deserialize)]
struct V1 {
    schema: u32,
    secrets: BTreeMap<String, V1Entry>,
}

#[derive(Deserialize)]
struct V1Entry {
    blob_b64: String,
    hint: String,
}

impl Vault {
    pub fn load(path: &Path) -> Result<Self, Fail> {
        let vault: Self = serde_json::from_slice(&std::fs::read(path)?)?;
        if vault.format != "hushkey-vault" || vault.version != 2 {
            return Err("this file is not a version 2 Hushkey vault".into());
        }
        Ok(vault)
    }

    fn save(&self, path: &Path) -> Result<(), Fail> {
        let next = path.with_extension("tmp");
        let file = std::fs::File::create(&next)?;
        serde_json::to_writer_pretty(&file, self)?;
        file.sync_all()?;
        drop(file);
        Ok(std::fs::rename(next, path)?)
    }

    fn vault_key(&self) -> Result<LessSafeKey, Fail> {
        let Some(Unlock::WindowsAccount { sealed }) = self.unlock.first() else {
            return Err("the vault has no way to unlock it".into());
        };
        let raw = unprotect(&B64.decode(sealed)?, V2_ENTROPY)?;
        Ok(LessSafeKey::new(
            UnboundKey::new(&CHACHA20_POLY1305, &raw).map_err(|_| "wrong vault key length")?,
        ))
    }

    fn bound_to(&self, name: &str, rule: &Rule) -> Result<Vec<u8>, Fail> {
        Ok(serde_json::to_vec(&(
            "hushkey-vault",
            2,
            &self.id,
            name,
            rule,
        ))?)
    }

    pub fn open(&self, name: &str) -> Result<Zeroizing<String>, Fail> {
        let entry = self
            .keys
            .get(name)
            .ok_or_else(|| format!("there is no key called '{name}'"))?;
        let mut data = Zeroizing::new(B64.decode(&entry.sealed)?);
        let nonce = Nonce::try_assume_unique_for_key(&B64.decode(&entry.nonce)?)
            .map_err(|_| "damaged nonce")?;
        let aad = Aad::from(self.bound_to(name, &entry.rule)?);
        let plain = self
            .vault_key()?
            .open_in_place(nonce, aad, &mut data)
            .map_err(|_| {
                format!("'{name}' or its rule was changed outside Hushkey, so it stays locked")
            })?;
        Ok(Zeroizing::new(std::str::from_utf8(plain)?.to_owned()))
    }

    fn seal(&mut self, name: &str, rule: Rule, hint: String, plain: &str) -> Result<(), Fail> {
        let mut nonce = [0u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| "no random source")?;
        let aad = Aad::from(self.bound_to(name, &rule)?);
        let mut data = plain.as_bytes().to_vec();
        self.vault_key()?
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), aad, &mut data)
            .map_err(|_| "sealing failed")?;
        let entry = Entry {
            rule,
            hint,
            nonce: B64.encode(nonce),
            sealed: B64.encode(data),
        };
        self.keys.insert(name.to_owned(), entry);
        Ok(())
    }

    /// Copies a version 1 vault. Keys without a rule are named, not guessed.
    pub fn migrate(from: &Path, to: &Path, rules: &Path) -> Result<(usize, Vec<String>), Fail> {
        let old: V1 = serde_json::from_slice(&std::fs::read(from)?)?;
        if old.schema != 1 {
            return Err("only version 1 vaults can be carried over".into());
        }
        let rules: BTreeMap<String, Rule> = serde_json::from_slice(&std::fs::read(rules)?)?;

        let mut random = Zeroizing::new([0u8; 48]);
        SystemRandom::new()
            .fill(&mut *random)
            .map_err(|_| "no random source")?;
        let (vault_key, id) = random.split_at(32);
        let mut vault = Self {
            format: "hushkey-vault".into(),
            version: 2,
            id: B64.encode(id),
            unlock: vec![Unlock::WindowsAccount {
                sealed: B64.encode(protect(vault_key, V2_ENTROPY)?),
            }],
            keys: BTreeMap::new(),
        };

        let mut parked = Vec::new();
        for (name, entry) in old.secrets {
            let Some(rule) = rules.get(&name) else {
                parked.push(name);
                continue;
            };
            let raw = unprotect(&B64.decode(&entry.blob_b64)?, V1_ENTROPY)?;
            vault.seal(&name, rule.clone(), entry.hint, std::str::from_utf8(&raw)?)?;
        }
        vault.save(to)?;

        let written = Self::load(to)?;
        for name in written.keys.keys() {
            written.open(name)?;
        }
        Ok((written.keys.len(), parked))
    }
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
        return Err(std::io::Error::last_os_error().into());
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
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(take(out))
}
