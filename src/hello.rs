//! Windows Hello owns each private key. The vault supplies a unique, stable name
//! for its root and a different name for each key that needs a fresh approval.

use crate::vault::Fail;
use aws_lc_rs::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::io::{self, Write};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::{
    Win32::{
        Foundation::{
            CloseHandle, LocalFree, NTE_BAD_KEYSET, NTE_NO_KEY, NTE_NOT_FOUND, NTE_SILENT_CONTEXT,
            NTE_USER_CANCELLED,
        },
        Networking::WindowsWebServices::WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable,
        Security::{
            Authorization::ConvertSidToStringSidW, Cryptography::*, GetTokenInformation,
            TOKEN_QUERY, TOKEN_USER, TokenUser,
        },
        System::{
            Console::GetConsoleWindow,
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
    },
    core::{PCWSTR, w},
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Fail>;
type Secret = Zeroizing<[u8; 32]>;
const BITS: u32 = 2048;
const BYTES: usize = (BITS / 8) as usize;
// Passport-specific. A readback of 1 alone does not establish user presence.
const CACHE: PCWSTR = w!("NgcCacheType");
const MANDATORY: u32 = 1;
const UNAVAILABLE: &str =
    "Windows Hello is not available. Check your Windows sign-in options and try again.";
const UNSAFE_PROVIDER: &str = "Windows Hello is not available. Windows opened a key without asking. Lock Hushkey and check your sign-in settings.";
static DISQUALIFIED: AtomicBool = AtomicBool::new(false);

/// A setup hint only. The key must still qualify on creation and on every use.
pub fn ready() -> bool {
    let mut available = 0;
    (unsafe { WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(&mut available) }) == 0
        && available != 0
        && Handle::passport().is_ok()
}

const INVALID: &str = "The protected value is invalid. Check that you opened the right vault.";
const POLICY: [(PCWSTR, u32); 4] = [
    (NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_ALLOW_DECRYPT_FLAG),
    (NCRYPT_LENGTH_PROPERTY, BITS),
    (NCRYPT_EXPORT_POLICY_PROPERTY, 0),
    (CACHE, MANDATORY),
];

fn failure(step: &str, code: i32) -> Fail {
    if code == NTE_USER_CANCELLED {
        return "Windows Hello was canceled. Try again when you are ready.".into();
    }
    format!("{UNAVAILABLE} Windows could not {step} (0x{code:08X}).").into()
}

/// Windows has no such key any more. It deletes them all when a PIN is reset.
#[derive(Debug)]
pub struct Gone;

impl std::fmt::Display for Gone {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(
            "The Windows Hello key for this is gone, for example because the PIN was reset.",
        )
    }
}

impl std::error::Error for Gone {}

fn status(step: &str, code: i32) -> Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(failure(step, code))
    }
}

fn verify_policy(mut get: impl FnMut(PCWSTR) -> Result<[u8; 4]>) -> Result<()> {
    for (property, expected) in POLICY {
        if u32::from_ne_bytes(get(property)?) != expected {
            return Err(UNAVAILABLE.into());
        }
    }
    Ok(())
}

fn current_user() -> Result<String> {
    let mut token = null_mut();
    let mut storage = [0usize; 64];
    let mut size = 0;
    let mut text = null_mut();
    // TOKEN_USER and its SID share this aligned buffer. The converted string
    // belongs to LocalAlloc and outlives the token.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(UNAVAILABLE.into());
        }
        let ok = GetTokenInformation(
            token,
            TokenUser,
            storage.as_mut_ptr().cast(),
            size_of_val(&storage) as u32,
            &mut size,
        );
        CloseHandle(token);
        if ok == 0 {
            return Err(UNAVAILABLE.into());
        }
        let user = &*storage.as_ptr().cast::<TOKEN_USER>();
        if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 {
            return Err(UNAVAILABLE.into());
        }
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        let result = String::from_utf16(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        result.map_err(|_| UNAVAILABLE.into())
    }
}

fn key_name(name: &str) -> Result<Vec<u16>> {
    if name.is_empty() {
        return Err("Choose a unique name for this Windows Hello key.".into());
    }
    // Keep labels and provider separators out of the Windows key namespace.
    let id = URL_SAFE_NO_PAD.encode(digest(&SHA256, name.as_bytes()));
    Ok(format!("{}//Hushkey/v1/{id}\0", current_user()?)
        .encode_utf16()
        .collect())
}

struct Handle(usize);

impl Drop for Handle {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                NCryptFreeObject(self.0);
            }
        }
    }
}

impl Handle {
    fn provider(name: PCWSTR) -> Result<Self> {
        let mut h = Self(0);
        status("open the key provider", unsafe {
            NCryptOpenStorageProvider(&mut h.0, name, 0)
        })?;
        Ok(h)
    }

    fn passport() -> Result<Self> {
        if DISQUALIFIED.load(Ordering::Acquire) {
            return Err(UNSAFE_PROVIDER.into());
        }
        let provider = Self::provider(MS_NGC_KEY_STORAGE_PROVIDER)?;
        provider.verify_passport()?;
        Ok(provider)
    }

    fn verify_passport(&self) -> Result<()> {
        const PASSPORT: &str = "Microsoft Passport Key Storage Provider\0";
        let name = self.property::<{ PASSPORT.len() * 2 }>(NCRYPT_NAME_PROPERTY)?;
        if !name
            .into_iter()
            .eq(PASSPORT.encode_utf16().flat_map(u16::to_ne_bytes))
        {
            return Err(UNAVAILABLE.into());
        }
        Ok(())
    }

    fn open(&self, name: &[u16]) -> std::result::Result<Self, i32> {
        let mut key = Self(0);
        // A handle opened silently can never ask, so silence is chosen per call.
        let code = unsafe { NCryptOpenKey(self.0, &mut key.0, name.as_ptr(), 0, 0) };
        if code == 0 { Ok(key) } else { Err(code) }
    }

    fn set(&self, property: PCWSTR, value: &[u8]) -> Result<()> {
        status("set the key policy", unsafe {
            NCryptSetProperty(self.0, property, value.as_ptr(), value.len() as u32, 0)
        })
    }

    fn property<const N: usize>(&self, property: PCWSTR) -> Result<[u8; N]> {
        let mut value = [0; N];
        let mut len = 0;
        status("read the key policy", unsafe {
            NCryptGetProperty(
                self.0,
                property,
                value.as_mut_ptr(),
                N as u32,
                &mut len,
                NCRYPT_SILENT_FLAG,
            )
        })?;
        if len as usize != N {
            return Err(UNAVAILABLE.into());
        }
        Ok(value)
    }

    fn parent(&self, parent: isize) -> Result<()> {
        if parent == 0 {
            return Err(
                "Windows Hello is not available without a window. Open Hushkey and try again."
                    .into(),
            );
        }
        self.set(NCRYPT_WINDOW_HANDLE_PROPERTY, &parent.to_ne_bytes())
    }

    fn validate(&self) -> Result<()> {
        // NCRYPT_PROVIDER_HANDLE_PROPERTY returns a new reference to release.
        let provider = Handle(usize::from_ne_bytes(
            self.property(NCRYPT_PROVIDER_HANDLE_PROPERTY)?,
        ));
        provider.verify_passport()?;
        verify_policy(|property| self.property(property))
    }

    fn create(&self, name: &[u16], parent: isize) -> Result<Self> {
        let mut key = Self(0);
        status("create a separate key", unsafe {
            NCryptCreatePersistedKey(
                self.0,
                &mut key.0,
                BCRYPT_RSA_ALGORITHM,
                name.as_ptr(),
                0,
                0,
            )
        })?;
        key.parent(parent)?;
        key.set(CACHE, &MANDATORY.to_ne_bytes())?;
        key.set(NCRYPT_LENGTH_PROPERTY, &BITS.to_ne_bytes())?;
        key.set(
            NCRYPT_KEY_USAGE_PROPERTY,
            &NCRYPT_ALLOW_DECRYPT_FLAG.to_ne_bytes(),
        )?;
        // Windows asks while it makes the key, too.
        key.reason("Set up Windows Hello for Hushkey")?;
        status("finish creating the key", unsafe {
            NCryptFinalizeKey(key.0, 0)
        })?;
        Ok(key)
    }

    /// The sentence that Windows shows above the PIN.
    fn reason(&self, why: &str) -> Result<()> {
        if why.trim().is_empty() || why.chars().any(char::is_control) || why.len() > 1024 {
            return Err("Give Windows Hello a short, single-line reason and try again.".into());
        }
        let text = why.encode_utf16().chain([0]);
        let text: Vec<u8> = text.flat_map(u16::to_ne_bytes).collect();
        self.set(NCRYPT_USE_CONTEXT_PROPERTY, &text)
    }

    fn delete(mut self, provider: &Handle, name: &[u16]) -> Result<()> {
        if unsafe { NCryptDeleteKey(self.0, 0) } == 0 {
            self.0 = 0; // A successful delete consumes the handle.
            if matches!(provider.open(name), Err(NTE_NO_KEY | NTE_BAD_KEYSET)) {
                return Ok(());
            }
        }
        Err("Windows could not confirm key removal. Keep this profile and check the Hushkey key in Windows before retrying.".into())
    }

    fn public(&self) -> Result<PublicKey> {
        let mut blob = [0; size_of::<BCRYPT_RSAKEY_BLOB>() + BYTES * 2];
        let mut size = 0;
        status("read the public key", unsafe {
            NCryptExportKey(
                self.0,
                0,
                BCRYPT_RSAPUBLIC_BLOB,
                null(),
                blob.as_mut_ptr(),
                blob.len() as u32,
                &mut size,
                NCRYPT_SILENT_FLAG,
            )
        })?;
        let mut key = null_mut();
        status("load the public key", unsafe {
            BCryptImportKeyPair(
                BCRYPT_RSA_ALG_HANDLE,
                null_mut(),
                BCRYPT_RSAPUBLIC_BLOB,
                &mut key,
                blob.as_ptr(),
                size,
                0,
            )
        })?;
        Ok(PublicKey(key))
    }

    fn decrypt(
        &self,
        data: &[u8; BYTES],
        flags: u32,
    ) -> std::result::Result<(Zeroizing<[u8; BYTES]>, u32), i32> {
        let mut out = Zeroizing::new([0; BYTES]);
        let mut len = 0;
        let code = unsafe {
            NCryptDecrypt(
                self.0,
                data.as_ptr(),
                BYTES as u32,
                null(),
                out.as_mut_ptr(),
                BYTES as u32,
                &mut len,
                NCRYPT_PAD_PKCS1_FLAG | flags,
            )
        };
        if code == 0 { Ok((out, len)) } else { Err(code) }
    }

    fn require_prompt(&self, data: &[u8; BYTES], blocked: &AtomicBool) -> Result<()> {
        match self.decrypt(data, NCRYPT_SILENT_FLAG) {
            Err(NTE_SILENT_CONTEXT) => Ok(()),
            Ok(_) => {
                blocked.store(true, Ordering::Release);
                Err(UNSAFE_PROVIDER.into())
            }
            Err(code) => status("verify that a person is required", code),
        }
    }

    fn ask(&self, data: &[u8; BYTES], why: &str, parent: isize) -> Result<Secret> {
        self.parent(parent)?;
        self.reason(why)?;
        self.set(
            NCRYPT_PIN_CACHE_IS_GESTURE_REQUIRED_PROPERTY,
            &NCRYPT_PIN_CACHE_REQUIRE_GESTURE_FLAG.to_ne_bytes(),
        )?;
        let (plain, len) = self
            .decrypt(data, 0)
            .map_err(|code| failure("open the key", code))?;
        let mut secret = Zeroizing::new([0; 32]);
        if len as usize != secret.len() {
            return Err(INVALID.into());
        }
        secret.copy_from_slice(&plain[..32]);
        Ok(secret)
    }
}

pub struct PublicKey(BCRYPT_KEY_HANDLE);

impl Drop for PublicKey {
    fn drop(&mut self) {
        unsafe {
            BCryptDestroyKey(self.0);
        }
    }
}

// Windows Hello refuses OAEP. A padding oracle needs thousands of openings, and each
// one here needs the person's approval.
pub fn wrap(key: &PublicKey, secret: &[u8; 32]) -> Result<Vec<u8>> {
    let mut wrapped = vec![0; BYTES];
    let mut len = 0;
    status("protect the vault key", unsafe {
        BCryptEncrypt(
            key.0,
            secret.as_ptr(),
            secret.len() as u32,
            null(),
            null_mut(),
            0,
            wrapped.as_mut_ptr(),
            BYTES as u32,
            &mut len,
            BCRYPT_PAD_PKCS1,
        )
    })?;
    if len as usize != BYTES {
        return Err(INVALID.into());
    }
    Ok(wrapped)
}

fn reopen(name: &[u16]) -> Result<Handle> {
    let key = Handle::passport()?.open(name).map_err(|code| match code {
        NTE_NO_KEY | NTE_BAD_KEYSET | NTE_NOT_FOUND => Gone.into(),
        code => failure("find the Windows Hello key", code),
    })?;
    key.validate()?;
    Ok(key)
}

fn checked_open<T>(
    mut silent: impl FnMut() -> Result<()>,
    ask: impl FnOnce() -> Result<T>,
    fresh: impl FnOnce() -> Result<()>,
) -> Result<T> {
    silent()?;
    let value = ask()?;
    silent()?;
    fresh()?;
    if DISQUALIFIED.load(Ordering::Acquire) {
        return Err(UNSAFE_PROVIDER.into());
    }
    Ok(value)
}

pub fn unwrap(name: &str, wrapped: &[u8], why: &str, parent: isize) -> Result<Secret> {
    let data = wrapped.try_into().map_err(|_| INVALID)?;
    let name = key_name(name)?;
    let key = reopen(&name)?;
    checked_open(
        || key.require_prompt(data, &DISQUALIFIED),
        || key.ask(data, why, parent),
        || reopen(&name)?.require_prompt(data, &DISQUALIFIED),
    )
}

fn random() -> Result<Secret> {
    let mut bytes = Zeroizing::new([0; 32]);
    SystemRandom::new()
        .fill(bytes.as_mut())
        .map_err(|_| "Windows could not generate a key. Try again.")?;
    Ok(bytes)
}

fn enroll(name: &str, parent: isize, disposable: bool, out: &mut dyn Write) -> Result<PublicKey> {
    let mut report = |line: &str| writeln!(out, "{line}");
    let provider = Handle::passport()?;
    let id = key_name(name)?;
    let key = provider.create(&id, parent)?;
    let result = (|| {
        report("Created a disposable Windows Hello key.")?;
        key.validate()?;
        let opened = reopen(&id)?;
        report("Checked the provider, length, usage, export policy, and cache policy.")?;
        let public = opened.public()?;
        let sample = random()?;
        let wrapped = wrap(&public, &sample)?;
        report("Wrapped a random test value with the public key.")?;
        let data = wrapped.as_slice().try_into().map_err(|_| INVALID)?;
        key.require_prompt(data, &DISQUALIFIED)?;
        opened.require_prompt(data, &DISQUALIFIED)?;
        if disposable {
            report("Windows refused to open it silently.")?;
            report("Confirm the Hushkey test in Windows Hello.")?;
            let actual = unwrap(
                name,
                &wrapped,
                "Hushkey test. Open one disposable key.",
                parent,
            )?;
            if actual != sample {
                return Err(INVALID.into());
            }
            report("Windows returned the original value.")?;
            report("Windows still required approval, including after reopening the key.")?;
        }
        Ok(public)
    })();
    if disposable || result.is_err() {
        key.delete(&provider, &id)?;
        report("Removed the disposable key and confirmed it is gone.")?;
    }
    result
}

pub fn create(name: &str, parent: isize) -> Result<PublicKey> {
    enroll(name, parent, false, &mut io::sink())
}

/// Explicit diagnostic only. Never run this during startup or automated tests.
pub fn check() -> Result<()> {
    let parent = unsafe { GetConsoleWindow() } as isize;
    let id = random()?;
    let name = format!("check-{}", URL_SAFE_NO_PAD.encode(id.as_slice()));
    enroll(&name, parent, true, &mut io::stdout().lock())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    // Windows generates a real RSA pair in memory. No named key or Hello UI.
    fn disposable() -> Result<Handle> {
        let provider = Handle::provider(MS_KEY_STORAGE_PROVIDER)?;
        let mut key = Handle(0);
        status("create a test key", unsafe {
            NCryptCreatePersistedKey(provider.0, &mut key.0, BCRYPT_RSA_ALGORITHM, null(), 0, 0)
        })?;
        key.set(NCRYPT_LENGTH_PROPERTY, &BITS.to_ne_bytes())?;
        key.set(
            NCRYPT_KEY_USAGE_PROPERTY,
            &NCRYPT_ALLOW_DECRYPT_FLAG.to_ne_bytes(),
        )?;
        status("finish a test key", unsafe {
            NCryptFinalizeKey(key.0, NCRYPT_SILENT_FLAG)
        })?;
        Ok(key)
    }

    #[test]
    fn windows_round_trip() -> Result<()> {
        let key = disposable()?;
        let public = key.public()?;
        let sample = random()?;
        let first = wrap(&public, &sample)?;
        let second = wrap(&public, &sample)?;
        assert_ne!(first, second);
        let data = first.as_slice().try_into()?;
        let (plain, len) = key
            .decrypt(data, NCRYPT_SILENT_FLAG)
            .map_err(|code| failure("decrypt the test value", code))?;
        assert_eq!(len, 32);
        assert!(plain[..32] == sample[..]);
        // Another key may fail or return noise, but never the value.
        assert!(
            !matches!(disposable()?.decrypt(data, NCRYPT_SILENT_FLAG), Ok((plain, 32)) if plain[..32] == sample[..])
        );
        Ok(())
    }

    #[test]
    fn software_is_not_passport() -> Result<()> {
        let software = Handle::provider(MS_KEY_STORAGE_PROVIDER)?;
        assert!(software.verify_passport().is_err());
        let key = disposable()?;
        let actual = Handle(usize::from_ne_bytes(
            key.property(NCRYPT_PROVIDER_HANDLE_PROPERTY)?,
        ));
        assert!(actual.verify_passport().is_err());
        assert!(key.validate().is_err());
        Ok(())
    }

    #[test]
    fn silent_unlock_disqualifies_provider() -> Result<()> {
        let key = disposable()?;
        let wrapped = wrap(&key.public()?, &[42; 32])?;
        let blocked = AtomicBool::new(false);
        let error = key
            .require_prompt(wrapped.as_slice().try_into()?, &blocked)
            .unwrap_err();
        assert_eq!(error.to_string(), UNSAFE_PROVIDER);
        assert!(blocked.load(Ordering::Acquire));
        let bad = AtomicBool::new(false);
        assert!(key.require_prompt(&[0; BYTES], &bad).is_err());
        assert!(!bad.load(Ordering::Acquire));
        Ok(())
    }

    #[test]
    fn every_policy_is_required() {
        let observed = [
            (NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_ALLOW_DECRYPT_FLAG),
            (NCRYPT_LENGTH_PROPERTY, 2048u32),
            (NCRYPT_EXPORT_POLICY_PROPERTY, 0u32),
            (CACHE, 1u32),
        ];
        for change in 0..=observed.len() {
            let mut query = 0;
            let result = verify_policy(|property| {
                let (expected, value) = observed[query];
                // Property identifiers are UTF-16 strings, not interned pointers.
                let wide = |p: PCWSTR| unsafe {
                    (0..)
                        .map(|i| *p.add(i))
                        .take_while(|c| *c != 0)
                        .collect::<Vec<_>>()
                };
                assert_eq!(wide(property), wide(expected));
                let altered = query == change;
                query += 1;
                Ok((value ^ u32::from(altered)).to_ne_bytes())
            });
            assert_eq!(result.is_ok(), change == observed.len());
        }
        assert!(verify_policy(|_| Err("property unavailable".into())).is_err());
    }

    #[test]
    fn a_canceled_or_cached_open_releases_nothing() {
        for failure in 0..=4 {
            let steps = RefCell::new(Vec::new());
            let step = |name| -> Result<()> {
                let mut log = steps.borrow_mut();
                log.push(name);
                if log.len() == failure {
                    return Err("denied".into());
                }
                Ok(())
            };
            let result = checked_open(|| step("silent"), || step("ask"), || step("fresh"));
            assert_eq!(result.is_ok(), failure == 0);
            let order = ["silent", "ask", "silent", "fresh"];
            assert_eq!(
                steps.into_inner(),
                order[..if failure == 0 { 4 } else { failure }]
            );
        }
    }

    #[test]
    fn distinct_names_and_invalid_input() -> Result<()> {
        let root = key_name("vault")?;
        assert_eq!(key_name("vault")?, root);
        assert_ne!(key_name("vault\0item")?, root);
        assert_ne!(key_name("item")?, root);
        assert!(key_name("").is_err());
        assert!(unwrap("vault", &[0; BYTES - 1], "test", 0).is_err());
        assert!(unwrap("vault", &[0; BYTES + 1], "test", 0).is_err());
        assert!(Handle(0).parent(0).is_err());
        Ok(())
    }
}
