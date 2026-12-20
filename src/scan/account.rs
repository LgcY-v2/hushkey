//! The variables Windows gives to every program of this user.

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HWND, INVALID_HANDLE_VALUE, LPARAM,
};
use windows_sys::Win32::Storage::FileSystem::{CommitTransaction, CreateTransaction};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_EXPAND_SZ, REG_SZ, RegCloseKey,
    RegEnumValueW, RegOpenKeyExW, RegOpenKeyTransactedW, RegSetValueExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetShellWindow, GetWindowThreadProcessId, SMTO_ABORTIFHUNG, SendMessageTimeoutW,
    WM_SETTINGCHANGE,
};
use windows_sys::core::BOOL;

use super::slots::{Reading, Slot, Spelling};
use crate::vault::Fail;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Variable {
    pub key: String,
    pub name: String,
    kind: u32,
    /// How many zeros end it. Windows writes one, and some installers none or two.
    zeros: usize,
}

/// The variables that are text, and the names of those that are broken.
type Variables = (Vec<(Variable, String)>, Vec<String>);

impl Variable {
    pub fn reading(&self, value: &str) -> Reading {
        Reading {
            slots: vec![Slot {
                server: None,
                name: self.name.clone(),
                value: value.to_owned(),
                at: 0..value.len(),
                spelling: Spelling::Plain,
            }],
            ..Reading::default()
        }
    }

    /// The value now. None if the variable was deleted.
    pub fn current(&self) -> Result<Option<String>, Fail> {
        let now = self.get(&open(&self.key, KEY_READ)?)?;
        Ok(now.map(|(_, value)| value))
    }

    fn get(&self, key: &Key) -> Result<Option<(Self, String)>, Fail> {
        // Windows takes `Path` and `PATH` for one name.
        let is_this = |name: &str| name.to_lowercase() == self.name.to_lowercase();
        let (all, broken) = variables(&self.key, key)?;
        if broken.iter().any(|name| is_this(name)) {
            return Err(io::Error::from(io::ErrorKind::InvalidData).into());
        }
        let mut all = all.into_iter();
        Ok(all.find(|(variable, _)| is_this(&variable.name)))
    }

    /// The comparison and update share a registry transaction. A competing write
    /// either goes first or causes a conflict, even if it happens during the read.
    pub fn write(
        &self,
        old: &str,
        new: &str,
        verify: impl FnOnce() -> Result<(), Fail>,
    ) -> Result<bool, Fail> {
        // SAFETY: all optional arguments are null. The handle is owned here.
        let transaction = unsafe { CreateTransaction(null_mut(), null_mut(), 0, 0, 0, 0, null()) };
        if transaction == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: the unique transaction handle is valid until drop, which also
        // rolls back on early return.
        let transaction = unsafe { OwnedHandle::from_raw_handle(transaction) };
        let mut handle = null_mut();
        // SAFETY: both handles and the terminated path outlive the call.
        check(unsafe {
            RegOpenKeyTransactedW(
                HKEY_CURRENT_USER,
                wide(&self.key).as_ptr(),
                0,
                KEY_READ | KEY_SET_VALUE,
                &mut handle,
                transaction.as_raw_handle(),
                null(),
            )
        })?;
        let key = Key(handle);
        let Some((now, _)) = self.get(&key)?.filter(|(_, value)| value == old) else {
            return Ok(false);
        };
        let zeros = std::iter::repeat_n(0, now.zeros);
        let data: Vec<u16> = new.encode_utf16().chain(zeros).collect();
        // SAFETY: size is in bytes and the variable name is terminated.
        check(unsafe {
            RegSetValueExW(
                key.0,
                wide(&self.name).as_ptr(),
                0,
                now.kind,
                data.as_ptr().cast(),
                (data.len() * 2) as u32,
            )
        })?;
        // Keep the original value until the vault confirms the write.
        verify()?;
        drop(key);
        // SAFETY: this is the transaction used for the read and write above.
        if unsafe { CommitTransaction(transaction.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        if self.key == "Environment" {
            tell_explorer();
        }
        Ok(true)
    }
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: opened by `open` and closed once.
        unsafe { RegCloseKey(self.0) };
    }
}

pub fn read(key: &str) -> Result<Variables, Fail> {
    variables(key, &open(key, KEY_READ)?)
}

/// Explorer gives its variables to the programs it starts. Telling every window
/// would wait for each one that is slow to answer.
fn tell_explorer() {
    unsafe extern "system" fn tell(window: HWND, explorer: LPARAM) -> BOOL {
        let what = wide("Environment");
        let mut process = 0;
        // SAFETY: the text outlives the call, and a window that hangs is skipped.
        unsafe {
            GetWindowThreadProcessId(window, &mut process);
            if process == explorer as u32 {
                SendMessageTimeoutW(
                    window,
                    WM_SETTINGCHANGE,
                    0,
                    what.as_ptr() as isize,
                    SMTO_ABORTIFHUNG,
                    200,
                    null_mut(),
                );
            }
        }
        1
    }
    let mut explorer = 0;
    // SAFETY: `tell` gets a number, which it compares.
    unsafe {
        if GetWindowThreadProcessId(GetShellWindow(), &mut explorer) != 0 {
            EnumWindows(Some(tell), explorer as isize);
        }
    }
}

fn variables(key: &str, open: &Key) -> Result<Variables, Fail> {
    let (mut found, mut broken) = (Vec::new(), Vec::new());
    // Windows allows 16383 letters for a name. A value is rarely longer than this.
    let mut name = [0u16; 16384];
    let mut data = vec![0u16; 32768];
    let mut index = 0;
    loop {
        let (mut name_size, mut size) = (name.len() as u32, (data.len() * 2) as u32);
        let mut kind = 0;
        // SAFETY: every buffer is as large as the size given with it.
        let result = unsafe {
            RegEnumValueW(
                open.0,
                index,
                name.as_mut_ptr(),
                &mut name_size,
                null(),
                &mut kind,
                data.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if result == ERROR_NO_MORE_ITEMS {
            break;
        }
        if result == ERROR_MORE_DATA {
            data.resize(data.len() * 2, 0);
            continue;
        }
        check(result)?;
        index += 1;
        if kind == REG_SZ || kind == REG_EXPAND_SZ {
            let name = String::from_utf16_lossy(&name[..name_size as usize]);
            let data = &data[..size as usize / 2];
            let end = data
                .iter()
                .rposition(|unit| *unit != 0)
                .map_or(0, |n| n + 1);
            match String::from_utf16(&data[..end]) {
                Ok(value) if size.is_multiple_of(2) && !value.contains('\0') => {
                    let variable = Variable {
                        key: key.to_owned(),
                        name,
                        kind,
                        zeros: data.len() - end,
                    };
                    found.push((variable, value));
                }
                _ => broken.push(name),
            }
        }
    }
    Ok((found, broken))
}

fn open(key: &str, access: u32) -> io::Result<Key> {
    let mut open = null_mut();
    // SAFETY: the name is ended by a zero and `open` receives the handle.
    check(unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, wide(key).as_ptr(), 0, access, &mut open) })?;
    Ok(Key(open))
}

fn check(result: u32) -> io::Result<()> {
    if result == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(result as i32))
    }
}

fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use windows_sys::Win32::System::Registry::{RegCreateKeyW, RegDeleteTreeW};

    /// Writes the values as they are, with one zero behind each.
    pub fn create(key: &str, values: &[(&str, &str)]) {
        let mut open = null_mut();
        // SAFETY: the name is ended by a zero and `Key` closes the handle.
        check(unsafe { RegCreateKeyW(HKEY_CURRENT_USER, wide(key).as_ptr(), &mut open) }).unwrap();
        let open = Key(open);
        for (name, value) in values {
            let data = wide(value);
            let size = (data.len() * 2) as u32;
            // SAFETY: as in `write`.
            check(unsafe {
                RegSetValueExW(
                    open.0,
                    wide(name).as_ptr(),
                    0,
                    REG_SZ,
                    data.as_ptr().cast(),
                    size,
                )
            })
            .unwrap();
        }
    }

    pub fn remove(key: &str) {
        assert!(key.starts_with("Software\\HushkeyTest-"));
        // SAFETY: the name is ended by a zero and names a key the test made.
        unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wide(key).as_ptr()) };
    }
}
