//! The variables Windows gives to every program of this user.

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HWND, INVALID_HANDLE_VALUE, LPARAM,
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

use super::slots::{Reading, Slot};
use crate::vault::Fail;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Variable {
    pub key: String,
    pub name: String,
    kind: u32,
    terminator: bool,
}

impl Variable {
    pub fn reading(&self, value: &str) -> Reading {
        Reading {
            slots: vec![Slot {
                server: None,
                name: self.name.clone(),
                value: value.to_owned(),
                at: 0..value.len(),
            }],
            servers: vec![],
        }
    }

    pub fn current(&self) -> Result<String, Fail> {
        self.get(&open(&self.key, KEY_READ)?)
    }

    fn get(&self, key: &Key) -> Result<String, Fail> {
        variables(&self.key, key)?
            .into_iter()
            .find(|(var, _)| var == self)
            .map(|(_, value)| value)
            .ok_or_else(|| format!("{} was renamed, removed or changed type.", self.name).into())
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
        if self.get(&key)? != old {
            return Ok(false);
        }
        let mut data = wide(new);
        if !self.terminator {
            data.pop();
        }
        // SAFETY: size is in bytes and the variable name is terminated.
        check(unsafe {
            RegSetValueExW(
                key.0,
                wide(&self.name).as_ptr(),
                0,
                self.kind,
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

pub fn read(key: &str) -> Result<Vec<(Variable, String)>, Fail> {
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

fn variables(key: &str, open: &Key) -> Result<Vec<(Variable, String)>, Fail> {
    let mut found = Vec::new();
    for index in 0.. {
        // The limits Windows sets: 16383 letters for a name, 32767 for a variable.
        let mut name = [0u16; 16384];
        let mut data = vec![0u16; 32768];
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
        check(result)?;
        if kind == REG_SZ || kind == REG_EXPAND_SZ {
            let name = String::from_utf16(&name[..name_size as usize])?;
            if !size.is_multiple_of(2) {
                return Err(format!("Invalid size for {name}.").into());
            }
            let mut value = String::from_utf16(&data[..size as usize / 2])?;
            let terminator = value.ends_with('\0');
            if terminator {
                value.pop();
            }
            if value.contains('\0') {
                return Err(format!("Embedded zero in {name}.").into());
            }
            found.push((
                Variable {
                    key: key.to_owned(),
                    name,
                    kind,
                    terminator,
                },
                value,
            ));
        }
    }
    Ok(found)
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
