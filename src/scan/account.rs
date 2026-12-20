//! The variables Windows gives to every program of this user, and replacing a
//! file in one step.

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HWND, LPARAM};
use windows_sys::Win32::Storage::FileSystem::{REPLACEFILE_IGNORE_MERGE_ERRORS, ReplaceFileW};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_EXPAND_SZ, REG_SZ, RegCloseKey,
    RegEnumValueW, RegOpenKeyExW, RegSetValueExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetShellWindow, GetWindowThreadProcessId, SMTO_ABORTIFHUNG, SendMessageTimeoutW,
    WM_SETTINGCHANGE,
};
use windows_sys::core::BOOL;

use super::slots::{Reading, Slot};
use crate::vault::Fail;

struct Variable {
    name: String,
    value: String,
    kind: u32,
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: opened by `open` and closed once.
        unsafe { RegCloseKey(self.0) };
    }
}

/// One slot per variable. The text is every value, each ended by a zero, so
/// the same edits work here as in a file.
pub fn read(key: &str) -> Result<(String, Reading), Fail> {
    let mut text = String::new();
    let mut reading = Reading::default();
    for variable in variables(key)? {
        let at = text.len()..text.len() + variable.value.len();
        text.push_str(&variable.value);
        text.push('\0');
        reading.slots.push(Slot {
            server: None,
            name: variable.name,
            value: variable.value,
            at,
        });
    }
    Ok((text, reading))
}

/// Writes the values that differ. False when the variables changed meanwhile.
pub fn write(key: &str, old: &str, new: &str) -> Result<bool, Fail> {
    let before = variables(key)?;
    let same: String = before
        .iter()
        .flat_map(|v| [v.value.as_str(), "\0"])
        .collect();
    if same != old {
        return Ok(false);
    }
    let open = open(key, KEY_SET_VALUE)?;
    for (variable, value) in before.iter().zip(new.split('\0')) {
        if variable.value != value {
            let data = wide(value);
            // SAFETY: the name is ended by a zero and the size counts its own.
            check(unsafe {
                RegSetValueExW(
                    open.0,
                    wide(&variable.name).as_ptr(),
                    0,
                    variable.kind,
                    data.as_ptr().cast(),
                    (data.len() * 2) as u32,
                )
            })?;
        }
    }
    tell_explorer();
    Ok(true)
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

fn variables(key: &str) -> Result<Vec<Variable>, Fail> {
    let open = open(key, KEY_READ)?;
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
            let text = String::from_utf16_lossy(&data[..size as usize / 2]);
            found.push(Variable {
                name: String::from_utf16_lossy(&name[..name_size as usize]),
                value: text.trim_end_matches('\0').to_owned(),
                kind,
            });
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

/// Swaps in the new file and keeps the old one's permissions and attributes.
pub fn replace_file(path: &Path, next: &Path) -> io::Result<()> {
    // SAFETY: both paths are ended by a zero. No backup is asked for.
    let done = unsafe {
        ReplaceFileW(
            wide(path).as_ptr(),
            wide(next).as_ptr(),
            null(),
            REPLACEFILE_IGNORE_MERGE_ERRORS,
            null(),
            null(),
        )
    };
    if done == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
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
