//! ReplaceFile keeps attributes and permissions. Its backup is the only
//! reliable way to tell what we displaced, including an editor's last save.

use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::ptr::null;
use std::time::Duration;
use std::{fs, io};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_GENERIC_WRITE, MoveFileW, ReplaceFileW,
};

use super::{ChangedFile, Fail, Source, fingerprint};

fn scratch(path: &Path, id: &str) -> PathBuf {
    path.with_file_name(format!(".hushkey-{id}"))
}

pub(super) fn pending(source: &Source, id: &str) -> bool {
    let Source::File { path, .. } = source else {
        return false;
    };
    let dir = scratch(path, id);
    dir.join("old").exists()
        || dir.join("replaced").exists()
        || (!path.exists() && dir.join("new").exists())
}

pub(super) fn write(
    source: &Source,
    id: &str,
    old: &str,
    new: &str,
    verify: impl FnOnce() -> Result<(), Fail>,
) -> Result<bool, Fail> {
    match source {
        Source::Account(var) => var.write(old, new, verify),
        Source::File { path, .. } => file(path, id, old, new, || {}, verify),
    }
}

fn stage(path: &Path, write: impl FnOnce(&mut fs::File) -> io::Result<()>) -> io::Result<()> {
    let mut output = fs::File::options()
        .write(true)
        .access_mode(FILE_GENERIC_WRITE | DELETE)
        .share_mode(0)
        .create_new(true)
        .open(path)?;
    // A short write, failed sync or closed terminal disposes the partial
    // staging file by handle. Disarm only once every byte is on disk.
    delete_on_close(&output, true)?;
    write(&mut output)?;
    output.sync_all()?;
    delete_on_close(&output, false)?;
    Ok(())
}

fn file(
    path: &Path,
    id: &str,
    old: &str,
    new: &str,
    before_swap: impl FnOnce(),
    verify: impl FnOnce() -> Result<(), Fail>,
) -> Result<bool, Fail> {
    let dir = scratch(path, id);
    if let Err(error) = fs::create_dir(&dir) {
        if error.kind() == io::ErrorKind::AlreadyExists {
            return Ok(false);
        }
        return Err(error.into());
    }
    let next = dir.join("new");
    let backup = dir.join("old");
    let mut created = false;
    let result = (|| {
        stage(&next, |output| output.write_all(new.as_bytes()))?;
        created = true;
        if fs::read(path)? != old.as_bytes() {
            return Ok(false);
        }
        before_swap();
        swap(path, &next, &backup)?;
        if let Err(error) = verify() {
            restore(path, &backup, new.as_bytes())?;
            return Err(error);
        }
        // An editor can finish saving through its old handle even while
        // we check the vault. Compare and dispose under the same handle.
        match discard_if_same(&backup, old.as_bytes()) {
            Ok(true) => Ok(true),
            result => {
                // A writer still holding the displaced file prevents even
                // the comparison. Give that file its name back as well.
                restore(path, &backup, new.as_bytes())?;
                Ok(result?)
            }
        }
    })();
    // A failed Windows replacement can leave the destination missing. Never
    // delete either remaining copy until the original has a name again.
    if !path.try_exists()? && backup.try_exists()? {
        put_if_absent(&backup, path)?;
    }
    if created && path.try_exists()? && next.try_exists()? {
        discard(&next, new.as_bytes())?;
    }
    fs::remove_dir(&dir).ok();
    result
}

fn discard(path: &Path, expected: &[u8]) -> io::Result<()> {
    if !discard_if_same(path, expected)? {
        return Err(io::Error::other(format!(
            "Newer copy kept at {}",
            path.display()
        )));
    }
    Ok(())
}

fn discard_if_same(path: &Path, expected: &[u8]) -> io::Result<bool> {
    use std::io::Read;
    use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ, FILE_SHARE_READ};
    // Deny writes and renames while comparing. Dispose this exact handle.
    let mut file = fs::File::options()
        .access_mode(FILE_GENERIC_READ | DELETE)
        .share_mode(FILE_SHARE_READ)
        .open(path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    if bytes != expected {
        return Ok(false);
    }
    delete_on_close(&file, true)?;
    Ok(true)
}

fn delete_on_close(file: &fs::File, delete: bool) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
    };
    let info = FILE_DISPOSITION_INFO { DeleteFile: delete };
    // SAFETY: the live handle has DELETE access, info has the given type and size.
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&raw const info).cast(),
            size_of_val(&info) as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn restore(path: &Path, backup: &Path, expected: &[u8]) -> io::Result<()> {
    if !path.try_exists()? {
        return put_if_absent(backup, path);
    }
    if fs::read(path)? != expected {
        return Err(io::Error::other(format!(
            "Two saves. Earlier copy kept at {}",
            backup.display()
        )));
    }
    let displaced = backup.with_file_name("replaced");
    // ReplaceFile requires exclusive access to its second argument. An
    // editor may still be writing to the original. Rename without replacing
    // either target. If interrupted here, resume puts "old" back first.
    put_if_absent(path, &displaced)?;
    if let Err(error) = put_if_absent(backup, path) {
        let _ = put_if_absent(&displaced, path);
        return Err(error);
    }
    discard(&displaced, expected)
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

fn put_if_absent(from: &Path, to: &Path) -> io::Result<()> {
    // SAFETY: both paths are terminated. MoveFile refuses an occupied destination.
    if unsafe { MoveFileW(wide(from).as_ptr(), wide(to).as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn swap(path: &Path, next: &Path, backup: &Path) -> io::Result<()> {
    let (path_w, next_w, backup_w) = (wide(path), wide(next), wide(backup));
    for attempt in 0..=20 {
        if backup.try_exists()? {
            return Err(io::Error::other("A displaced file is still pending."));
        }
        // SAFETY: paths are terminated and live for the call. The backup is
        // inside a directory created exclusively for this write.
        if unsafe {
            ReplaceFileW(
                path_w.as_ptr(),
                next_w.as_ptr(),
                backup_w.as_ptr(),
                0,
                null(),
                null(),
            )
        } != 0
        {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if attempt == 20 || !matches!(error.raw_os_error(), Some(5 | 32 | 33)) {
            return Err(error);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    unreachable!()
}

/// A crash can happen on either side of ReplaceFile. Prefer the actual
/// displaced bytes when the destination vanished or an editor won the race.
pub(super) fn resume(file: &ChangedFile) -> Result<(), Fail> {
    let Source::File { path, .. } = &file.source else {
        return Ok(());
    };
    let dir = scratch(path, &file.stage);
    if !dir.try_exists()? {
        return Ok(());
    }
    let old = dir.join("old");
    if old.try_exists()? {
        if !path.try_exists()? {
            put_if_absent(&old, path)?;
        } else {
            let now = fs::read_to_string(path)?;
            let previous = fs::read(&old)?;
            let hash = fingerprint(&now);
            let original = std::str::from_utf8(&previous).ok().map(fingerprint);
            if hash == file.after {
                restore(path, &old, now.as_bytes())?;
            } else if hash == file.before {
                if original.as_ref() == Some(&file.after) {
                    discard(&old, &previous)?;
                } else {
                    // Interrupted undo displaced a later save.
                    restore(path, &old, now.as_bytes())?;
                }
            } else {
                return Err("Both copies changed.".into());
            }
        }
    }
    for name in ["new", "replaced"] {
        let staged = dir.join(name);
        if staged.try_exists()? {
            let bytes = fs::read_to_string(&staged)?;
            let hash = fingerprint(&bytes);
            if hash == file.after || hash == file.before {
                if path.try_exists()? {
                    discard(&staged, bytes.as_bytes())?;
                } else {
                    put_if_absent(&staged, path)?;
                }
            }
        }
    }
    fs::remove_dir(&dir)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn editor_save_between_comparison_and_replace_wins() {
        let dir = std::env::temp_dir().join(crate::vault::random_text(24).unwrap());
        fs::create_dir(&dir).unwrap();
        let path = dir.join("東京 shop.env");
        fs::write(&path, "old").unwrap();
        let save = || fs::write(&path, b"editor\xff").unwrap();
        assert!(!file(&path, "test", "old", "new", save, || Ok(())).unwrap());
        assert_eq!(fs::read(&path).unwrap(), b"editor\xff");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn editor_finishes_saving_while_scan_checks_the_vault() {
        let dir = std::env::temp_dir().join(crate::vault::random_text(24).unwrap());
        fs::create_dir(&dir).unwrap();
        let path = dir.join(".env");
        fs::write(&path, "old").unwrap();
        let mut editor = fs::File::options().write(true).open(&path).unwrap();
        let save = move || {
            editor.write_all(b"later")?;
            drop(editor);
            Ok(())
        };
        assert!(!file(&path, "test", "old", "new", || {}, save).unwrap());
        assert_eq!(fs::read(&path).unwrap(), b"later");
        let reserved = scratch(&path, "test");
        fs::create_dir(&reserved).unwrap();
        fs::write(reserved.join("new"), "notes").unwrap();
        assert!(!file(&path, "test", "later", "new", || {}, || Ok(())).unwrap());
        assert_eq!(fs::read(reserved.join("new")).unwrap(), b"notes");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn editor_can_keep_the_saved_file_open() {
        let dir = std::env::temp_dir().join(crate::vault::random_text(24).unwrap());
        fs::create_dir(&dir).unwrap();
        let path = dir.join(".env");
        fs::write(&path, "old").unwrap();
        let mut editor = fs::File::options().write(true).open(&path).unwrap();
        let save = || {
            editor.write_all(b"later")?;
            Ok(())
        };
        assert!(file(&path, "test", "old", "new", || {}, save).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"later");
        editor.write_all(b"!").unwrap();
        drop(editor);
        assert_eq!(fs::read(&path).unwrap(), b"later!");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn short_write_removes_only_the_file_we_created() {
        let path = std::env::temp_dir().join(crate::vault::random_text(24).unwrap());
        let partial = |out: &mut fs::File| {
            out.write_all(b"partial")?;
            Err(io::Error::from_raw_os_error(112))
        };
        assert_eq!(stage(&path, partial).unwrap_err().raw_os_error(), Some(112));
        assert!(!path.exists());
        fs::write(&path, "notes").unwrap();
        assert_eq!(
            stage(&path, partial).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(&path).unwrap(), b"notes");
        fs::remove_file(path).unwrap();
    }
}
