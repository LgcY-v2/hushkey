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
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_GENERIC_WRITE, GetFileInformationByHandle, MoveFileW,
    ReplaceFileW,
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
    let may_be = |path: &Path| path.try_exists().unwrap_or(true);
    may_be(&dir.join("old"))
        || may_be(&dir.join("replaced"))
        || (!path.exists() && may_be(&dir.join("new")))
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

/// Gives `path` the text `new` if it still holds `old`. False if it does not.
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
    let (next, backup) = (dir.join("new"), dir.join("old"));
    let exchange = || {
        if fs::read(path)? != old.as_bytes() {
            return Ok(false);
        }
        if names(path)? > 1 {
            let why = "it has a second name in another folder (a hard link). Delete the other name";
            return Err(why.into());
        }
        stage(&next, |output| output.write_all(new.as_bytes()))?;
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
    };
    let result = exchange();
    let tidy = || {
        // A failed Windows replacement can leave the destination missing. Never
        // delete either remaining copy until the original has a name again.
        if !path.try_exists()? && backup.try_exists()? {
            put_if_absent(&backup, path)?;
        }
        if next.try_exists()? && path.try_exists()? {
            discard(&next, new.as_bytes())?;
        }
        fs::remove_dir(&dir)
    };
    match (result, tidy()) {
        (Ok(false), Err(error)) => Err(error.into()),
        (result, _) => result,
    }
}

/// How many names a file has. Writing to one would take it from the others.
fn names(path: &Path) -> io::Result<u32> {
    use std::os::windows::io::AsRawHandle;
    let file = fs::File::open(path)?;
    let mut about = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open and `about` has the size Windows expects.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut about) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(about.nNumberOfLinks)
}

fn discard(path: &Path, expected: &[u8]) -> io::Result<()> {
    if !discard_if_same(path, expected)? {
        return Err(io::Error::other(format!(
            "a newer version of it is {}",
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
    let info = FILE_DISPOSITION_INFO {
        DeleteFile: delete.into(),
    };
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
            "someone saved it twice, and the other version is {}",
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

/// The standard library handles long paths itself. A plain Windows call takes
/// them only in this form.
fn wide(path: &Path) -> io::Result<Vec<u16>> {
    let path = std::path::absolute(path)?;
    let path = path.as_os_str().encode_wide();
    let is_network = path.clone().take(2).eq([u16::from(b'\\'); 2]);
    let start = if is_network { "" } else { r"\\?\" };
    Ok(start.encode_utf16().chain(path).chain([0]).collect())
}

fn put_if_absent(from: &Path, to: &Path) -> io::Result<()> {
    let (from, to) = (wide(from)?, wide(to)?);
    // SAFETY: both paths are terminated. MoveFile refuses an occupied destination.
    if unsafe { MoveFileW(from.as_ptr(), to.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn swap(path: &Path, next: &Path, backup: &Path) -> io::Result<()> {
    let (path_w, next_w, backup_w) = (wide(path)?, wide(next)?, wide(backup)?);
    for attempt in 0..=20 {
        if backup.try_exists()? {
            return Err(io::Error::other("an earlier write is not finished"));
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

/// Finishes a write that was interrupted. Afterwards the file has its name again
/// and holds a text that Hushkey knows or what someone saved since.
/// Returns the folder of the write if it holds anything that is not ours.
pub(super) fn resume(file: &ChangedFile) -> Result<Option<PathBuf>, Fail> {
    let Source::File { path, .. } = &file.source else {
        return Ok(None);
    };
    let dir = scratch(path, &file.stage);
    if !dir.try_exists()? {
        return Ok(None);
    }
    let [old, replaced, new] = ["old", "replaced", "new"].map(|name| dir.join(name));
    if !path.try_exists()? {
        // What the write displaced is the latest save.
        for copy in [&old, &replaced, &new] {
            if copy.try_exists()? {
                put_if_absent(copy, path)?;
                break;
            }
        }
    }
    let begun = file.begun.as_ref();
    // What the write puts there.
    let target = begun.map_or(&file.after, |begun| &begun.to);
    let is_ours = |text: &[u8]| {
        let text = fingerprint(text);
        text == file.before
            || text == file.after
            || begun.is_some_and(|begun| text == begun.from || text == begun.to)
    };
    let discard_ours = |copy: &Path| -> Result<(), Fail> {
        if copy.try_exists()? {
            let text = fs::read(copy)?;
            if is_ours(&text) {
                discard(copy, &text)?;
            }
        }
        Ok(())
    };
    discard_ours(&replaced)?;
    if old.try_exists()? && !replaced.try_exists()? {
        let (now, displaced) = (fs::read(path)?, fs::read(&old)?);
        // The text from before the move, or what someone saved during the write.
        let is_undone = begun.is_some_and(|begun| begun.from == fingerprint(&displaced));
        if fingerprint(&now) == *target && !is_undone {
            restore(path, &old, &now)?;
        }
    }
    discard_ours(&old)?;
    discard_ours(&new)?;
    Ok(fs::remove_dir(&dir).is_err().then_some(dir))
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
