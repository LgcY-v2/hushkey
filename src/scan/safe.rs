//! The vault as `scan` and `undo` see it.

use std::os::windows::io::{FromRawHandle, OwnedHandle};

use super::*;
use crate::helper::{self, Order, Reply};
use crate::run::NotAllowed;

pub trait Safe {
    /// The same pipe identifies the vault to all clients. Tests own their stores.
    fn pipe(&self) -> Option<&str> {
        None
    }
    /// Fails unless the vault still has each of these keys with this generation.
    fn verify(&mut self, keys: BTreeMap<String, String>) -> Result<(), Fail>;
    /// Stores a key and says where. A value that is already there keeps
    /// its name; a new value under a taken name gets a suffix.
    fn put(&mut self, key: NewKey) -> Result<Stored, Fail>;
    /// Seals the list of files before any of them is written.
    fn remember(&mut self, change: &Change) -> Result<(), Fail>;
    fn last_change(&mut self) -> Result<Option<Change>, Fail>;
    /// Asks the person, then returns the real keys of the last change.
    fn give_back(&mut self) -> Result<Vec<(String, Zeroizing<String>)>, Fail>;
    fn finish(&mut self, previous: &Change, remaining: &Change) -> Result<(), Fail>;
}

/// Where a key is in the vault, and which version of it.
#[derive(Clone)]
pub struct Stored {
    pub name: String,
    pub generation: String,
}

/// The vault behind the helper that listens on this pipe.
pub struct InVault(pub String);

/// Lets one command at a time move keys or put them back. Windows ends this
/// when the command ends, also by force.
pub(crate) fn exclusive(pipe: &str) -> Result<OwnedHandle, Fail> {
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    let name: Vec<u16> = format!("Global\\Hushkey-move-{}", fingerprint(pipe))
        .encode_utf16()
        .chain([0])
        .collect();
    // SAFETY: name is terminated. The handle is used for its lifetime only.
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    let error = std::io::Error::last_os_error();
    // SAFETY: CreateMutex returned a handle that nobody else owns, or null.
    let handle = (!handle.is_null()).then(|| unsafe { OwnedHandle::from_raw_handle(handle) });
    match (handle, error.raw_os_error().map(|code| code as u32)) {
        // An administrator's command denies it to an ordinary one.
        (Some(_), Some(ERROR_ALREADY_EXISTS)) | (None, Some(ERROR_ACCESS_DENIED)) => {
            Err("Another hushkey command is changing keys. Try again when it is done.".into())
        }
        (Some(handle), _) => Ok(handle),
        (None, _) => Err(error.into()),
    }
}

impl Safe for InVault {
    fn pipe(&self) -> Option<&str> {
        Some(&self.0)
    }
    fn verify(&mut self, keys: BTreeMap<String, String>) -> Result<(), Fail> {
        match self.ask(Order::Verify { keys })? {
            Reply::Done => Ok(()),
            _ => Err(unknown()),
        }
    }

    fn put(&mut self, key: NewKey) -> Result<Stored, Fail> {
        let order = Order::Put {
            name: key.name,
            value: key.value,
            rule: key.rule,
            provider: key.provider,
        };
        match self.ask(order)? {
            Reply::Stored { name, generation } => Ok(Stored { name, generation }),
            _ => Err(unknown()),
        }
    }

    fn remember(&mut self, change: &Change) -> Result<(), Fail> {
        let change = change.record()?;
        match self.ask(Order::Remember { change })? {
            Reply::Done => Ok(()),
            _ => Err(unknown()),
        }
    }

    fn last_change(&mut self) -> Result<Option<Change>, Fail> {
        match self.ask(Order::LastChange)? {
            Reply::Change(None) => Ok(None),
            Reply::Change(Some(change)) => {
                let newer =
                    "Another version of Hushkey moved these keys. Undo it with that version.";
                Ok(Some(
                    serde_json::from_str(&change.details).map_err(|_| newer)?,
                ))
            }
            _ => Err(unknown()),
        }
    }

    fn give_back(&mut self) -> Result<Vec<(String, Zeroizing<String>)>, Fail> {
        match self.ask(Order::GiveBack)? {
            Reply::Secrets(keys) => Ok(keys),
            _ => Err(unknown()),
        }
    }

    fn finish(&mut self, previous: &Change, remaining: &Change) -> Result<(), Fail> {
        let id = previous.record()?.id();
        let remaining = (!remaining.files.is_empty())
            .then(|| remaining.record())
            .transpose()?;
        match self.ask(Order::PutBack { id, remaining })? {
            Reply::Done => Ok(()),
            _ => Err(unknown()),
        }
    }
}

impl Change {
    fn record(&self) -> Result<vault::Change, Fail> {
        let names: BTreeSet<_> = self.files.iter().flat_map(|f| f.names.keys()).collect();
        Ok(vault::Change {
            names: names.into_iter().cloned().collect(),
            files: self.files.iter().map(|f| f.source.to_string()).collect(),
            details: serde_json::to_string(self)?,
        })
    }
}

impl InVault {
    fn ask(&self, order: Order) -> Result<Reply, Fail> {
        match helper::ask(&self.0, order)? {
            Reply::No(text) => Err(NotAllowed { code: 77, text }.into()),
            Reply::NoAnswer(text) => Err(NotAllowed { code: 75, text }.into()),
            reply => Ok(reply),
        }
    }
}

fn unknown() -> Fail {
    helper::UNKNOWN_ANSWER.into()
}

pub struct NewKey {
    pub name: String,
    pub value: Zeroizing<String>,
    pub rule: Rule,
    pub provider: Option<String>,
}
