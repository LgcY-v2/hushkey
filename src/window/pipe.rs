//! Only the child ends of two anonymous pipes cross CreateProcess.
use super::model::*;
use crate::ask::Stop;
use crate::harden;
use crate::vault::Fail;
use std::{
    fs::File,
    io::{Read, Write},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use windows::{
    Win32::{
        Foundation::*,
        Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType},
        System::{Console::*, Pipes::*, Threading::*},
        UI::WindowsAndMessaging::AllowSetForegroundWindow,
    },
    core::{Error, PWSTR, Result},
};
use zeroize::Zeroizing;

const LIMIT: usize = 64 * 1024;
type Bytes = Zeroizing<Vec<u8>>;

fn invalid() -> Error {
    Error::from_hresult(E_INVALIDARG)
}
fn handle(f: &impl AsRawHandle) -> HANDLE {
    HANDLE(f.as_raw_handle())
}
struct Child {
    process: OwnedHandle,
    send: File,
    receive: File,
}

impl Child {
    fn start() -> Result<Self> {
        #[cfg(not(test))]
        let arguments = "window";
        #[cfg(test)]
        let arguments = "--exact window::pipe::tests::child_probe --nocapture --test-threads=1";
        let (input, send) = harden::pipe()?;
        let (receive, output) = harden::pipe()?;
        let ends = [input.as_raw_handle(), output.as_raw_handle()];
        Ok(Self {
            process: harden::start_closed(arguments, &harden::own_token()?, Some(ends))?,
            send,
            receive,
        })
    }

    fn finish(&self) -> Result<u32> {
        let mut code = 0;
        unsafe {
            if WaitForSingleObject(handle(&self.process), 5000) != WAIT_OBJECT_0 {
                return Err(invalid());
            }
            GetExitCodeProcess(handle(&self.process), &mut code)?;
        }
        Ok(code)
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        unsafe {
            let h = handle(&self.process);
            if WaitForSingleObject(h, 0) == WAIT_TIMEOUT {
                let _ = TerminateProcess(h, 1);
                WaitForSingleObject(h, 2000);
            }
        }
    }
}

fn line(reader: impl Read) -> Option<Bytes> {
    let mut line = Bytes::new(vec![0; LIMIT]);
    let mut filled = 0;
    let mut reader = reader;
    while filled < LIMIT {
        let n = reader.read(&mut line[filled..]).ok()?;
        if n == 0 {
            return None;
        }
        filled += n;
        if line[..filled].contains(&b'\n') {
            if line[filled - 1] != b'\n' || line[..filled - 1].contains(&b'\n') {
                return None;
            }
            line.truncate(filled - 1);
            return Some(line);
        }
    }
    None
}

/// The window closes as soon as nobody needs its answer, such as after the terminal
/// was closed. Nobody has to be at the PC for that.
fn exchange(sheet: &Sheet, stop: &Stop) -> Option<Bytes> {
    if !sheet.valid() || stop.is_set() {
        return None;
    }
    let mut data = Bytes::new(Vec::with_capacity(LIMIT));
    serde_json::to_writer(&mut *data, sheet).ok()?;
    if data.len() >= LIMIT {
        return None;
    }
    data.push(b'\n');
    let mut child = Child::start().ok()?;
    child.send.write_all(&data).ok()?;
    drop(data);
    // The pipe holds the longest answer without a reader.
    while unsafe { WaitForSingleObject(handle(&child.process), 100) } == WAIT_TIMEOUT {
        if stop.is_set() {
            return None;
        }
    }
    let response = line(&mut child.receive)?;
    if child.finish().ok()? != 0 || child.receive.read(&mut [0]).ok()? != 0 || stop.is_set() {
        return None;
    }
    Some(response)
}

fn answer(sheet: Sheet, stop: &Stop) -> Answer {
    let a = exchange(&sheet, stop)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Answer::NotShown);
    if a == Answer::Project && !matches!(&sheet, Sheet::Ask(q) if q.project()) {
        return Answer::No;
    }
    a
}
pub fn show(question: Question, stop: &Stop) -> Answer {
    answer(Sheet::ask(question), stop)
}

/// The text for `Answer::NotShown`.
pub const NOT_SHOWN: &str = "Hushkey could not show its window, so nobody was asked. Try again.";
pub const CLOSED: &str = "Nothing was changed, because the window was closed.";

/// A yes or a no, or why nobody was asked.
type Confirmed = std::result::Result<bool, Fail>;

fn confirmed(sheet: Sheet, stop: &Stop) -> Confirmed {
    match answer(sheet, stop) {
        Answer::NotShown => Err(NOT_SHOWN.into()),
        answer => Ok(answer == Answer::Once),
    }
}
pub fn recovery(code: &str, stop: &Stop) -> Confirmed {
    let recovery = code.into();
    confirmed(Sheet::Recovery { recovery }, stop)
}
pub fn account_only(stop: &Stop) -> Confirmed {
    confirmed(Sheet::Account { account_only: true }, stop)
}
pub fn undo(files: &[String], stop: &Stop) -> Confirmed {
    confirmed(Sheet::undo(files), stop)
}
pub fn export(name: &str, then_hello: bool, stop: &Stop) -> Confirmed {
    let sheet = Sheet::Export {
        export: name.into(),
        then_hello,
    };
    confirmed(sheet, stop)
}
pub fn delete(name: &str, by_new: bool, stop: &Stop) -> Confirmed {
    let sheet = Sheet::Delete {
        delete: name.into(),
        by_new,
    };
    confirmed(sheet, stop)
}
pub fn add(name: &str, stop: &Stop) -> Typed {
    typed(&Sheet::Add { add: name.into() }, stop)
}
pub fn code(stop: &Stop) -> Typed {
    typed(&Sheet::Code { enter_code: true }, stop)
}

/// What the person typed, or why there is nothing.
type Typed = std::result::Result<Zeroizing<String>, Fail>;

fn typed(sheet: &Sheet, stop: &Stop) -> Typed {
    what_was_typed(&exchange(sheet, stop).ok_or(NOT_SHOWN)?)
}

fn what_was_typed(reply: &[u8]) -> Typed {
    if let Ok((value,)) = serde_json::from_slice(reply) {
        let value = Zeroizing::<String>::new(value);
        if !value.is_empty() && !value.chars().any(char::is_control) {
            return Ok(value);
        }
    }
    match serde_json::from_slice(reply) {
        Ok(Answer::NotShown) => Err(NOT_SHOWN.into()),
        _ => Err(CLOSED.into()),
    }
}

fn creator(pipe: HANDLE) -> Result<u32> {
    let mut pid = 0;
    unsafe {
        if GetFileType(pipe) != FILE_TYPE_PIPE {
            return Err(invalid());
        }
        GetNamedPipeServerProcessId(pipe, &mut pid)
            .or_else(|_| GetNamedPipeClientProcessId(pipe, &mut pid))?;
    }
    Ok(pid)
}

fn image(process: HANDLE) -> Result<Vec<u16>> {
    let mut buf = vec![0; 32768];
    let mut len = buf.len() as u32;
    unsafe {
        QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_FORMAT(0),
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )?;
    }
    buf.truncate(len as usize);
    Ok(buf)
}

fn startup() -> Result<(HANDLE, HANDLE)> {
    if !harden::may_hold_keys() {
        return Err(invalid());
    }
    unsafe {
        let input = GetStdHandle(STD_INPUT_HANDLE)?;
        let output = GetStdHandle(STD_OUTPUT_HANDLE)?;
        let pid = creator(input)?;
        if pid != creator(output)? || pid == GetCurrentProcessId() {
            return Err(invalid());
        }
        let owner = OwnedHandle::from_raw_handle(
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)?.0,
        );
        if image(handle(&owner))? != image(GetCurrentProcess())? {
            return Err(invalid());
        }
        Ok((input, output))
    }
}

pub fn connected(input: HANDLE) -> bool {
    let mut extra = 0;
    unsafe { PeekNamedPipe(input, None, 0, None, Some(&mut extra), None).is_ok() && extra == 0 }
}

/// Only the program in front may say who comes next. After an answer that may be
/// the helper, with a Windows Hello prompt that has to get the keys.
pub fn let_helper_follow(input: HANDLE) {
    if let Ok(helper) = creator(input) {
        let _ = unsafe { AllowSetForegroundWindow(helper) };
    }
}

pub fn serve() -> i32 {
    let Ok((input, output)) = startup() else {
        return 1;
    };
    // These are the only copies in the child. Keep the read side open while the
    // question is on screen so a vanished helper immediately invalidates consent.
    let mut reader = unsafe { File::from_raw_handle(input.0) };
    let mut writer = unsafe { File::from_raw_handle(output.0) };
    let sheet = line(&mut reader).and_then(|b| serde_json::from_slice::<Sheet>(&b).ok());
    let mut reply = Bytes::new(Vec::with_capacity(LIMIT));
    let result = sheet
        .filter(|s| s.valid() && connected(input))
        .and_then(|s| {
            let (a, value) = super::open::ask(&s, input).ok()?;
            if !connected(input) {
                return None;
            }
            if a == Action::Add && s.takes_text() {
                serde_json::to_writer(&mut *reply, &(&*value,)).ok()?;
            } else {
                let answer = match a {
                    Action::Once
                    | Action::Saved
                    | Action::Export
                    | Action::Delete
                    | Action::Restore
                    | Action::Account => Answer::Once,
                    Action::Project => Answer::Project,
                    Action::Dismiss => Answer::Dismiss,
                    _ => Answer::No,
                };
                serde_json::to_writer(&mut *reply, &answer).ok()?;
            }
            Some(())
        });
    if result.is_none() {
        reply.clear();
        reply.extend_from_slice(br#""not-shown""#);
    }
    reply.push(b'\n');
    i32::from(writer.write_all(&reply).is_err())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn a_window_that_did_not_open_was_not_closed() {
        assert_eq!(*what_was_typed(br#"["a key"]"#).unwrap(), "a key");
        for (reply, why) in [
            (&br#""not-shown""#[..], NOT_SHOWN),
            (br#""dismiss""#, CLOSED),
            (br#"[""]"#, CLOSED),
            (br#"["a\nkey"]"#, CLOSED),
        ] {
            assert_eq!(what_was_typed(reply).unwrap_err().to_string(), why);
        }
    }

    #[test]
    fn rejects_partial_second_or_oversized_lines() {
        for value in [
            b"".as_slice(),
            b"one",
            b"one\ntwo",
            b"one\ntwo\n",
            &vec![b'a'; LIMIT],
        ] {
            assert!(line(value).is_none());
        }
        assert_eq!(&**line(b"one\n".as_slice()).unwrap(), b"one");
    }
    /// `serve` ends the whole process at a panic, so only the child may call it.
    #[test]
    fn child_probe() {
        if std::env::args().any(|a| a == "--nocapture")
            && std::env::args().any(|a| a == "--exact")
            && std::env::args().any(|a| a == "--test-threads=1")
        {
            super::super::desktop::tests::hidden(|| assert_eq!(serve(), 0));
            std::process::exit(42);
        }
    }
    #[test]
    fn real_child_checks_startup_policy_and_private_pipes() {
        let mut child = Child::start().unwrap();
        child
            .send
            .write_all(b"{\"export\":\"FAKE_KEY\",\"then_hello\":true}\n")
            .unwrap();
        let mut text = String::new();
        let status = unsafe { WaitForSingleObject(handle(&child.process), 50_000) };
        assert_eq!(status, WAIT_OBJECT_0);
        child.receive.read_to_string(&mut text).unwrap();
        assert_eq!(child.finish().unwrap(), 42, "{text}");
        assert!(text.ends_with("\"no\"\n"), "{text}");
    }
    #[test]
    fn extra_data_or_disconnected_helper_cancels() {
        let (reader, mut writer) = harden::pipe().unwrap();
        assert!(connected(handle(&reader)));
        writer.write_all(b"?").unwrap();
        assert!(!connected(handle(&reader)));
        let (r, w) = harden::pipe().unwrap();
        drop(w);
        assert!(!connected(handle(&r)));
    }
    #[test]
    fn the_longest_answer_fits_into_the_pipe() {
        let (mut reader, mut writer) = harden::pipe().unwrap();
        let answer = std::thread::spawn(move || writer.write_all(&[b'a'; LIMIT]).unwrap());
        let begin = Instant::now();
        while !answer.is_finished() {
            assert!(begin.elapsed() < Duration::from_secs(10));
            std::thread::yield_now();
        }
        let mut read = Vec::new();
        reader.read_to_end(&mut read).unwrap();
        assert_eq!(read.len(), LIMIT);
    }
}
