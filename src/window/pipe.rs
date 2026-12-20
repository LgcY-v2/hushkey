//! Only the child ends of two anonymous pipes cross CreateProcess.
use super::model::*;
use std::{
    fs::File,
    io::{Read, Write},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
};
use windows::{
    Win32::{
        Foundation::*,
        Security::{Authorization::*, *},
        Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType},
        System::{Console::*, Diagnostics::Debug::*, ErrorReporting::*, Pipes::*, Threading::*},
    },
    core::{Error, PCWSTR, PWSTR, Result, w},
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
fn pipe() -> Result<(File, File)> {
    let (mut r, mut w) = (HANDLE::default(), HANDLE::default());
    unsafe {
        CreatePipe(&mut r, &mut w, None, LIMIT as u32)?;
        Ok((File::from_raw_handle(r.0), File::from_raw_handle(w.0)))
    }
}

struct Attributes(LPPROC_THREAD_ATTRIBUTE_LIST);
impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe {
            DeleteProcThreadAttributeList(self.0);
        }
    }
}

struct Descriptor(PSECURITY_DESCRIPTOR);
impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.0.0)));
        }
    }
}

struct Child {
    process: OwnedHandle,
    send: File,
    receive: File,
}

impl Child {
    fn start() -> Result<Self> {
        let exe = std::env::current_exe().map_err(|_| invalid())?;
        let path: Vec<_> = exe.as_os_str().encode_wide().chain([0]).collect();
        #[cfg(not(test))]
        let arg = "window";
        #[cfg(test)]
        let arg = "--exact window::pipe::tests::child_probe --nocapture --test-threads=1";
        let mut cmd: Vec<_> = format!("\"{}\" {arg}\0", exe.display())
            .encode_utf16()
            .collect();
        let (input, send) = pipe()?;
        let (receive, output) = pipe()?;
        let ends = [handle(&input), handle(&output)];
        // WinBase.h: disable extension points and require Microsoft-signed binaries.
        let mitigation: u64 = (1 << 32) | (1 << 44);
        // SAFETY: the aligned attribute buffer, both handles, descriptor, command line,
        // and policy stay alive through CreateProcessW. No global process setting changes.
        unsafe {
            let mut size = 0;
            let _ = InitializeProcThreadAttributeList(None, 2, None, &mut size);
            let mut list = vec![0usize; size.div_ceil(size_of::<usize>())];
            let ptr = LPPROC_THREAD_ATTRIBUTE_LIST(list.as_mut_ptr().cast());
            InitializeProcThreadAttributeList(Some(ptr), 2, None, &mut size)?;
            let attrs = Attributes(ptr);
            UpdateProcThreadAttribute(
                attrs.0,
                0,
                PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY as usize,
                Some((&raw const mitigation).cast()),
                size_of_val(&mitigation),
                None,
                None,
            )?;
            UpdateProcThreadAttribute(
                attrs.0,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                Some(ends.as_ptr().cast()),
                size_of_val(&ends),
                None,
                None,
            )?;
            let mut descriptor = Descriptor(PSECURITY_DESCRIPTOR::default());
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w!("D:P(A;;GA;;;SY)(A;;0x101001;;;OW)"),
                SDDL_REVISION_1,
                &mut descriptor.0,
                None,
            )?;
            let sa = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor.0.0,
                ..Default::default()
            };
            let start = STARTUPINFOEXW {
                StartupInfo: STARTUPINFOW {
                    cb: size_of::<STARTUPINFOEXW>() as u32,
                    dwFlags: STARTF_USESTDHANDLES,
                    hStdInput: ends[0],
                    hStdOutput: ends[1],
                    ..Default::default()
                },
                lpAttributeList: attrs.0,
            };
            let mut info = PROCESS_INFORMATION::default();
            for end in ends {
                SetHandleInformation(end, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT)?;
            }
            CreateProcessW(
                PCWSTR(path.as_ptr()),
                Some(PWSTR(cmd.as_mut_ptr())),
                Some(&sa),
                Some(&sa),
                true,
                CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                None,
                None,
                &start.StartupInfo,
                &mut info,
            )?;
            let _ = CloseHandle(info.hThread);
            Ok(Self {
                process: OwnedHandle::from_raw_handle(info.hProcess.0),
                send,
                receive,
            })
        }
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

fn exchange(sheet: &Sheet, cancelled: &dyn Fn() -> bool) -> Option<Bytes> {
    if !sheet.valid() || cancelled() {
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
    // An approval is a single short enum. It fits in the pipe without a reader.
    // Other sheets can return much more data, so drain those as they arrive.
    if matches!(sheet, Sheet::Ask(_)) {
        loop {
            if cancelled() {
                return None;
            }
            match unsafe { WaitForSingleObject(handle(&child.process), 100) } {
                WAIT_OBJECT_0 => break,
                WAIT_TIMEOUT => continue,
                _ => return None,
            }
        }
    }
    let response = line(&mut child.receive)?;
    if child.finish().ok()? != 0 || child.receive.read(&mut [0]).ok()? != 0 || cancelled() {
        return None;
    }
    Some(response)
}

fn answer(sheet: Sheet) -> Answer {
    decide(sheet, &|| false)
}
fn decide(sheet: Sheet, cancelled: &dyn Fn() -> bool) -> Answer {
    let a = exchange(&sheet, cancelled)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Answer::No);
    if a == Answer::Project && !matches!(&sheet, Sheet::Ask(q) if q.project()) {
        return Answer::No;
    }
    a
}
pub fn show(question: Question) -> Answer {
    answer(Sheet::Ask(question))
}
/// Close the window if its run is gone, even if nobody is at the PC.
pub fn show_until(question: Question, cancelled: impl Fn() -> bool) -> Answer {
    decide(Sheet::Ask(question), &cancelled)
}
pub fn recovery(code: &str) -> bool {
    answer(Sheet::Recovery {
        recovery: code.into(),
    }) == Answer::Once
}
pub fn account_only() -> bool {
    answer(Sheet::Account { account_only: true }) == Answer::Once
}
pub fn undo(files: &[String]) -> bool {
    answer(Sheet::Undo {
        undo: files.to_vec(),
    }) == Answer::Once
}
pub fn export(name: &str) -> bool {
    answer(Sheet::Export {
        export: name.into(),
    }) == Answer::Once
}
pub fn add(name: &str) -> Option<Zeroizing<String>> {
    let reply = exchange(&Sheet::Add { add: name.into() }, &|| false)?;
    let value = Zeroizing::new(serde_json::from_slice::<(String,)>(&reply).ok()?.0);
    (!value.is_empty() && !value.chars().any(char::is_control)).then_some(value)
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
    unsafe {
        for name in [ProcessExtensionPointDisablePolicy, ProcessSignaturePolicy] {
            let mut policy = 0u32;
            GetProcessMitigationPolicy(
                GetCurrentProcess(),
                name,
                (&raw mut policy).cast(),
                size_of::<u32>(),
            )?;
            if policy & 1 == 0 {
                return Err(invalid());
            }
        }
        let mode = THREAD_ERROR_MODE(GetErrorMode()) | SEM_NOGPFAULTERRORBOX;
        SetErrorMode(mode);
        let flags = WER_FAULT_REPORTING_FLAG_NOHEAP.0
            | WER_FAULT_REPORTING_NO_UI
            | WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH
            | WER_FAULT_REPORTING_DISABLE_SNAPSHOT_HANG;
        WerSetFlags(WER_FAULT_REPORTING(flags))?;
        if WerGetFlags(GetCurrentProcess())?.0 & flags != flags
            || !THREAD_ERROR_MODE(GetErrorMode()).contains(SEM_NOGPFAULTERRORBOX)
        {
            return Err(invalid());
        }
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
            let (a, value) = super::desktop::ask(&s, input).ok()?;
            if !connected(input) {
                return None;
            }
            if a == Action::Add && matches!(s, Sheet::Add { .. }) {
                serde_json::to_writer(&mut *reply, &(&*value,)).ok()?;
            } else {
                let answer = match a {
                    Action::Once
                    | Action::Saved
                    | Action::Export
                    | Action::Restore
                    | Action::Account => Answer::Once,
                    Action::Project => Answer::Project,
                    _ => Answer::No,
                };
                serde_json::to_writer(&mut *reply, &answer).ok()?;
            }
            Some(())
        });
    if result.is_none() {
        reply.clear();
        reply.extend_from_slice(br#""no""#);
    }
    reply.push(b'\n');
    i32::from(writer.write_all(&reply).is_err())
}

#[cfg(test)]
mod tests {
    use super::*;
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
    #[test]
    fn child_probe() {
        if std::env::args().any(|a| a == "--nocapture")
            && std::env::args().any(|a| a == "--exact")
            && std::env::args().any(|a| a == "--test-threads=1")
        {
            super::super::desktop::tests::hidden(|| assert_eq!(serve(), 0));
            std::process::exit(42);
        }
        assert!(startup().is_err());
    }
    #[test]
    fn real_child_checks_startup_policy_and_private_pipes() {
        let mut child = Child::start().unwrap();
        child
            .send
            .write_all(b"{\"export\":\"FAKE_KEY\"}\n")
            .unwrap();
        let mut text = String::new();
        let status = unsafe { WaitForSingleObject(handle(&child.process), 50_000) };
        assert_eq!(status, WAIT_OBJECT_0);
        child.receive.read_to_string(&mut text).unwrap();
        assert_eq!(child.finish().unwrap(), 42, "{text}");
        assert!(text.ends_with("\"no\"\n"), "{text}");
    }
    #[test]
    fn run_ending_cancels_a_pending_question() {
        let q = Question {
            asker: None,
            signer: None,
            program: "python".into(),
            key: "TEST".into(),
            host: "api.example.com".into(),
            args: "test.py".into(),
            folder: "storefront".into(),
            standing: Standing::StandIn,
            waiting: 0,
        };
        let calls = std::cell::Cell::new(0);
        let answer = show_until(q, || {
            calls.set(calls.get() + 1);
            calls.get() > 1
        });
        assert!(calls.get() >= 2);
        assert_eq!(answer, Answer::No);
    }
    #[test]
    fn extra_data_or_disconnected_helper_cancels() {
        let (reader, mut writer) = pipe().unwrap();
        assert!(connected(handle(&reader)));
        writer.write_all(b"?").unwrap();
        assert!(!connected(handle(&reader)));
        let (r, w) = pipe().unwrap();
        drop(w);
        assert!(!connected(handle(&r)));
    }
}
