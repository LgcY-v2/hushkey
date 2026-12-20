//! Clipboard access requires an explicit click or hardware Ctrl+V.
use windows::{
    Win32::{
        Foundation::*,
        System::{DataExchange::*, Memory::*},
        UI::WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, HWND_MESSAGE, WINDOW_EX_STYLE, WINDOW_STYLE,
        },
    },
    core::w,
};
use zeroize::{Zeroize, Zeroizing};

const UNICODE_TEXT: u32 = 13;
pub const LIMIT: usize = 8192;

struct Clipboard;
impl Drop for Clipboard {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseClipboard();
        }
    }
}

pub fn paste(hwnd: HWND) -> Option<Zeroizing<String>> {
    // SAFETY: the clipboard owns the memory until CloseClipboard. Bound the
    // slice by GlobalSize, require a terminator, and never trust a format length.
    unsafe {
        OpenClipboard(Some(hwnd)).ok()?;
        let _guard = Clipboard;
        let h = HGLOBAL(GetClipboardData(UNICODE_TEXT).ok()?.0);
        let len = GlobalSize(h) / 2;
        if len == 0 {
            return None;
        }
        let p = GlobalLock(h).cast::<u16>();
        if p.is_null() {
            return None;
        }
        let text = std::slice::from_raw_parts(p, len.min(LIMIT + 3));
        let result = text
            .iter()
            .position(|v| *v == 0)
            .and_then(|end| String::from_utf16(&text[..end]).ok())
            .map(Zeroizing::new);
        let _ = GlobalUnlock(h);
        let mut s = result?;
        let size = s.trim_end_matches(['\r', '\n']).len();
        s.truncate(size);
        (!s.is_empty() && s.len() <= LIMIT && !s.chars().any(char::is_control)).then_some(s)
    }
}

fn put(format: u32, text: &[u16]) -> Option<()> {
    unsafe {
        let h = GlobalAlloc(GMEM_MOVEABLE, size_of_val(text)).ok()?;
        let dest = GlobalLock(h).cast::<u16>();
        if !dest.is_null() {
            dest.copy_from_nonoverlapping(text.as_ptr(), text.len());
            let _ = GlobalUnlock(h);
            if SetClipboardData(format, Some(HANDLE(h.0))).is_ok() {
                return Some(());
            }
            let dest = GlobalLock(h).cast::<u16>();
            if !dest.is_null() {
                std::slice::from_raw_parts_mut(dest, text.len()).zeroize();
                let _ = GlobalUnlock(h);
            }
        }
        let _ = GlobalFree(Some(h));
        None
    }
}

pub fn copy(hwnd: HWND, code: &str) -> Option<()> {
    unsafe {
        let exclude = RegisterClipboardFormatW(w!("ExcludeClipboardContentFromMonitorProcessing"));
        if exclude == 0 {
            return None;
        }
        OpenClipboard(Some(hwnd)).ok()?;
        let _guard = Clipboard;
        EmptyClipboard().ok()?;
        put(exclude, &[1, 0])?;
        let text = Zeroizing::new(code.encode_utf16().chain([0]).collect::<Vec<_>>());
        put(UNICODE_TEXT, &text)
    }
}

/// Copies an exported key for the command line. The clipboard needs an owner,
/// so a window without a screen stands in for one.
pub fn copy_key(key: &str) -> Option<()> {
    // SAFETY: the window belongs to this thread and goes away before returning.
    unsafe {
        let owner = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("STATIC"),
            w!(""),
            WINDOW_STYLE(0),
            0,
            0,
            0,
            0,
            Some(HWND_MESSAGE),
            None,
            None,
            None,
        )
        .ok()?;
        let copied = copy(owner, key);
        let _ = DestroyWindow(owner);
        copied
    }
}
