//! The window as Windows has it: messages, the screen, the pointer, and keys.

use super::{clip, control::*, model::*, paint::*};
use std::cell::RefCell;
use std::collections::VecDeque;
use windows::{
    Win32::{
        Foundation::*,
        Graphics::{Dwm::*, Gdi::*},
        System::{
            LibraryLoader::GetModuleHandleW, Registry::*, StationsAndDesktops::*,
            SystemInformation::*, Threading::GetCurrentThreadId,
        },
        UI::{
            Accessibility::*,
            HiDpi::*,
            Input::{KeyboardAndMouse::*, *},
            WindowsAndMessaging::*,
        },
    },
    core::{BSTR, Error, HSTRING, PCWSTR, Result, w},
};
use zeroize::{Zeroize, Zeroizing};

/// The number `build.rs` gives the icon.
const ICON: PCWSTR = PCWSTR(std::ptr::without_provenance(1));

pub fn fail() -> Error {
    Error::from_hresult(E_FAIL)
}
pub fn now() -> u64 {
    unsafe { GetTickCount64() }
}

pub enum Event {
    Paint,
    Refresh,
    Lost,
    Cancel,
    Exit,
    Tick,
    Pointer(u32, i32, i32, u32),
    Key(u32, u16, u32, u32),
}
thread_local! {static EVENTS:RefCell<VecDeque<Event>>=const{RefCell::new(VecDeque::new())};}

/// Waits for the next event. None once there will be no more.
pub fn next_event() -> Option<Event> {
    loop {
        let event = EVENTS.with_borrow_mut(VecDeque::pop_front);
        if event.is_some() {
            return event;
        }
        let mut msg = MSG::default();
        unsafe {
            if GetMessageW(&mut msg, None, 0, 0).0 <= 0 {
                return None;
            }
            // A timer with an address calls it. Nobody here makes one.
            if msg.message != WM_TIMER || msg.lParam.0 == 0 {
                DispatchMessageW(&msg);
            }
        }
    }
}

fn physical(keyboard: bool) -> bool {
    let mut source = INPUT_MESSAGE_SOURCE::default();
    unsafe { GetCurrentInputMessageSource(&mut source).is_ok() && trusted(source, keyboard) }
}

// No pointer to Rust state crosses the window boundary. In particular a nested
// send during capture, DWM, or accessibility calls cannot borrow the UI twice.
unsafe extern "system" fn proc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    let xy = || (l.0 as i16 as i32, (l.0 >> 16) as i16 as i32);
    let event = match msg {
        WM_NCHITTEST => {
            let (x, y) = xy();
            let mut p = POINT { x, y };
            unsafe {
                if ScreenToClient(hwnd, &mut p).as_bool()
                    && p.y < (GetDpiForWindow(hwnd) * 40 / 96) as i32
                {
                    return LRESULT(HTCAPTION as isize);
                }
            }
            return LRESULT(HTCLIENT as isize);
        }
        WM_PAINT => {
            unsafe {
                let _ = ValidateRect(Some(hwnd), None);
            }
            Event::Paint
        }
        WM_ERASEBKGND => return LRESULT(1),
        WM_CLOSE | WM_DESTROY | WM_ENDSESSION => Event::Exit,
        WM_DPICHANGED | WM_DISPLAYCHANGE | WM_THEMECHANGED | WM_SETTINGCHANGE => Event::Refresh,
        WM_CANCELMODE | WM_KILLFOCUS | WM_POWERBROADCAST | WM_ENTERSIZEMOVE => Event::Lost,
        WM_CAPTURECHANGED => Event::Cancel,
        WM_ACTIVATEAPP if w.0 == 0 => Event::Lost,
        WM_TIMER => Event::Tick,
        WM_LBUTTONDOWN | WM_LBUTTONUP | WM_MOUSEMOVE if physical(false) => {
            let (x, y) = xy();
            Event::Pointer(msg, x, y, unsafe { GetMessageTime() } as u32)
        }
        WM_KEYDOWN | WM_KEYUP if physical(true) => {
            Event::Key(msg, w.0 as u16, l.0 as u32, unsafe { GetMessageTime() }
                as u32)
        }
        WM_CHAR | WM_PASTE | WM_COMMAND | WM_LBUTTONDOWN | WM_LBUTTONUP | WM_KEYDOWN | WM_KEYUP => {
            #[cfg(test)]
            if matches!(msg, WM_LBUTTONDOWN | WM_KEYDOWN) {
                DISCARDED.with(|d| d.set(d.get() + 1));
            }
            return LRESULT(0);
        }
        _ => return unsafe { DefWindowProcW(hwnd, msg, w, l) },
    };
    EVENTS.with_borrow_mut(|q| {
        if q.len() > 256 {
            q.clear();
            q.push_back(Event::Exit);
        }
        q.push_back(event);
    });
    LRESULT(0)
}

pub fn light() -> bool {
    let mut value = 1u32;
    unsafe {
        let _ = RegGetValueW(
            HKEY_CURRENT_USER,
            w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"),
            w!("AppsUseLightTheme"),
            RRF_RT_REG_DWORD,
            None,
            Some((&raw mut value).cast()),
            Some(&mut 4),
        );
    }
    value != 0
}
pub fn reduced() -> bool {
    let mut enabled = 0i32;
    unsafe {
        let _ = SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION,
            0,
            Some((&raw mut enabled).cast()),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        );
    }
    enabled == 0
}
pub fn input_desktop() -> Result<bool> {
    let mut active = 0i32;
    unsafe {
        let desktop = GetThreadDesktop(GetCurrentThreadId())?;
        GetUserObjectInformationW(
            HANDLE(desktop.0),
            UOI_IO,
            Some((&raw mut active).cast()),
            4,
            None,
        )?;
    }
    Ok(active != 0)
}

pub struct Window(pub HWND);
impl Drop for Window {
    fn drop(&mut self) {
        unsafe {
            let _ = KillTimer(Some(self.0), 1);
            let _ = DestroyWindow(self.0);
        }
    }
}

impl Window {
    pub fn new() -> Result<Self> {
        unsafe {
            let name = w!("Hushkey.Route");
            let instance = HINSTANCE(GetModuleHandleW(None)?.0);
            let class = WNDCLASSW {
                lpfnWndProc: Some(proc),
                hInstance: instance,
                hCursor: LoadCursorW(None, IDC_ARROW)?,
                hIcon: LoadIconW(Some(instance), ICON).unwrap_or_default(),
                lpszClassName: name,
                ..Default::default()
            };
            if RegisterClassW(&class) == 0 {
                return Err(Error::from_thread());
            }
            let hwnd = CreateWindowExW(
                // Windows ignores a later wish to be on top from a program in the
                // background, and then the terminal covers the question.
                WS_EX_APPWINDOW | WS_EX_TOPMOST,
                name,
                w!("Hushkey"),
                WS_POPUP | WS_SYSMENU,
                0,
                0,
                1,
                1,
                None,
                None,
                Some(instance),
                None,
            )?;
            let corner = DWMWCP_ROUND;
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                (&raw const corner).cast(),
                4,
            );
            Ok(Self(hwnd))
        }
    }

    /// The screen it is on, without the taskbar.
    fn work_area(&self) -> Result<RECT> {
        let mut info = MONITORINFO {
            cbSize: size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        unsafe {
            let screen = MonitorFromWindow(self.0, MONITOR_DEFAULTTONEAREST);
            GetMonitorInfoW(screen, &mut info).ok()?;
        }
        Ok(info.rcWork)
    }

    /// The scale that Windows wants there, and the width and height it has.
    pub fn scale_and_room(&self) -> Result<(u32, (i32, i32))> {
        let area = self.work_area()?;
        let room = (area.right - area.left, area.bottom - area.top);
        Ok((unsafe { GetDpiForWindow(self.0) }, room))
    }

    pub fn arrange(&self, s: &Surface, first: bool) -> Result<()> {
        let a = self.work_area()?;
        unsafe {
            let (w, h) = (s.width as i32, s.height as i32);
            // Never approve a route with its evidence off screen.
            if w > a.right - a.left || h > a.bottom - a.top {
                return Err(fail());
            }
            let mut r = RECT::default();
            GetWindowRect(self.0, &mut r)?;
            let (x, y) = if first {
                ((a.left + a.right - w) / 2, (a.top + a.bottom - h) / 2)
            } else {
                (
                    r.left.clamp(a.left, a.right - w),
                    r.top.clamp(a.top, a.bottom - h),
                )
            };
            SetWindowPos(self.0, None, x, y, w, h, SWP_NOACTIVATE | SWP_NOZORDER)?;
            if first {
                let _ = ShowWindow(self.0, SW_SHOWNOACTIVATE);
            }
            Ok(())
        }
    }

    pub fn release_capture(&self) {
        unsafe {
            if GetCapture() == self.0 {
                let _ = ReleaseCapture();
            }
        }
    }

    pub fn present(&self, s: &Surface) -> Result<()> {
        let (w, h) = (s.width as i32, s.height as i32);
        unsafe {
            let dc = GetDC(Some(self.0));
            if dc.is_invalid() {
                return Err(fail());
            }
            let result = BitBlt(dc, 0, 0, w, h, Some(s.bitmap.dc), 0, 0, SRCCOPY);
            ReleaseDC(Some(self.0), dc);
            result
        }
    }
    pub fn announce(&self, text: &str) {
        unsafe {
            let _ = SetWindowTextW(self.0, &HSTRING::from(text));
            if !cfg!(test)
                && let Ok(provider) = UiaHostProviderFromHwnd(self.0)
            {
                let _ = UiaRaiseNotificationEvent(
                    &provider,
                    NotificationKind_Other,
                    NotificationProcessing_ImportantMostRecent,
                    &BSTR::from(text),
                    &BSTR::from("Hushkey"),
                );
            }
        }
    }
}

pub fn hit(s: &Surface, dpi: u32, x: i32, y: i32) -> Option<Action> {
    let dip = |px: i32| px as f32 * 96. / dpi as f32;
    s.hits
        .iter()
        .find(|(_, r)| (r.left..r.right).contains(&dip(x)) && (r.top..r.bottom).contains(&dip(y)))
        .map(|x| x.0)
}

pub fn down(key: VIRTUAL_KEY) -> bool {
    unsafe { GetAsyncKeyState(key.0 as i32) < 0 }
}
pub fn continuous(hwnd: HWND, s: &Surface, dpi: u32, hold: Hold) -> bool {
    unsafe {
        if GetForegroundWindow() != hwnd || !input_desktop().unwrap_or(false) {
            return false;
        }
        match hold.device {
            Device::Mouse => {
                let mut p = POINT::default();
                let button = if GetSystemMetrics(SM_SWAPBUTTON) != 0 {
                    VK_RBUTTON
                } else {
                    VK_LBUTTON
                };
                GetCapture() == hwnd
                    && down(button)
                    && GetCursorPos(&mut p).is_ok()
                    && WindowFromPoint(p) == hwnd
                    && ScreenToClient(hwnd, &mut p).as_bool()
                    && hit(s, dpi, p.x, p.y) == Some(hold.action)
            }
            Device::Key(key) => GetFocus() == hwnd && down(VIRTUAL_KEY(key)),
        }
    }
}

pub fn type_key(value: &mut Zeroizing<String>, key: u16, flags: u32) -> bool {
    if key == VK_BACK.0 {
        if down(VK_CONTROL) {
            value.zeroize();
        } else {
            value.pop();
        }
        return true;
    }
    let mut state = [0; 256];
    let mut chars = Zeroizing::new([0u16; 16]);
    let n = unsafe {
        if GetKeyboardState(&mut state).is_err() {
            return false;
        }
        ToUnicode(
            key as u32,
            (flags >> 16) & 255,
            Some(&state),
            &mut *chars,
            0,
        )
    };
    if n <= 0 {
        return false;
    }
    let Ok(s) = String::from_utf16(&chars[..n as usize]) else {
        return false;
    };
    let text = Zeroizing::new(s);
    if text.chars().any(char::is_control) || text.len() + value.len() > clip::LIMIT {
        return false;
    }
    value.push_str(&text);
    true
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::window::open::ask;
    use std::{os::windows::io::AsRawHandle, thread};

    #[test]
    fn native_popup_rejects_posted_input_on_noninteractive_desktop() {
        hidden(|| {
            let (r, _w) = std::io::pipe().unwrap();
            let reply = ask(
                &Sheet::Export {
                    export: "FAKE_KEY".into(),
                    then_hello: true,
                },
                HANDLE(r.as_raw_handle()),
            )
            .unwrap();
            assert_eq!(reply.0, Action::No);
            assert!(reply.1.is_empty());
        });
    }

    /// What a program can send to a window that is not its own.
    pub(crate) fn post_input(hwnd: HWND) -> Result<()> {
        unsafe {
            assert_ne!(GetForegroundWindow(), hwnd);
            assert!(IsWindowVisible(hwnd).as_bool());
            let style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE) as u32;
            assert!(style & WS_EX_TOPMOST.0 != 0, "another window may cover it");
            PostMessageW(Some(hwnd), WM_LBUTTONDOWN, WPARAM(1), LPARAM(0))?;
            PostMessageW(Some(hwnd), WM_KEYDOWN, WPARAM(32), LPARAM(0))?;
            PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0))
        }
    }

    pub(crate) fn hidden(test: impl FnOnce() + Send + 'static) {
        let name = HSTRING::from(format!("Hushkey-test-{}-{}", std::process::id(), now()));
        let desk = unsafe {
            CreateDesktopW(
                &name,
                None,
                None,
                DESKTOP_CONTROL_FLAGS(0),
                DESKTOP_CREATEWINDOW.0
                    | DESKTOP_READOBJECTS.0
                    | DESKTOP_WRITEOBJECTS.0
                    | DESKTOP_CREATEMENU.0,
                None,
            )
        }
        .unwrap();
        let raw = desk.0 as usize;
        let result = thread::spawn(move || {
            unsafe { SetThreadDesktop(HDESK(raw as *mut _)) }.unwrap();
            assert!(!input_desktop().unwrap());
            test();
            assert!(!input_desktop().unwrap());
            DISCARDED.with(|d| assert_eq!(d.get(), 2));
        })
        .join();
        unsafe { CloseDesktop(desk) }.unwrap();
        result.unwrap();
    }
}

#[cfg(test)]
thread_local! {static DISCARDED:std::cell::Cell<u32>=const{std::cell::Cell::new(0)};}
