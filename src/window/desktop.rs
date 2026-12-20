use super::{clip, control::*, model::*, paint::*, pipe, ui};
use std::cell::RefCell;
use std::collections::VecDeque;
use windows::{
    Win32::{
        Foundation::*,
        Graphics::{Dwm::*, Gdi::*},
        System::{
            Com::*, LibraryLoader::GetModuleHandleW, Registry::*, StationsAndDesktops::*,
            SystemInformation::*, Threading::GetCurrentThreadId,
        },
        UI::{
            Accessibility::*,
            HiDpi::*,
            Input::{KeyboardAndMouse::*, *},
            WindowsAndMessaging::*,
        },
    },
    core::{BSTR, Error, HSTRING, Result, w},
};
use zeroize::{Zeroize, Zeroizing};

type Reply = (Action, Zeroizing<String>);
fn no() -> Reply {
    (Action::No, Zeroizing::default())
}
fn fail() -> Error {
    Error::from_hresult(E_FAIL)
}
fn now() -> u64 {
    unsafe { GetTickCount64() }
}

enum Event {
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

fn light() -> bool {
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
fn reduced() -> bool {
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
fn input_desktop() -> Result<bool> {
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

struct Window(HWND);
impl Drop for Window {
    fn drop(&mut self) {
        unsafe {
            let _ = KillTimer(Some(self.0), 1);
            let _ = DestroyWindow(self.0);
        }
    }
}

impl Window {
    fn new() -> Result<Self> {
        unsafe {
            let name = w!("Hushkey.Route");
            let instance = HINSTANCE(GetModuleHandleW(None)?.0);
            let class = WNDCLASSW {
                lpfnWndProc: Some(proc),
                hInstance: instance,
                hCursor: LoadCursorW(None, IDC_ARROW)?,
                lpszClassName: name,
                ..Default::default()
            };
            if RegisterClassW(&class) == 0 {
                return Err(Error::from_thread());
            }
            let hwnd = CreateWindowExW(
                WS_EX_APPWINDOW,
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

    fn arrange(&self, s: &Surface, first: bool) -> Result<()> {
        unsafe {
            let mut info = MONITORINFO {
                cbSize: size_of::<MONITORINFO>() as u32,
                ..Default::default()
            };
            GetMonitorInfoW(
                MonitorFromWindow(self.0, MONITOR_DEFAULTTONEAREST),
                &mut info,
            )
            .ok()?;
            let a = info.rcWork;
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
            SetWindowPos(self.0, Some(HWND_TOPMOST), x, y, w, h, SWP_NOACTIVATE)?;
            if first {
                let _ = ShowWindow(self.0, SW_SHOWNOACTIVATE);
            }
            Ok(())
        }
    }

    fn release_capture(&self) {
        unsafe {
            if GetCapture() == self.0 {
                let _ = ReleaseCapture();
            }
        }
    }

    fn present(&self, s: &Surface) -> Result<()> {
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
    fn announce(&self, text: &str) {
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

fn hit(s: &Surface, dpi: u32, x: i32, y: i32) -> Option<Action> {
    let dip = |px: i32| px as f32 * 96. / dpi as f32;
    s.hits
        .iter()
        .find(|(_, r)| (r.left..r.right).contains(&dip(x)) && (r.top..r.bottom).contains(&dip(y)))
        .map(|x| x.0)
}

fn down(key: VIRTUAL_KEY) -> bool {
    unsafe { GetAsyncKeyState(key.0 as i32) < 0 }
}
fn continuous(hwnd: HWND, s: &Surface, dpi: u32, hold: Hold) -> bool {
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

fn type_key(value: &mut Zeroizing<String>, key: u16, flags: u32) -> bool {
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

pub fn ask(sheet: &Sheet, input: HANDLE) -> Result<Reply> {
    let started = now();
    unsafe {
        let previous = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
        let reply = run(sheet, input, started);
        CoUninitialize();
        let _ = SetThreadDpiAwarenessContext(previous);
        reply
    }
}

fn run(sheet: &Sheet, input: HANDLE, started: u64) -> Result<Reply> {
    let time = unsafe { GetLocalTime() };
    let mut c = Control::default();
    c.reduced = reduced();
    c.frame.time = format!("{:02}:{:02}", time.wHour, time.wMinute);
    let mut value = Zeroizing::new(String::with_capacity(clip::LIMIT));
    let g = Graphics::new()?;
    if cfg!(test) && input_desktop()? {
        return Err(fail());
    }
    let win = Window::new()?;
    let hwnd = win.0;
    if matches!(sheet, Sheet::Recovery { .. }) {
        // An agent that takes pictures of the screen must not read the code.
        unsafe { SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)? };
    }
    let mut dpi = unsafe { GetDpiForWindow(hwnd) };
    let mut day = light();
    let mut s = ui::render(&g, sheet, &c.frame, day, dpi)?;
    if !pipe::connected(input) {
        return Ok(no());
    }
    win.arrange(&s, true)?;
    win.present(&s)?;
    let opened = now();
    win.announce(&sheet.announcement(false));
    let mut timer = 0;
    let mut done = None;
    #[cfg(test)]
    unsafe {
        assert_ne!(GetForegroundWindow(), hwnd);
        assert!(IsWindowVisible(hwnd).as_bool());
        PostMessageW(Some(hwnd), WM_LBUTTONDOWN, WPARAM(1), LPARAM(0))?;
        PostMessageW(Some(hwnd), WM_KEYDOWN, WPARAM(32), LPARAM(0))?;
        PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0))?;
    }
    loop {
        let interval = if c.animating() && c.frame.result.is_none() {
            16
        } else {
            120
        };
        if interval != timer {
            timer = interval;
            if unsafe { SetTimer(Some(hwnd), 1, timer, None) } == 0 {
                return Err(fail());
            }
        }
        let Some(event) = EVENTS.with_borrow_mut(VecDeque::pop_front) else {
            let mut msg = MSG::default();
            unsafe {
                if GetMessageW(&mut msg, None, 0, 0).0 <= 0 {
                    return Ok(no());
                }
                if msg.message != WM_TIMER || msg.lParam.0 == 0 {
                    DispatchMessageW(&msg);
                }
            }
            continue;
        };
        let clock = now();
        let age = clock.saturating_sub(opened);
        if !pipe::connected(input) {
            return Ok(no());
        }
        if let Some((action, end)) = done {
            if clock >= end {
                return Ok((action, value));
            }
            if matches!(event, Event::Exit) {
                return Ok(no());
            }
            if matches!(event, Event::Paint) {
                win.present(&s)?;
            }
            continue;
        }
        let expired = matches!(sheet, Sheet::Ask(_)) && c.expire(clock.saturating_sub(started));
        let refresh = matches!(event, Event::Refresh);
        if matches!(event, Event::Exit) {
            return Ok(no());
        }
        if expired || refresh {
            c.interrupt();
            win.release_capture();
            dpi = unsafe { GetDpiForWindow(hwnd) };
            day = light();
            c.reduced = reduced();
            s = ui::render(&g, sheet, &c.frame, day, dpi)?;
            win.arrange(&s, false)?;
            win.present(&s)?;
            if expired {
                win.announce(&sheet.announcement(true));
            }
            continue;
        }
        let ready = |stamp: u32, keyboard: bool, c: &Control| {
            let lag = (clock as u32).wrapping_sub(stamp);
            lag < 250
                && c.ready(age.saturating_sub(lag as u64), keyboard)
                && unsafe { GetForegroundWindow() == hwnd }
                && input_desktop().unwrap_or(false)
        };
        let mut action = None;
        match event {
            Event::Paint => {
                win.present(&s)?;
                continue;
            }
            Event::Refresh | Event::Exit => unreachable!(),
            Event::Lost => c.interrupt(),
            Event::Cancel => {
                if c.hold.is_none() {
                    continue;
                }
                c.interrupt()
            }
            Event::Tick => {
                if c.clicked && !input_desktop().unwrap_or(false) {
                    c.interrupt();
                } else if !c.animating() {
                    continue;
                }
                let active = c.hold.is_none_or(|h| continuous(hwnd, &s, dpi, h));
                action = c.tick(age, active);
            }
            Event::Pointer(msg, x, y, stamp) => {
                let target = hit(&s, dpi, x, y);
                let holding = c.hold.is_some_and(|h| h.device == Device::Mouse);
                if msg == WM_MOUSEMOVE {
                    if holding && target != c.frame.pressed {
                        c.release(age);
                    } else if c.frame.hover == target {
                        continue;
                    }
                    c.frame.hover = target;
                } else if msg == WM_LBUTTONUP {
                    if !holding {
                        continue;
                    }
                    c.release(age);
                } else if ready(stamp, false, &c) {
                    if c.hold.is_some() {
                        c.interrupt();
                    }
                    c.clicked = true;
                    c.frame.focus = None;
                    if let Some(a) = target {
                        action = c.press(Device::Mouse, a, age);
                        if c.hold.is_some_and(|h| h.device == Device::Mouse) {
                            unsafe {
                                SetCapture(hwnd);
                            }
                        }
                    }
                } else {
                    continue;
                }
            }
            Event::Key(msg, key, flags, stamp) => {
                if msg == WM_KEYUP {
                    if !c.hold.is_some_and(|h| h.device == Device::Key(key)) {
                        continue;
                    }
                    c.release(age);
                } else if ready(stamp, true, &c) && flags & (1 << 30) == 0 {
                    match VIRTUAL_KEY(key) {
                        VK_ESCAPE => action = Some(Action::No),
                        VK_TAB => {
                            let actions: Vec<_> = s.hits.iter().map(|a| a.0).collect();
                            c.tab(&actions, down(VK_SHIFT));
                            if let Some((_, title, sub)) = c
                                .frame
                                .choices(sheet)
                                .iter()
                                .find(|a| Some(a.0) == c.frame.focus)
                            {
                                win.announce(&format!("{title}. {sub}"));
                            }
                        }
                        VK_SPACE | VK_RETURN if c.frame.focus.is_some() => {
                            action = c.press(Device::Key(key), c.frame.focus.unwrap(), age);
                        }
                        VK_V if down(VK_CONTROL) && matches!(sheet, Sheet::Add { .. }) => {
                            action = Some(Action::Paste)
                        }
                        _ if matches!(sheet, Sheet::Add { .. }) => {
                            if type_key(&mut value, key, flags) {
                                c.frame.filled = !value.is_empty();
                                c.frame.focus = None;
                                c.frame.notice = "";
                            }
                        }
                        _ => continue,
                    }
                } else {
                    continue;
                }
            }
        }
        if c.hold.is_none() {
            win.release_capture();
        }
        if let Some(a) = action {
            match (sheet, a) {
                (Sheet::Recovery { recovery }, Action::Copy) => {
                    c.frame.notice = "";
                    c.frame.copied = clip::copy(hwnd, recovery).is_some();
                    if !c.frame.copied {
                        c.frame.notice = "Clipboard unavailable. Write down the code or try again.";
                    }
                }
                (Sheet::Add { .. }, Action::Paste) => {
                    if let Some(paste) = clip::paste(hwnd) {
                        value = paste;
                        c.frame.filled = true;
                        c.frame.focus = None;
                        c.frame.notice = "Pasted. Choose Add key to save it.";
                    } else {
                        value.zeroize();
                        c.frame.filled = false;
                        c.frame.notice = "Paste one line of text, or type the key here.";
                    }
                }
                (Sheet::Ask(q), Action::No | Action::Once | Action::Project) => {
                    if a != Action::No
                        && !matches!(a,Action::Once if !c.frame.expired)
                        && !(a == Action::Project && q.project())
                    {
                        return Ok(no());
                    }
                    c.interrupt();
                    c.frame.result = Some(a);
                    c.frame.notice = "";
                    if a != Action::No {
                        c.frame.pressed = Some(a);
                        c.frame.progress = 1.;
                    }
                    win.release_capture();
                    done = Some((a, clock + 360));
                }
                (Sheet::Recovery { .. }, Action::Saved)
                | (Sheet::Undo { .. }, Action::Restore)
                | (Sheet::Account { .. }, Action::Account)
                | (Sheet::Delete { .. }, Action::Delete)
                | (Sheet::Export { .. }, Action::Export) => return Ok((a, value)),
                (Sheet::Add { .. }, Action::Add) if !value.is_empty() => return Ok((a, value)),
                _ => return Ok(no()),
            }
        }
        ui::redraw(&mut s, sheet, &c.frame, day, dpi)?;
        win.present(&s)?;
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::{os::windows::io::AsRawHandle, thread};

    #[test]
    fn native_popup_rejects_posted_input_on_noninteractive_desktop() {
        hidden(|| {
            let (r, _w) = std::io::pipe().unwrap();
            let reply = ask(
                &Sheet::Export {
                    export: "FAKE_KEY".into(),
                },
                HANDLE(r.as_raw_handle()),
            )
            .unwrap();
            assert_eq!(reply.0, Action::No);
            assert!(reply.1.is_empty());
        });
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
