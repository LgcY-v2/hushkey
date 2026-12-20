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
    let graphics = Graphics::new()?;
    if cfg!(test) && input_desktop()? {
        return Err(fail());
    }
    let mut open = Open::new(sheet, &graphics, started)?;
    if !pipe::connected(input) {
        return Ok(no());
    }
    open.show()?;
    #[cfg(test)]
    tests::post_input(open.window.0)?;
    loop {
        open.keep_time()?;
        let Some(event) = EVENTS.with_borrow_mut(VecDeque::pop_front) else {
            if !next_message() {
                return Ok(no());
            }
            continue;
        };
        if !pipe::connected(input) {
            return Ok(no());
        }
        if let Some(reply) = open.handle(event)? {
            return Ok(reply);
        }
    }
}

/// Waits for a message and passes it on. False once there will be no more.
fn next_message() -> bool {
    let mut msg = MSG::default();
    unsafe {
        if GetMessageW(&mut msg, None, 0, 0).0 <= 0 {
            return false;
        }
        // A timer with an address calls it. Nobody here makes one.
        if msg.message != WM_TIMER || msg.lParam.0 == 0 {
            DispatchMessageW(&msg);
        }
    }
    true
}

/// What an event did to the window.
enum Change {
    Nothing,
    /// It looks different, and the person may have chosen something.
    Look(Option<Action>),
}

/// An open window and everything the person did in it.
struct Open<'a> {
    sheet: &'a Sheet,
    graphics: &'a Graphics,
    surface: Surface<'a>,
    window: Window,
    dpi: u32,
    light: bool,
    timer: u32,
    control: Control,
    value: Zeroizing<String>,
    /// When the question was asked, and when the window appeared.
    started: u64,
    opened: u64,
    /// The answer, which stays on the window until this time.
    done: Option<(Action, u64)>,
}

impl<'a> Open<'a> {
    fn new(sheet: &'a Sheet, graphics: &'a Graphics, started: u64) -> Result<Self> {
        let time = unsafe { GetLocalTime() };
        let mut control = Control::default();
        control.reduced = reduced();
        control.frame.time = format!("{:02}:{:02}", time.wHour, time.wMinute);
        let window = Window::new()?;
        if matches!(sheet, Sheet::Recovery { .. }) {
            // An agent that takes pictures of the screen must not read the code.
            unsafe { SetWindowDisplayAffinity(window.0, WDA_EXCLUDEFROMCAPTURE)? };
        }
        let dpi = unsafe { GetDpiForWindow(window.0) };
        let light = light();
        Ok(Self {
            sheet,
            graphics,
            surface: ui::render(graphics, sheet, &control.frame, light, dpi)?,
            window,
            dpi,
            light,
            timer: 0,
            control,
            value: Zeroizing::new(String::with_capacity(clip::LIMIT)),
            started,
            opened: 0,
            done: None,
        })
    }

    fn show(&mut self) -> Result<()> {
        self.window.arrange(&self.surface, true)?;
        self.window.present(&self.surface)?;
        self.opened = now();
        self.window.announce(&self.sheet.announcement(false));
        Ok(())
    }

    /// Ticks fast while something moves, and slowly to notice a closed pipe.
    fn keep_time(&mut self) -> Result<()> {
        let moving = self.control.animating() && self.control.frame.result.is_none();
        let interval = if moving { 16 } else { 120 };
        if interval != self.timer {
            self.timer = interval;
            if unsafe { SetTimer(Some(self.window.0), 1, interval, None) } == 0 {
                return Err(fail());
            }
        }
        Ok(())
    }

    /// Returns the reply once there is one.
    fn handle(&mut self, event: Event) -> Result<Option<Reply>> {
        let clock = now();
        if let Some((action, end)) = self.done {
            return match event {
                _ if clock >= end => Ok(Some(self.reply(action))),
                Event::Exit => Ok(Some(no())),
                Event::Paint => self.window.present(&self.surface).map(|()| None),
                _ => Ok(None),
            };
        }
        let waited = clock.saturating_sub(self.started);
        let change = match event {
            Event::Exit => return Ok(Some(no())),
            _ if matches!(self.sheet, Sheet::Ask(_)) && self.control.expire(waited) => {
                self.refresh()?;
                self.window.announce(&self.sheet.announcement(true));
                return Ok(None);
            }
            Event::Refresh => return self.refresh().map(|()| None),
            Event::Paint => return self.window.present(&self.surface).map(|()| None),
            Event::Cancel if self.control.hold.is_none() => Change::Nothing,
            Event::Lost | Event::Cancel => self.interrupt(),
            Event::Tick => self.tick(clock),
            Event::Pointer(msg, x, y, stamp) => self.pointer(msg, x, y, stamp, clock),
            Event::Key(msg, key, flags, stamp) => self.key(msg, key, flags, stamp, clock),
        };
        let Change::Look(action) = change else {
            return Ok(None);
        };
        if self.control.hold.is_none() {
            self.window.release_capture();
        }
        if let Some(action) = action
            && let Some(reply) = self.act(action, clock)
        {
            return Ok(Some(reply));
        }
        let frame = &self.control.frame;
        ui::redraw(&mut self.surface, self.sheet, frame, self.light, self.dpi)?;
        self.window.present(&self.surface)?;
        Ok(None)
    }

    /// Measures and draws everything again. A hold does not survive it.
    fn refresh(&mut self) -> Result<()> {
        self.control.interrupt();
        self.window.release_capture();
        self.dpi = unsafe { GetDpiForWindow(self.window.0) };
        self.light = light();
        self.control.reduced = reduced();
        let frame = &self.control.frame;
        self.surface = ui::render(self.graphics, self.sheet, frame, self.light, self.dpi)?;
        self.window.arrange(&self.surface, false)?;
        self.window.present(&self.surface)
    }

    fn interrupt(&mut self) -> Change {
        self.control.interrupt();
        Change::Look(None)
    }

    fn reply(&mut self, action: Action) -> Reply {
        (action, std::mem::take(&mut self.value))
    }

    fn age(&self, clock: u64) -> u64 {
        clock.saturating_sub(self.opened)
    }

    /// Whether input from `stamp` is recent, and made while the person could
    /// see this window in front.
    fn ready(&self, stamp: u32, keyboard: bool, clock: u64) -> bool {
        let lag = (clock as u32).wrapping_sub(stamp);
        let age = self.age(clock).saturating_sub(lag as u64);
        lag < 250
            && self.control.ready(age, keyboard)
            && unsafe { GetForegroundWindow() == self.window.0 }
            && input_desktop().unwrap_or(false)
    }

    fn tick(&mut self, clock: u64) -> Change {
        if self.control.clicked && !input_desktop().unwrap_or(false) {
            self.control.interrupt();
        } else if !self.control.animating() {
            return Change::Nothing;
        }
        let (window, surface, dpi) = (self.window.0, &self.surface, self.dpi);
        let hold = self.control.hold;
        let held = hold.is_none_or(|hold| continuous(window, surface, dpi, hold));
        Change::Look(self.control.tick(self.age(clock), held))
    }

    fn pointer(&mut self, msg: u32, x: i32, y: i32, stamp: u32, clock: u64) -> Change {
        let target = hit(&self.surface, self.dpi, x, y);
        let age = self.age(clock);
        let mouse = |hold: Hold| hold.device == Device::Mouse;
        let holding = self.control.hold.is_some_and(mouse);
        match msg {
            WM_MOUSEMOVE => {
                if holding && target != self.control.frame.pressed {
                    self.control.release(age);
                } else if self.control.frame.hover == target {
                    return Change::Nothing;
                }
                self.control.frame.hover = target;
            }
            WM_LBUTTONUP if holding => self.control.release(age),
            WM_LBUTTONDOWN if self.ready(stamp, false, clock) => {
                if self.control.hold.is_some() {
                    self.control.interrupt();
                }
                self.control.clicked = true;
                self.control.frame.focus = None;
                let action = target.and_then(|a| self.control.press(Device::Mouse, a, age));
                if self.control.hold.is_some_and(mouse) {
                    unsafe { SetCapture(self.window.0) };
                }
                return Change::Look(action);
            }
            _ => return Change::Nothing,
        }
        Change::Look(None)
    }

    fn key(&mut self, msg: u32, key: u16, flags: u32, stamp: u32, clock: u64) -> Change {
        let age = self.age(clock);
        if msg == WM_KEYUP {
            let this = |hold: Hold| hold.device == Device::Key(key);
            if !self.control.hold.is_some_and(this) {
                return Change::Nothing;
            }
            self.control.release(age);
            return Change::Look(None);
        }
        let repeated = flags & (1 << 30) != 0;
        if repeated || !self.ready(stamp, true, clock) {
            return Change::Nothing;
        }
        let typing = matches!(self.sheet, Sheet::Add { .. });
        match (VIRTUAL_KEY(key), self.control.frame.focus) {
            (VK_ESCAPE, _) => return Change::Look(Some(Action::No)),
            (VK_TAB, _) => self.focus_next(),
            (VK_SPACE | VK_RETURN, Some(focus)) => {
                return Change::Look(self.control.press(Device::Key(key), focus, age));
            }
            (VK_V, _) if typing && down(VK_CONTROL) => return Change::Look(Some(Action::Paste)),
            _ if typing => {
                if type_key(&mut self.value, key, flags) {
                    self.filled("");
                }
            }
            _ => return Change::Nothing,
        }
        Change::Look(None)
    }

    fn focus_next(&mut self) {
        let actions: Vec<_> = self.surface.hits.iter().map(|hit| hit.0).collect();
        self.control.tab(&actions, down(VK_SHIFT));
        let frame = &self.control.frame;
        let choices = frame.choices(self.sheet);
        if let Some((_, title, sub)) = choices.iter().find(|c| Some(c.0) == frame.focus) {
            self.window.announce(&format!("{title}. {sub}"));
        }
    }

    /// The field for a key changed.
    fn filled(&mut self, notice: &'static str) {
        let frame = &mut self.control.frame;
        frame.filled = !self.value.is_empty();
        frame.focus = None;
        frame.notice = notice;
    }

    /// Does what the person chose. Anything this sheet does not offer is a no.
    fn act(&mut self, action: Action, clock: u64) -> Option<Reply> {
        match (self.sheet, action) {
            (Sheet::Recovery { recovery }, Action::Copy) => {
                let copied = clip::copy(self.window.0, recovery).is_some();
                self.control.frame.copied = copied;
                self.control.frame.notice = match copied {
                    true => "",
                    false => "Clipboard unavailable. Write down the code or try again.",
                };
                None
            }
            (Sheet::Add { .. }, Action::Paste) => {
                self.paste();
                None
            }
            (Sheet::Ask(question), _) => {
                let offered = match action {
                    Action::No => true,
                    Action::Once => !self.control.frame.expired,
                    Action::Project => question.project(),
                    _ => false,
                };
                if !offered {
                    return Some(no());
                }
                self.settle(action, clock);
                None
            }
            (Sheet::Recovery { .. }, Action::Saved)
            | (Sheet::Undo { .. }, Action::Restore)
            | (Sheet::Account { .. }, Action::Account)
            | (Sheet::Delete { .. }, Action::Delete)
            | (Sheet::Export { .. }, Action::Export) => Some(self.reply(action)),
            (Sheet::Add { .. }, Action::Add) if !self.value.is_empty() => Some(self.reply(action)),
            _ => Some(no()),
        }
    }

    fn paste(&mut self) {
        if let Some(text) = clip::paste(self.window.0) {
            self.value = text;
            self.filled("Pasted. Choose Add key to save it.");
        } else {
            self.value.zeroize();
            self.control.frame.filled = false;
            self.control.frame.notice = "Paste one line of text, or type the key here.";
        }
    }

    /// Shows the answer for a moment, so that the person sees what they chose.
    fn settle(&mut self, action: Action, clock: u64) {
        self.control.interrupt();
        let frame = &mut self.control.frame;
        frame.result = Some(action);
        frame.notice = "";
        if action != Action::No {
            frame.pressed = Some(action);
            frame.progress = 1.;
        }
        self.window.release_capture();
        self.done = Some((action, clock + 360));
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

    /// What a program can send to a window that is not its own.
    pub(super) fn post_input(hwnd: HWND) -> Result<()> {
        unsafe {
            assert_ne!(GetForegroundWindow(), hwnd);
            assert!(IsWindowVisible(hwnd).as_bool());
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
