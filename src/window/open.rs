//! One open window: what the person does in it, and the answer.

use super::{clip, control::*, desktop::*, model::*, paint::*, pipe, ui};
use windows::{
    Win32::{
        Foundation::*,
        System::{Com::*, SystemInformation::*},
        UI::{HiDpi::*, Input::KeyboardAndMouse::*, WindowsAndMessaging::*},
    },
    core::Result,
};
use zeroize::{Zeroize, Zeroizing};

type Reply = (Action, Zeroizing<String>);
fn no() -> Reply {
    (Action::No, Zeroizing::default())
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
    super::desktop::tests::post_input(open.window.0)?;
    loop {
        open.keep_time()?;
        let Some(event) = next_event().filter(|_| pipe::connected(input)) else {
            return Ok(no());
        };
        if let Some(reply) = open.handle(event)? {
            pipe::let_helper_follow(input);
            return Ok(reply);
        }
    }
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
    /// The answer, which stays on the window until this time, and until the
    /// hand has let go.
    done: Option<(Action, u64)>,
}

/// How long an answer stays on the window, and how long it waits for the hand.
const SHOWN: u64 = 360;
const HAND: u64 = 2000;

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
        let light = light();
        let (dpi, room) = window.scale_and_room()?;
        let (surface, dpi) = ui::render_to_fit(graphics, sheet, &control.frame, light, dpi, room)?;
        Ok(Self {
            sheet,
            graphics,
            surface,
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
        let moving = self.control.animating() || self.done.is_some();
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
                _ if clock >= end && (!hand_is_down() || clock >= end + HAND) => {
                    Ok(Some((action, std::mem::take(&mut self.value))))
                }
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
        if let Some(action) = action {
            self.act(action, clock);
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
        self.light = light();
        self.control.reduced = reduced();
        let frame = &self.control.frame;
        let (dpi, room) = self.window.scale_and_room()?;
        (self.surface, self.dpi) =
            ui::render_to_fit(self.graphics, self.sheet, frame, self.light, dpi, room)?;
        self.window.arrange(&self.surface, false)?;
        self.window.present(&self.surface)
    }

    fn interrupt(&mut self) -> Change {
        self.control.interrupt();
        Change::Look(None)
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
        let typing = self.sheet.takes_text();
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
        if matches!(self.sheet, Sheet::Code { .. }) {
            // Anything longer is no recovery code. It may be a key, and it stays hidden.
            let is_code = self.value.len() <= 32;
            let shown = if is_code {
                &self.value
            } else {
                "••••••••••••"
            };
            self.control.frame.code = shown.to_owned().into();
        }
        let frame = &mut self.control.frame;
        frame.filled = !self.value.is_empty();
        frame.focus = None;
        frame.notice = notice;
    }

    /// Does what the person chose. Anything this sheet does not offer is a no.
    fn act(&mut self, action: Action, clock: u64) {
        let answer = match (self.sheet, action) {
            (Sheet::Recovery { recovery }, Action::Copy) => {
                let copied = clip::copy(self.window.0, recovery).is_some();
                self.control.frame.copied = copied;
                self.control.frame.notice = match copied {
                    true => "",
                    false => "Clipboard unavailable. Write down the code or try again.",
                };
                return;
            }
            (Sheet::Add { .. } | Sheet::Code { .. }, Action::Paste) => return self.paste(),
            (Sheet::Ask(question), _) => {
                let expired = self.control.frame.expired;
                let answer = match action {
                    // Also Esc, and a No that came just too late.
                    Action::No | Action::Dismiss if expired => Action::Dismiss,
                    Action::Once if !expired => action,
                    Action::Project if question.project() => action,
                    _ => Action::No,
                };
                return self.settle(answer, clock);
            }
            (Sheet::Recovery { .. }, Action::Saved)
            | (Sheet::Undo { .. }, Action::Restore)
            | (Sheet::Account { .. }, Action::Account)
            | (Sheet::Delete { .. }, Action::Delete)
            | (Sheet::Export { .. }, Action::Export) => action,
            (_, Action::Add) if self.sheet.takes_text() && !self.value.is_empty() => action,
            _ => Action::No,
        };
        self.done = Some((answer, clock));
    }

    fn paste(&mut self) {
        if let Some(text) = clip::paste(self.window.0) {
            self.value = text;
            self.filled(match self.sheet {
                Sheet::Code { .. } => "Pasted. Choose Open vault.",
                _ => "Pasted. Choose Add key to save it.",
            });
        } else {
            self.value.zeroize();
            self.control.frame.filled = false;
            self.control.frame.notice = "Paste one line of text, or type it here.";
        }
    }

    /// Shows the answer for a moment, so that the person sees what they chose.
    fn settle(&mut self, action: Action, clock: u64) {
        self.control.interrupt();
        let frame = &mut self.control.frame;
        frame.result = Some(action);
        frame.notice = "";
        if !matches!(action, Action::No | Action::Dismiss) {
            frame.pressed = Some(action);
            frame.progress = 1.;
        }
        self.window.release_capture();
        self.done = Some((action, clock + SHOWN));
    }
}

/// Whether the key or button that chose may still be down. Windows would give
/// its repeats to the window that comes next, which may be a terminal.
fn hand_is_down() -> bool {
    [VK_LBUTTON, VK_RBUTTON, VK_RETURN, VK_SPACE, VK_ESCAPE]
        .into_iter()
        .any(down)
}
