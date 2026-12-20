//! The window that Windows Hello appears over.
//!
//! The helper has none of its own, so the prompt belongs to the window that the
//! person is looking at. Windows does not allow that for a window with more
//! rights, such as an administrator's terminal. The prompt then opens behind it,
//! where nobody sees it. For that case, Hushkey puts an invisible window on top.

use std::ptr::{null, null_mut};
use std::sync::mpsc;
use std::thread::JoinHandle;

use windows_sys::Win32::Foundation::{HWND, RECT};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DestroyWindow, DispatchMessageW, GetDesktopWindow, GetForegroundWindow,
    GetMessageW, GetWindowRect, GetWindowThreadProcessId, MSG, PostThreadMessageW, SW_SHOWNA,
    SetForegroundWindow, ShowWindow, WM_QUIT, WS_EX_LAYERED, WS_EX_TOOLWINDOW, WS_EX_TOPMOST,
    WS_POPUP,
};
use windows_sys::w;

use crate::{harden, who};

pub struct Front {
    window: isize,
    own: Option<(u32, JoinHandle<()>)>,
}

impl Front {
    pub fn new() -> Self {
        // SAFETY: the call only reads a number.
        let window = unsafe { GetForegroundWindow() };
        match can_own_a_prompt(window) {
            true => Self {
                window: window as isize,
                own: None,
            },
            false => Self::on_top_of(window),
        }
    }

    pub fn window(&self) -> isize {
        self.window
    }

    /// The thread that makes a window has to answer its messages. The one that
    /// asks Windows Hello waits for the person instead.
    fn on_top_of(behind: HWND) -> Self {
        let behind = behind as isize;
        let (tell, told) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            // SAFETY: the window and its messages stay on this thread.
            unsafe {
                let mut at = RECT::default();
                if GetWindowRect(behind as HWND, &mut at) == 0 {
                    GetWindowRect(GetDesktopWindow(), &mut at);
                }
                let window = CreateWindowExW(
                    // Nothing is ever drawn into a layered window like this one.
                    WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_LAYERED,
                    w!("STATIC"),
                    w!("Hushkey"),
                    WS_POPUP,
                    i32::midpoint(at.left, at.right),
                    i32::midpoint(at.top, at.bottom),
                    1,
                    1,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null(),
                );
                if !window.is_null() {
                    ShowWindow(window, SW_SHOWNA);
                    // The command or the window before this one allowed it, so that
                    // the person can type at once.
                    if !cfg!(test) {
                        SetForegroundWindow(window);
                    }
                }
                let _ = tell.send((window as isize, GetCurrentThreadId()));
                let mut message = MSG::default();
                while !window.is_null() && GetMessageW(&mut message, null_mut(), 0, 0) > 0 {
                    DispatchMessageW(&message);
                }
                DestroyWindow(window);
            }
        });
        match told.recv() {
            Ok((window, id)) if window != 0 => Self {
                window,
                own: Some((id, thread)),
            },
            _ => Self {
                // SAFETY: the call only reads a number.
                window: unsafe { GetDesktopWindow() } as isize,
                own: None,
            },
        }
    }
}

impl Drop for Front {
    fn drop(&mut self) {
        if let Some((id, thread)) = self.own.take() {
            // SAFETY: the thread runs until it gets this message.
            unsafe { PostThreadMessageW(id, WM_QUIT, 0, 0) };
            let _ = thread.join();
        }
    }
}

/// Not for a window whose program has more rights, or cannot be looked at.
fn can_own_a_prompt(window: HWND) -> bool {
    let mut id = 0;
    // SAFETY: the call writes one number.
    unsafe { GetWindowThreadProcessId(window, &mut id) };
    let theirs = who::Process::open(id).and_then(|process| harden::level(&process));
    theirs.is_some_and(|theirs| harden::own_level().is_some_and(|own| theirs <= own))
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GWL_EXSTYLE, GetWindowLongPtrW, IsWindow, IsWindowVisible,
    };

    #[test]
    fn an_own_window_is_on_top_and_goes_away() {
        let front = Front::on_top_of(null_mut());
        assert!(front.own.is_some() && can_own_a_prompt(front.window as HWND));
        let window = front.window as HWND;
        unsafe {
            assert_ne!(IsWindowVisible(window), 0);
            let style = GetWindowLongPtrW(window, GWL_EXSTYLE) as u32;
            assert_ne!(style & WS_EX_TOPMOST, 0);
            assert_ne!(window, GetForegroundWindow(), "a test takes no one's focus");
            drop(front);
            assert_eq!(IsWindow(window), 0);
        }
    }

    #[test]
    fn no_window_can_own_no_prompt() {
        assert!(!can_own_a_prompt(null_mut()));
    }
}
