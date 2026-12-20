use super::model::*;
use windows::Win32::UI::Input::*;

const DELAY: u64 = 400;
const HOLD: u64 = 650;
const TIMEOUT: u64 = 60_000;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Device {
    Mouse,
    Key(u16),
}

pub fn trusted(source: INPUT_MESSAGE_SOURCE, keyboard: bool) -> bool {
    source.originId == IMO_HARDWARE
        && if keyboard {
            source.deviceType == IMDT_KEYBOARD
        } else {
            matches!(
                source.deviceType,
                IMDT_MOUSE | IMDT_TOUCH | IMDT_PEN | IMDT_TOUCHPAD
            )
        }
}

#[derive(Clone, Copy)]
pub struct Hold {
    pub device: Device,
    pub action: Action,
    start: u64,
    last: u64,
}

#[derive(Default)]
pub struct Control {
    pub frame: Frame,
    pub hold: Option<Hold>,
    pub clicked: bool,
    pub reduced: bool,
    returning: Option<(u64, f32)>,
}

impl Control {
    pub fn ready(&self, age: u64, keyboard: bool) -> bool {
        age >= DELAY && (!keyboard || self.clicked) && self.frame.result.is_none()
    }

    pub fn interrupt(&mut self) {
        self.hold = None;
        self.returning = None;
        self.frame.progress = 0.;
        self.frame.pressed = None;
        self.frame.focus = None;
        self.frame.hover = None;
        self.clicked = false;
    }

    pub fn expire(&mut self, age: u64) -> bool {
        if age < TIMEOUT || self.frame.expired || self.frame.result.is_some() {
            return false;
        }
        self.interrupt();
        self.frame.expired = true;
        self.frame.notice = "";
        true
    }

    pub fn tab(&mut self, actions: &[Action], back: bool) {
        if actions.is_empty() || self.hold.is_some() {
            return;
        }
        let current = actions.iter().position(|a| Some(*a) == self.frame.focus);
        let next = match (current, back) {
            (None, false) => 0,
            (None, true) => actions.len() - 1,
            (Some(i), true) => (i + actions.len() - 1) % actions.len(),
            (Some(i), false) => (i + 1) % actions.len(),
        };
        self.frame.focus = Some(actions[next]);
    }

    pub fn press(&mut self, device: Device, action: Action, age: u64) -> Option<Action> {
        if !self.ready(age, device != Device::Mouse)
            || self.hold.is_some()
            || !self.frame.enabled(action)
            || (action == Action::Once && self.frame.expired)
        {
            return None;
        }
        self.frame.notice = "";
        self.returning = None;
        self.frame.progress = 0.;
        self.frame.pressed = None;
        if !action.hold() {
            return Some(action);
        }
        self.frame.pressed = Some(action);
        self.hold = Some(Hold {
            device,
            action,
            start: age,
            last: age,
        });
        None
    }

    pub fn release(&mut self, age: u64) {
        if self.hold.take().is_none() {
            return;
        }
        self.frame.notice = "Keep holding to allow.";
        if !self.reduced && self.frame.progress > 0. {
            self.returning = Some((age, self.frame.progress));
        } else {
            self.frame.pressed = None;
            self.frame.progress = 0.;
        }
    }

    pub fn animating(&self) -> bool {
        self.hold.is_some() || self.returning.is_some()
    }

    pub fn tick(&mut self, age: u64, continuous: bool) -> Option<Action> {
        if let Some((start, p)) = self.returning {
            let left = 1. - age.saturating_sub(start) as f32 / 260.;
            if left <= 0. {
                self.returning = None;
                self.frame.pressed = None;
                self.frame.progress = 0.;
            } else {
                self.frame.progress = p * left * left;
            }
        }
        let hold = self.hold.as_mut()?;
        // Never credit a suspended or blocked message pump for a completed hold.
        if !continuous || age.saturating_sub(hold.last) > 160 {
            self.interrupt();
            return None;
        }
        hold.last = age;
        let elapsed = age.saturating_sub(hold.start);
        if elapsed >= HOLD {
            self.frame.progress = 1.;
            return self.hold.take().map(|h| h.action);
        }
        if self.reduced {
            self.frame.notice = "Keep holding to allow.";
        } else {
            self.frame.progress = elapsed as f32 / HOLD as f32;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::*;
    #[test]
    fn hardware_and_device_must_agree() {
        for source in [IMO_INJECTED, IMO_UNAVAILABLE, IMO_SYSTEM, IMO_HARDWARE] {
            for device in [IMDT_KEYBOARD, IMDT_MOUSE, IMDT_UNAVAILABLE] {
                let s = INPUT_MESSAGE_SOURCE {
                    deviceType: device,
                    originId: source,
                };
                assert_eq!(
                    trusted(s, true),
                    source == IMO_HARDWARE && device == IMDT_KEYBOARD
                );
                assert_eq!(
                    trusted(s, false),
                    source == IMO_HARDWARE && device == IMDT_MOUSE
                );
            }
        }
    }
    #[test]
    fn both_timing_boundaries_and_no() {
        let mut c = Control::default();
        for a in [No, Once, Project, Export, Delete, Copy, Paste, Add, Saved] {
            assert_eq!(c.press(Device::Mouse, a, 399), None);
            assert!(c.hold.is_none());
        }
        assert_eq!(c.press(Device::Mouse, No, 400), Some(No));
        assert_eq!(c.press(Device::Mouse, Once, 400), None);
        for age in 400..1050 {
            assert_eq!(c.tick(age, true), None)
        }
        assert_eq!(c.tick(1050, true), Some(Once));
        assert_eq!(c.tick(1051, true), None);
    }
    #[test]
    fn interrupted_and_late_holds_cannot_complete() {
        for reason in 0..5 {
            let mut c = Control::default();
            c.press(Device::Mouse, Once, 59_350);
            for age in 59_350..59_999 {
                c.tick(age, true);
            }
            match reason {
                0 => c.interrupt(),
                1 => c.release(59_999),
                2 => {
                    assert!(c.expire(60_000));
                }
                3 => {
                    assert!(c.tick(59_999, false).is_none());
                }
                _ => {
                    assert!(c.tick(61_000, true).is_none());
                }
            }
            assert_eq!(c.tick(60_000, true), None);
            assert!(c.hold.is_none());
        }
    }
    #[test]
    fn keyboard_needs_click_and_explicit_choice() {
        let mut c = Control::default();
        c.press(Device::Key(32), Once, 520);
        assert!(c.hold.is_none());
        c.clicked = true;
        c.tab(&[No, Once, Project], false);
        assert_eq!(c.frame.focus, Some(No));
        c.tab(&[No, Once, Project], true);
        assert_eq!(c.frame.focus, Some(Project));
        c.reduced = true;
        c.press(Device::Key(32), Project, 520);
        for age in 520..1170 {
            assert!(c.tick(age, true).is_none());
            assert_eq!(c.frame.progress, 0.);
        }
        assert_eq!(c.tick(1170, true), Some(Project));
        c.interrupt();
        assert!(!c.ready(2000, true));
    }
    #[test]
    fn scope_expires_and_handover_is_never_saved() {
        for (standing, folder, project) in [
            (Standing::StandIn, "project", true),
            (Standing::StandIn, r"C:\Temp\project", false),
            (Standing::HandedOver, "project", false),
            (Standing::EveryTime, "project", false),
        ] {
            let q = Sheet::Ask(Question {
                standing,
                folder: folder.into(),
                asker: None,
                signer: None,
                program: "p".into(),
                key: "test".into(),
                host: "example.com".into(),
                args: String::new(),
                waiting: 0,
            });
            let mut f = Frame::default();
            for expired in [false, true] {
                f.expired = expired;
                let choices = f.choices(&q);
                assert_eq!(choices.iter().any(|a| a.0 == Project), project);
                assert_eq!(choices.iter().any(|a| a.0 == Once), !expired);
            }
        }
    }
}
