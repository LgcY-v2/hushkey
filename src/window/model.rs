use serde::{Deserialize, Serialize};

/// Everything here was observed by the helper. The asking program supplies no text.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Question {
    /// Name of the agent at the top of the process tree, when its signer is known.
    pub asker: Option<String>,
    pub signer: Option<String>,
    pub program: String,
    pub args: String,
    pub key: String,
    pub host: String,
    pub folder: String,
    pub standing: Standing,
    /// Questions waiting behind this one.
    pub waiting: usize,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Standing {
    /// The program holds a stand-in.
    StandIn,
    /// The program will hold the real value, such as a database password.
    HandedOver,
    /// The person asked to be asked every time, with Windows Hello.
    EveryTime,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Answer {
    No,
    Once,
    Project,
}

use zeroize::Zeroize;

#[derive(Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Sheet {
    Ask(Question),
    Recovery { recovery: String },
    Add { add: String },
    Export { export: String },
}

impl Drop for Sheet {
    fn drop(&mut self) {
        if let Self::Recovery { recovery } = self {
            recovery.zeroize();
        }
    }
}

fn displayable(s: &str) -> bool {
    !s.chars().any(|c| {
        c.is_control()
            || matches!(c,
        '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' |
        '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
    })
}

fn name(s: &str) -> bool {
    !s.is_empty() && s.trim() == s && displayable(s)
}

impl Question {
    pub fn temporary(&self) -> bool {
        self.folder
            .split(['\\', '/'])
            .chain(self.program.split(['\\', '/']))
            .any(|s| s.eq_ignore_ascii_case("temp") || s.eq_ignore_ascii_case("tmp"))
    }

    pub fn project(&self) -> bool {
        self.standing == Standing::StandIn && !self.temporary() && !self.folder.is_empty()
    }
}

impl Sheet {
    pub fn valid(&self) -> bool {
        match self {
            Self::Ask(q) => {
                name(&q.program)
                    && name(&q.key)
                    && displayable(&q.args)
                    && (q.folder.is_empty() || name(&q.folder))
                    && q.signer.as_deref().is_none_or(name)
                    && q.asker.as_deref().is_none_or(name)
                    && (q.standing == Standing::HandedOver
                        || (!q.host.is_empty()
                            && q.host
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b".-_:[]".contains(&b))))
            }
            Self::Recovery { recovery } => name(recovery),
            Self::Add { add } => name(add),
            Self::Export { export } => name(export),
        }
    }

    pub fn announcement(&self, expired: bool) -> String {
        let detail = match self {
            Self::Ask(q) => {
                let route = if q.standing == Standing::HandedOver {
                    format!("{} will hold the real key.", q.program)
                } else {
                    format!(
                        "{} gets a stand-in. {} receives the key.",
                        q.program, q.host
                    )
                };
                let project = if q.project() {
                    " Hold This project for any program in this folder."
                } else {
                    ""
                };
                let once = if expired {
                    "Request expired."
                } else if q.standing == Standing::EveryTime {
                    "Hold Once, then use Windows Hello."
                } else {
                    "Hold Once for this request."
                };
                format!(
                    "{} {} {} {}. {}. {} {}. {}{}",
                    q.asker.as_deref().unwrap_or("A program"),
                    "requested",
                    q.key,
                    q.args,
                    route,
                    q.signer.as_deref().unwrap_or("Unknown publisher"),
                    q.folder,
                    once,
                    project
                )
            }
            Self::Recovery { .. } => {
                "Save your recovery code. Copy, then choose I saved it.".into()
            }
            Self::Add { add } => format!("Add {add}. Type or paste a key, then choose Add key."),
            Self::Export { export } => {
                format!("Hold Copy to clipboard to export {export}, then use Windows Hello.")
            }
        };
        format!(
            "Hushkey. {detail} Click inside the window, then use Tab and Space. Escape cancels."
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    No,
    Once,
    Project,
    Copy,
    Saved,
    Paste,
    Add,
    Export,
}

impl Action {
    pub fn hold(self) -> bool {
        matches!(self, Self::Once | Self::Project | Self::Export)
    }
}

#[derive(Default)]
pub struct Frame {
    pub pressed: Option<Action>,
    pub progress: f32,
    pub hover: Option<Action>,
    pub focus: Option<Action>,
    pub result: Option<Action>,
    pub expired: bool,
    pub time: String,
    pub notice: &'static str,
    pub filled: bool,
    pub copied: bool,
}

impl Frame {
    pub fn choices(&self, sheet: &Sheet) -> Vec<(Action, &'static str, &'static str)> {
        use Action::*;
        let cancel = (No, "Cancel", "");
        match sheet {
            Sheet::Ask(q) => {
                let mut choices = vec![if self.expired {
                    (No, "Dismiss", "leave access unchanged")
                } else {
                    (No, "No", "nothing is sent")
                }];
                if !self.expired {
                    choices.push((
                        Once,
                        "Once",
                        if q.standing == Standing::EveryTime {
                            "then Windows Hello"
                        } else {
                            "this request only"
                        },
                    ));
                }
                if q.project() {
                    choices.push((Project, "This project", "from now on, in this folder"));
                }
                choices
            }
            Sheet::Recovery { .. } => vec![
                (Copy, if self.copied { "Copied" } else { "Copy" }, ""),
                (Saved, "I saved it", ""),
            ],
            Sheet::Add { .. } => vec![cancel, (Paste, "Paste", ""), (Add, "Add key", "")],
            Sheet::Export { .. } => {
                vec![cancel, (Export, "Copy to clipboard", "then Windows Hello")]
            }
        }
    }

    pub fn enabled(&self, a: Action) -> bool {
        self.result.is_none() && (a != Action::Add || self.filled)
    }
}
