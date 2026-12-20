use serde::{Deserialize, Serialize};

use crate::who::{is_visible, visible};

/// Everything here was observed by the helper. The asking program supplies no text.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Question {
    /// The program `hushkey run` started, when another one asks or people know
    /// it by another name, such as Claude Code.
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
    /// The request had expired, so there was nothing left to refuse.
    Dismiss,
    /// The window could not be shown, so nobody was asked.
    NotShown,
    Once,
    Project,
}

use zeroize::Zeroize;

#[derive(Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Sheet {
    Ask(Question),
    Recovery {
        recovery: String,
    },
    Add {
        add: String,
    },
    /// Takes the recovery code, which opens the vault once.
    Code {
        enter_code: bool,
    },
    Export {
        export: String,
        then_hello: bool,
    },
    /// `by_new` when another value takes its place.
    Delete {
        delete: String,
        by_new: bool,
    },
    Undo {
        undo: Vec<String>,
    },
    Account {
        account_only: bool,
    },
}

impl Drop for Sheet {
    fn drop(&mut self) {
        if let Self::Recovery { recovery } = self {
            recovery.zeroize();
        }
    }
}

fn displayable(s: &str) -> bool {
    s.chars().all(is_visible)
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

    pub fn executable(&self) -> &str {
        self.program.rsplit(['\\', '/']).next().unwrap_or_default()
    }

    pub fn trusted_name(&self) -> &str {
        self.asker.as_deref().unwrap_or_else(|| self.executable())
    }
    pub fn project(&self) -> bool {
        self.standing == Standing::StandIn && !self.temporary() && !self.folder.is_empty()
    }
}

/// Both ends of a long path, which say the most.
fn shortened(path: &str) -> String {
    let path = visible(path);
    let letters: Vec<char> = path.chars().collect();
    if letters.len() <= 84 {
        return path;
    }
    let (start, end) = (&letters[..20], &letters[letters.len() - 63..]);
    start.iter().chain(&['…']).chain(end).collect()
}

impl Sheet {
    /// Windows takes almost any letter in a path, also one that nobody sees.
    pub fn ask(question: Question) -> Self {
        Self::Ask(Question {
            program: visible(&question.program),
            folder: visible(&question.folder),
            ..question
        })
    }

    /// Names only as many places as fit on a small screen. The terminal names all.
    pub fn undo(places: &[String]) -> Self {
        const MOST: usize = 7;
        let mut undo: Vec<_> = places.iter().take(MOST).map(|p| shortened(p)).collect();
        if places.len() > MOST {
            undo.push(format!("and {} more", places.len() - MOST));
        }
        Self::Undo { undo }
    }

    pub fn takes_text(&self) -> bool {
        matches!(self, Self::Add { .. } | Self::Code { .. })
    }

    pub fn valid(&self) -> bool {
        match self {
            Self::Ask(q) => {
                name(&q.program)
                    && name(q.executable())
                    && name(&q.key)
                    && displayable(&q.args)
                    && (q.folder.is_empty() || name(&q.folder))
                    && q.signer.as_deref().is_none_or(name)
                    && q.asker.as_deref().is_none_or(name)
                    && (q.standing == Standing::HandedOver
                        || (!q.host.is_empty()
                            && q.host.len() <= 260
                            && q.host
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b".-_:[]".contains(&b))))
            }
            Self::Recovery { recovery } => name(recovery),
            Self::Add { add } => name(add),
            Self::Code { enter_code } => *enter_code,
            Self::Export { export, .. } => name(export),
            Self::Delete { delete, .. } => name(delete),
            Self::Undo { undo } => !undo.is_empty() && undo.iter().all(|s| name(s)),
            Self::Account { account_only } => *account_only,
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
                    format!(
                        " Hold This project to remember {} in this folder.",
                        q.trusted_name()
                    )
                } else {
                    String::new()
                };
                let once = if expired {
                    "Request expired."
                } else if q.standing == Standing::EveryTime {
                    "Hold Once for this request, then use Windows Hello."
                } else {
                    "Hold Once to allow this run."
                };
                format!(
                    "{} requested {}. {}. {} {}. {}. {}{}",
                    q.asker.as_deref().unwrap_or("A program"),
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
            Self::Code { .. } => {
                "Enter your recovery code. Type or paste it, then choose Open vault.".into()
            }
            Self::Account { .. } => concat!(
                "Windows Hello is unavailable. Apps running as you could unlock the vault. ",
                "Hold Use my account to continue."
            )
            .into(),
            Self::Undo { undo } => format!(
                "Restore real keys to {}? Hold Restore keys to continue.",
                undo.join(", ")
            ),
            Self::Export { export, then_hello } => format!(
                "Hold Copy to clipboard to export {export}{}.",
                if *then_hello {
                    ", then use Windows Hello"
                } else {
                    ""
                }
            ),
            Self::Delete { delete, by_new } => match by_new {
                true => format!("Replace {delete}? Hold Replace key to continue."),
                false => format!("Delete {delete}? Hold Delete key to continue."),
            },
        };
        format!(
            "Hushkey. {detail} Click inside the window, then use Tab and Space. Escape cancels."
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    No,
    Dismiss,
    Once,
    Project,
    Copy,
    Saved,
    Paste,
    Add,
    Export,
    Delete,
    Restore,
    Account,
}

impl Action {
    pub fn hold(self) -> bool {
        matches!(
            self,
            Self::Once
                | Self::Project
                | Self::Export
                | Self::Delete
                | Self::Restore
                | Self::Account
        )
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
    /// The recovery code as far as it is typed. A key is never shown.
    pub code: zeroize::Zeroizing<String>,
    pub copied: bool,
}

impl Frame {
    pub fn choices(&self, sheet: &Sheet) -> Vec<(Action, &'static str, String)> {
        use Action::*;
        let cancel = (No, "Cancel", String::new());
        match sheet {
            Sheet::Ask(q) => {
                let direct = q.standing == Standing::HandedOver;
                let mut choices = vec![if self.expired {
                    (Dismiss, "Dismiss", "leave access unchanged".into())
                } else {
                    (
                        No,
                        "No",
                        if direct {
                            "it gets nothing"
                        } else {
                            "nothing is sent"
                        }
                        .into(),
                    )
                }];
                if !self.expired {
                    choices.push((
                        Once,
                        "Once",
                        if direct {
                            "this run only"
                        } else if q.standing == Standing::EveryTime {
                            "this request only"
                        } else {
                            "until this run ends"
                        }
                        .into(),
                    ));
                }
                if q.project() {
                    choices.push((
                        Project,
                        "This project",
                        format!("{}, in this folder", q.trusted_name()),
                    ));
                }
                choices
            }
            Sheet::Recovery { .. } => vec![
                (
                    Copy,
                    if self.copied { "Copied" } else { "Copy" },
                    String::new(),
                ),
                (Saved, "I saved it", String::new()),
            ],
            Sheet::Add { .. } => vec![
                cancel,
                (Paste, "Paste", String::new()),
                (Add, "Add key", String::new()),
            ],
            Sheet::Code { .. } => vec![
                cancel,
                (Paste, "Paste", String::new()),
                (Add, "Open vault", String::new()),
            ],
            Sheet::Export { then_hello, .. } => vec![
                cancel,
                match then_hello {
                    true => (Export, "Copy to clipboard", "then Windows Hello".into()),
                    false => (Export, "Copy to clipboard", String::new()),
                },
            ],
            Sheet::Delete { by_new, .. } => vec![
                cancel,
                match by_new {
                    true => (Delete, "Replace key", "with the new one".into()),
                    false => (Delete, "Delete key", "from the vault".into()),
                },
            ],
            Sheet::Account { .. } => vec![
                cancel,
                (Account, "Use my account", "without Windows Hello".into()),
            ],
            Sheet::Undo { .. } => vec![cancel, (Restore, "Restore keys", "to these files".into())],
        }
    }

    pub fn enabled(&self, a: Action) -> bool {
        self.result.is_none() && (a != Action::Add || self.filled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn question() -> Question {
        Question {
            asker: Some("Claude Code".into()),
            signer: None,
            program: "python".into(),
            key: "TEST".into(),
            args: "test.py".into(),
            folder: r"C:\Work\国际化".into(),
            host: "api.example.com".into(),
            waiting: 0,
            standing: Standing::StandIn,
        }
    }

    #[test]
    fn explains_the_run_and_the_program_that_would_be_remembered() {
        let f = Frame::default();
        let mut q = question();
        let sheet = Sheet::Ask(q.clone());
        assert!(sheet.valid());
        let choices = f.choices(&sheet);
        assert_eq!(choices[1].2, "until this run ends");
        assert_eq!(choices[2].2, "Claude Code, in this folder");
        q.asker = None;
        assert_eq!(
            f.choices(&Sheet::Ask(q.clone()))[2].2,
            "python, in this folder"
        );
        q.program = r"C:\Program Files\Python\python.exe".into();
        assert_eq!(q.trusted_name(), "python.exe");
        q.standing = Standing::EveryTime;
        let hello = Sheet::Ask(q.clone());
        assert_eq!(f.choices(&hello)[1].2, "this request only");
        assert!(hello.announcement(false).contains("for this request"));
        q.standing = Standing::HandedOver;
        q.host.clear();
        let direct = Sheet::Ask(q);
        assert!(direct.valid());
        let choices = f.choices(&direct);
        assert_eq!(choices.len(), 2);
        assert_eq!(choices[0].2, "it gets nothing");
        assert_eq!(choices[1].2, "this run only");
        assert!(
            direct
                .announcement(false)
                .contains("will hold the real key")
        );
    }

    /// The joiner in this picture is a letter that nobody sees.
    #[test]
    fn a_folder_with_an_invisible_letter_is_shown() {
        let path = "C:\\Work\\👩\u{200d}💻\\.env";
        let shown = "C:\\Work\\👩\\u{200d}💻\\.env";
        let Sheet::Undo { undo } = &Sheet::undo(&[path.into()]) else {
            panic!("another sheet");
        };
        assert_eq!(undo, &[shown]);
        assert!(Sheet::undo(&[path.into()]).valid());
        let asked = Sheet::ask(Question {
            program: path.into(),
            folder: path.into(),
            ..question()
        });
        assert!(asked.valid());
    }

    #[test]
    fn reject_ambiguous_routes_and_mixed_sheets() {
        for host in [
            "",
            "test.example.org\n",
            "a@b",
            "api\u{202e}.example.org",
            "x/y",
        ] {
            let q = Question {
                host: host.into(),
                ..question()
            };
            assert!(!Sheet::Ask(q).valid());
        }
        let q = Question {
            args: "test.py\u{2067}store".into(),
            ..question()
        };
        assert!(!Sheet::Ask(q).valid());
        for packet in [
            r#"{"add":"FAKE","recovery":"FAKE"}"#,
            r#"{"account_only":true,"other":0}"#,
        ] {
            assert!(serde_json::from_str::<Sheet>(packet).is_err());
        }
        let sheet = Sheet::Recovery {
            recovery: "FAKE-CODE".into(),
        };
        assert!(!sheet.announcement(false).contains("FAKE-CODE"));
    }
}
