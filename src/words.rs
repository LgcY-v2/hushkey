//! How Hushkey writes to a terminal.

use std::fmt::{self, Display};
use std::io::IsTerminal;
use std::sync::LazyLock;

use crate::providers::known_start;

/// Vermilion, the color of the mark. It belongs to keys and to nothing else.
const KEY: &str = "38;2;242;63;43";
const QUIET: &str = "38;2;132;138;150";
const CAREFUL: &str = "38;2;230;165;60";
const GOOD: &str = "38;2;92;184;122";

static COLOR: LazyLock<bool> = LazyLock::new(|| {
    let set = |name| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    !set("NO_COLOR") && (set("CLICOLOR_FORCE") || std::io::stdout().is_terminal())
});

pub struct Painted<T>(&'static str, T);

impl<T: Display> Display for Painted<T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if *COLOR {
            write!(f, "\x1b[{}m", self.0)?;
            self.1.fmt(f)?;
            f.write_str("\x1b[0m")
        } else {
            self.1.fmt(f)
        }
    }
}

pub fn key<T: Display>(text: T) -> Painted<T> {
    Painted(KEY, text)
}
pub fn quiet<T: Display>(text: T) -> Painted<T> {
    Painted(QUIET, text)
}
pub fn careful<T: Display>(text: T) -> Painted<T> {
    Painted(CAREFUL, text)
}
pub fn good<T: Display>(text: T) -> Painted<T> {
    Painted(GOOD, text)
}
pub fn strong<T: Display>(text: T) -> Painted<T> {
    Painted("1", text)
}

/// `1 key`, `2 keys`.
pub fn count(number: usize, one: &str, many: &str) -> String {
    format!("{number} {}", if number == 1 { one } else { many })
}

/// What stands for a secret that says nothing about itself.
pub const HIDDEN: &str = "********";

/// The public start of a key and its last four letters. A value without a known
/// start shows nothing. Plain characters, because PowerShell 5 breaks others in
/// a pipe.
pub fn mask(secret: &str) -> String {
    let start = known_start(secret);
    if start.is_empty() || !secret.is_ascii() || secret.len() < start.len() + 16 {
        return HIDDEN.into();
    }
    format!("{start}...{}", &secret[secret.len() - 4..])
}

/// Whether a person can read a question here and answer it.
pub fn someone_is_there() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mask_shows_no_more_than_the_start_and_four_letters() {
        assert_eq!(mask("sk-proj-abcdefghijklmnop"), "sk-proj-...mnop");
        assert_eq!(mask("sk-proj-abcdefgh"), HIDDEN);
        assert_eq!(mask("abcdefghijklmnopqrstuvwxyz"), HIDDEN);
        assert_eq!(mask(""), HIDDEN);
    }
}
