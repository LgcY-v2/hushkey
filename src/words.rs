//! How Hushkey writes to a terminal.

use std::fmt::{self, Display};
use std::io::IsTerminal;
use std::sync::LazyLock;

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

/// The public start of a key and its last four letters. A value without a
/// known start shows only dots.
pub fn mask(value: &str, start: Option<&str>) -> String {
    let last = value.len().saturating_sub(4);
    match start.filter(|s| !s.is_empty() && value.starts_with(*s)) {
        Some(start) if value.is_char_boundary(last) && last >= start.len() + 12 => {
            format!("{start}\u{2026}{}", &value[last..])
        }
        _ => "\u{2022}".repeat(8),
    }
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
        assert_eq!(
            mask("sk-proj-abcdefghijklmnop", Some("sk-proj-")),
            "sk-proj-…mnop"
        );
        assert_eq!(mask("sk-proj-abcdefgh", Some("sk-proj-")), "••••••••");
        assert_eq!(mask("abcdefghijklmnopqrstuvwxyz", None), "••••••••");
        assert_eq!(mask("", Some("sk-")), "••••••••");
    }
}
