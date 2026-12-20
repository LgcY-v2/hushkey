//! Where a settings file keeps values, by position, so that a key can be
//! replaced without touching any other byte of the file.

use std::ops::Range;

use jsonc_parser::ast::{Object, Value as Json};
use serde::{Deserialize, Serialize};
use toml_edit::{Document, TableLike, Value as Toml};

use crate::swap::names_in;
use crate::vault::Fail;

/// One value in a file.
#[derive(Debug)]
pub struct Slot {
    /// The MCP server it belongs to.
    pub server: Option<usize>,
    /// The part of the settings, such as `env`. Two of them can have one name.
    pub section: &'static str,
    pub name: String,
    pub value: String,
    /// Where the file has it, without its quotes.
    pub at: Range<usize>,
    pub spelling: Spelling,
}

/// How a file writes a value.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
pub enum Spelling {
    Plain,
    /// Between these quotes in an `.env` file.
    Quotes(char),
    /// With the escapes of JSON. TOML has the same ones.
    Escapes,
    /// The value is itself JSON, with escapes inside.
    WholeFile,
}

impl Spelling {
    /// How a key is written there.
    pub fn spell(self, key: &str) -> String {
        match self {
            Self::Plain | Self::Quotes(_) => key.to_owned(),
            Self::Escapes | Self::WholeFile => {
                let quoted = quote(key);
                quoted[1..quoted.len() - 1].to_owned()
            }
        }
    }
}

impl Slot {
    /// Where `file` has a part of the value. Nothing if the part is written in a way
    /// that `spell` would not write it.
    pub fn place(&self, file: &str, part: &Range<usize>) -> Option<Range<usize>> {
        let has_escapes = self.spelling == Spelling::Escapes;
        let place = |end: usize| {
            let letters = self.value[..end].chars();
            letters.fold(self.at.start, |at, letter| {
                at + match file.as_bytes().get(at..).unwrap_or_default() {
                    [b'\\', b'u', ..] if has_escapes => 6 * letter.len_utf16(),
                    [b'\\', b'U', ..] if has_escapes => 10,
                    [b'\\', ..] if has_escapes => 2,
                    _ => letter.len_utf8(),
                }
            })
        };
        let place = place(part.start)..place(part.end);
        let part = &self.value[part.clone()];
        let is_it = match has_escapes {
            true => file.get(place.clone())? == self.spelling.spell(part),
            false => file.get(place.clone())? == part,
        };
        is_it.then_some(place)
    }
}

/// A program an agent starts. Hushkey can stand in front of it.
#[derive(Debug)]
pub struct Server {
    /// Where it stands in the file. Two projects can have a server of one name.
    pub path: Vec<String>,
    /// Whether one of its variables or arguments names a key in the vault.
    pub reads_the_vault: bool,
    /// Nothing for a server that is reached over the network.
    pub command: Option<Command>,
    /// It has a command and `args` that are no list, so nothing can stand in front.
    pub has_odd_args: bool,
}

/// Where a server stands that is reached over the network. Agents call it as it is
/// written, so a key in it can only be shown.
pub const ADDRESSES: [&str; 3] = ["url", "serverUrl", "httpUrl"];

#[derive(Debug)]
pub struct Command {
    pub text: String,
    /// The command with its quotes.
    at: Range<usize>,
    args: Option<Args>,
    syntax: Syntax,
}

#[derive(Debug)]
struct Args {
    /// The end of what stands between the brackets.
    end: usize,
    /// Each argument with its quotes and the comma behind it, up to the next one
    /// or to a comment. Anything but text counts as empty.
    all: Vec<(String, Range<usize>)>,
}

#[derive(Debug)]
enum Syntax {
    Json,
    /// A line of its own: what stands before `command`, where the line ends, and how.
    Table(String, usize, &'static str),
    Inline,
}

#[derive(Default, Debug)]
pub struct Reading {
    pub slots: Vec<Slot>,
    /// Assignments that are commented out. No program reads them, an agent can.
    pub notes: Vec<Slot>,
    pub servers: Vec<Server>,
    /// Where each text of a JSON file stands, and no name of a field.
    pub texts: Vec<Range<usize>>,
}

impl Reading {
    /// Keeps a value. True if it names a key in the vault.
    fn add(&mut self, slot: Option<Slot>) -> bool {
        let names_a_key = |slot: &Slot| !names_in(&slot.value).is_empty();
        let found = slot.as_ref().is_some_and(names_a_key);
        self.slots.extend(slot);
        found
    }

    /// Every value that can be or name a key, each with a name for its field. That
    /// name stays the same when an agent writes the file in another order.
    pub fn values(self) -> Vec<(String, Slot)> {
        let servers = self.servers;
        let live = self.slots.into_iter().map(|slot| {
            let server = slot.server.map(|n| &servers[n].path);
            (format!("{server:?} {} {}", slot.section, slot.name), slot)
        });
        let notes = self.notes.into_iter();
        live.chain(notes.map(|slot| (format!("#{}", slot.name), slot)))
            .collect()
    }
}

impl Server {
    pub fn name(&self) -> &str {
        self.path.last().map_or("", String::as_str)
    }

    /// Whether it starts through `hushkey run` and names no key, also not after
    /// `--with`.
    pub fn is_wrapped_for_nothing(&self) -> bool {
        let command = self.command.as_ref().filter(|command| command.is_wrapped());
        let has_option = |command: &Command| {
            let option = command.args.as_ref().and_then(|args| args.all.get(1));
            option.is_some_and(|(option, _)| option.starts_with("--with"))
        };
        command.is_some_and(|command| !has_option(command)) && !self.reads_the_vault
    }
}

pub type Edit = (Range<usize>, String);

impl Command {
    const WRAP: &str = "hushkey";

    pub fn is_wrapped(&self) -> bool {
        self.text == Self::WRAP
    }

    /// Puts `hushkey run` in front of the command.
    pub fn wrap(&self) -> Vec<Edit> {
        let old = quote(&self.text);
        let mut edits = vec![(self.at.clone(), quote(Self::WRAP))];
        let end = self.at.end;
        let (at, text) = match (&self.args, &self.syntax) {
            (Some(args), _) => match args.all.first() {
                Some((_, first)) => (first.start, format!("\"run\", {old}, ")),
                None => (args.end, format!("\"run\", {old}")),
            },
            (None, Syntax::Json) => (end, format!(", \"args\": [\"run\", {old}]")),
            (None, Syntax::Inline) => (end, format!(", args = [\"run\", {old}]")),
            (None, Syntax::Table(before, end, line)) => {
                (*end, format!("{line}{before}args = [\"run\", {old}]"))
            }
        };
        edits.push((at..at, text));
        edits
    }

    /// Takes `hushkey run` away again, however the file is laid out by now.
    pub fn unwrap(&self) -> Option<Vec<Edit>> {
        let [(run, first), (command, second), ..] = &self.args.as_ref()?.all[..] else {
            return None;
        };
        // An option of `run` would stand where the command is expected.
        if !self.is_wrapped() || run != "run" || command.is_empty() || command.starts_with('-') {
            return None;
        }
        Some(vec![
            (self.at.clone(), quote(command)),
            (first.clone(), String::new()),
            (second.clone(), String::new()),
        ])
    }
}

fn quote(text: &str) -> String {
    serde_json::Value::from(text).to_string()
}

/// The first argument can itself be a key. An insertion at its start
/// precedes the replacement. Every range refers to the same input.
pub fn apply(text: &str, edits: Vec<Edit>) -> Result<String, Fail> {
    edit(text, edits, |_, _, _| {})
}

/// `record` gets the old place of each edit, the new one, and the new text.
pub(super) fn edit(
    text: &str,
    mut edits: Vec<Edit>,
    mut record: impl FnMut(Range<usize>, Range<usize>, String),
) -> Result<String, Fail> {
    edits.sort_by_key(|(at, _)| (at.start, at.end));
    let mut out = String::with_capacity(text.len());
    let mut done = 0;
    for (at, new) in edits {
        out.push_str(text.get(done..at.start).ok_or("Overlapping edits.")?);
        let start = out.len();
        out.push_str(&new);
        done = at.end;
        record(at, start..out.len(), new);
    }
    out.push_str(text.get(done..).ok_or("Invalid edit range.")?);
    Ok(out)
}

/// `NAME=value` lines as dotenv and python-dotenv read them. Where the two do not
/// agree, the reading that finds a key wins.
pub fn env(text: &str) -> Reading {
    let mut reading = Reading::default();
    let mut at = usize::from(text.starts_with('\u{feff}')) * 3;
    while at < text.len() {
        let end = line_end(text, at);
        let line = &text[at..end];
        let note = line.trim_start().strip_prefix('#');
        let line = note.unwrap_or(line);
        let mut next = end + 1;
        if let Some((name, start)) = assignment(line, note.is_some()) {
            let start = end - line.len() + start;
            let is_one_note = |value: &Range<usize>| {
                let mut more = text[value.clone()].split(LINE_ENDS).skip(1);
                more.all(|line| line.is_empty() || line.trim_start().starts_with('#'))
            };
            let quoted = quoted(text, start).filter(|value| note.is_none() || is_one_note(value));
            let mark = text[start..].chars().next().filter(|_| quoted.is_some());
            let spelling = mark.map_or(Spelling::Plain, Spelling::Quotes);
            let at = quoted.unwrap_or_else(|| {
                // A quote that is never closed does not belong to the value.
                let start = start + usize::from(text[start..end].starts_with(QUOTES));
                start..start + without_comment(&text[start - 1..end]).len()
            });
            next = line_end(text, at.end) + 1;
            let mut value = text[at.clone()].to_owned();
            if note.is_some() && value.contains(LINE_ENDS) {
                // What it was before someone put a mark in front of each line.
                let lines = value.split(LINE_ENDS).filter(|line| !line.is_empty());
                let lines = lines.map(|line| line.trim_start_matches([' ', '\t', '#']));
                value = lines.collect::<Vec<_>>().join("\n");
            }
            let slot = Slot {
                server: None,
                section: "",
                name: name.to_owned(),
                value,
                at,
                spelling,
            };
            match note {
                None => reading.slots.push(slot),
                Some(_) => reading.notes.push(slot),
            }
        }
        at = next;
    }
    reading
}

const QUOTES: [char; 3] = ['"', '\'', '`'];

/// Readers of these files also accept the line ending of old Macs.
const LINE_ENDS: [char; 2] = ['\n', '\r'];

fn line_end(text: &str, at: usize) -> usize {
    text[at..].find(LINE_ENDS).map_or(text.len(), |n| at + n)
}

/// A value without quotes. The letter in front of it comes along, because only a
/// blank makes a `#` the start of a comment.
fn without_comment(value: &str) -> &str {
    let mut marks = value.match_indices('#').map(|(at, _)| at);
    let comment = marks.find(|at| value[..*at].ends_with([' ', '\t']));
    value[..comment.unwrap_or(value.len())][1..].trim_end()
}

/// What stands between two quotes, if nothing but a comment follows them.
fn quoted(text: &str, start: usize) -> Option<Range<usize>> {
    let mark = text[start..]
        .chars()
        .next()
        .filter(|c| QUOTES.contains(c))?;
    let inside = start + 1;
    let is_last = |end: &usize| {
        let rest = text[end + 1..line_end(text, *end)].trim_start();
        rest.is_empty() || rest.starts_with('#')
    };
    let mut ends = text[inside..].match_indices(mark).map(|(n, _)| inside + n);
    let end = ends.find(|end| !text[inside..*end].ends_with('\\'));
    // In `"C:\keys\"` the last quote closes the value all the same.
    let last = || Some(inside + text[inside..line_end(text, inside)].rfind(mark)?);
    let end = end.filter(is_last).or_else(|| last().filter(is_last))?;
    Some(inside..end)
}

/// The name, and where the value begins. `NAME: value` is for Node programs. In a
/// comment it is only a sentence.
fn assignment(line: &str, is_note: bool) -> Option<(&str, usize)> {
    let mark = line.find(['=', ':'])?;
    let (left, right) = (&line[..mark], &line[mark + 1..]);
    let blank = [' ', '\t'];
    let is_pair = !is_note && !left.ends_with(blank) && right.starts_with(blank);
    if line[mark..].starts_with(':') && !is_pair {
        return None;
    }
    let name = match left.trim().split_once([' ', '\t']) {
        Some(("export", name)) => name.trim_start(),
        _ => left.trim(),
    };
    let quoted = name.strip_prefix('\'').and_then(|n| n.strip_suffix('\''));
    let quoted = quoted.filter(|_| line[mark..].starts_with('='));
    let name = quoted.unwrap_or(name);
    let valid = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-');
    let space = right.len() - right.trim_start_matches([' ', '\t']).len();
    (!name.is_empty() && name.chars().all(valid)).then_some((name, mark + 1 + space))
}

/// The settings of Claude Code, Claude Desktop, Cursor, VS Code, and Gemini:
/// every server list in the file and the variables at its top.
pub fn json(text: &str) -> Result<Reading, Fail> {
    // Windows editors put a mark in front. The parser refuses it, and a space is as long.
    let spaces = text.replacen('\u{feff}', "   ", usize::from(text.starts_with('\u{feff}')));
    let text = spaces.as_str();
    let parsed = jsonc_parser::parse_to_ast(text, &Default::default(), &Default::default())?;
    let mut reading = Reading::default();
    if let Some(value) = &parsed.value {
        json_texts(value, &mut reading.texts);
    }
    if let Some(Json::Object(root)) = &parsed.value {
        only_once(root, &["env"])?;
        if let Some(env) = root.get_object("env") {
            for property in &env.properties {
                let name = property.name.as_str();
                reading.add(json_slot(None, "env", name, &property.value));
            }
        }
        json_servers(text, root, &mut Vec::new(), &mut reading)?;
    }
    Ok(reading)
}

fn json_texts(value: &Json, texts: &mut Vec<Range<usize>>) {
    match value {
        Json::Object(object) => {
            for property in &object.properties {
                json_texts(&property.value, texts);
            }
        }
        Json::Array(array) => {
            for element in &array.elements {
                json_texts(element, texts);
            }
        }
        Json::StringLit(text) => texts.push(text.range.start + 1..text.range.end - 1),
        _ => {}
    }
}

/// Programs take the last of two fields with one name, and a key in the first would
/// stay without a word. The parser of TOML refuses them, too.
fn only_once(object: &Object, names: &[&str]) -> Result<(), Fail> {
    for name in names {
        let same = object
            .properties
            .iter()
            .filter(|p| p.name.as_str() == *name);
        if same.count() > 1 {
            return Err(format!("it has two \"{name}\" in one place. Join them first").into());
        }
    }
    Ok(())
}

fn json_servers(
    text: &str,
    object: &Object,
    path: &mut Vec<String>,
    reading: &mut Reading,
) -> Result<(), Fail> {
    for property in &object.properties {
        let Json::Object(inner) = &property.value else {
            continue;
        };
        path.push(property.name.as_str().to_owned());
        if matches!(path[path.len() - 1].as_str(), "mcpServers" | "servers") {
            for server in &inner.properties {
                if let Json::Object(settings) = &server.value {
                    let name = server.name.as_str();
                    path.push(name.to_owned());
                    if reading.servers.iter().any(|known| known.path == *path) {
                        return Err(
                            format!("it has two servers \"{name}\". Rename one first").into()
                        );
                    }
                    json_server(text, settings, path, reading)?;
                    path.pop();
                }
            }
        } else {
            json_servers(text, inner, path, reading)?;
        }
        path.pop();
    }
    Ok(())
}

fn json_server(
    text: &str,
    settings: &Object,
    path: &[String],
    reading: &mut Reading,
) -> Result<(), Fail> {
    only_once(settings, &["command", "args", "env", "headers"])?;
    only_once(settings, &ADDRESSES)?;
    let number = Some(reading.servers.len());
    let args = settings.get_array("args");
    let command = settings.get_string("command").map(|command| Command {
        text: command.value.to_string(),
        at: command.range.start..command.range.end,
        args: args.map(|a| Args {
            end: a.range.end - 1,
            all: a.elements.iter().map(|arg| json_arg(text, arg)).collect(),
        }),
        syntax: Syntax::Json,
    });
    let mut reads_the_vault = false;
    for section in ["env", "headers"] {
        for property in settings
            .get_object(section)
            .iter()
            .flat_map(|v| &v.properties)
        {
            let (name, value) = (property.name.as_str(), &property.value);
            reads_the_vault |= reading.add(json_slot(number, section, name, value));
        }
    }
    for arg in args.iter().flat_map(|a| &a.elements) {
        reads_the_vault |= reading.add(json_slot(number, "args", "", arg));
    }
    for address in ADDRESSES {
        if let Some(value) = settings.get(address) {
            reading.add(json_slot(number, "", address, &value.value));
        }
    }
    reading.servers.push(Server {
        path: path.to_vec(),
        reads_the_vault,
        has_odd_args: command.is_some() && args.is_none() && settings.get("args").is_some(),
        command,
    });
    Ok(())
}

fn json_arg(text: &str, value: &Json) -> (String, Range<usize>) {
    use jsonc_parser::common::Ranged;
    let word = value.as_string_lit().map(|text| text.value.to_string());
    let range = value.range();
    let at = range.start..with_comma(text, range.end);
    (word.unwrap_or_default(), at)
}

/// Where an element of a list ends with the comma and the space behind it.
fn with_comma(text: &str, end: usize) -> usize {
    let rest = text[end..].trim_start();
    match rest.strip_prefix(',') {
        Some(rest) => text.len() - rest.trim_start().len(),
        None => end,
    }
}

/// A value, if it is text.
fn json_slot(
    server: Option<usize>,
    section: &'static str,
    name: &str,
    value: &Json,
) -> Option<Slot> {
    let string = value.as_string_lit()?;
    Some(Slot {
        server,
        section,
        name: name.to_owned(),
        value: string.value.to_string(),
        at: string.range.start + 1..string.range.end - 1,
        spelling: Spelling::Escapes,
    })
}

/// The settings of Codex.
pub fn toml(text: &str) -> Result<Reading, Fail> {
    let document = Document::parse(text)?;
    let mut reading = Reading::default();
    let Some(servers) = document.get("mcp_servers").and_then(|s| s.as_table_like()) else {
        return Ok(reading);
    };
    for (name, settings) in servers.iter() {
        let inline = settings.is_inline_table();
        let Some(settings) = settings.as_table_like() else {
            continue;
        };
        let number = Some(reading.servers.len());
        let value = |name| settings.get(name).and_then(|item| item.as_value());
        let args = value("args").and_then(Toml::as_array);
        let command = value("command").and_then(|command| {
            Some(Command {
                text: command.as_str()?.to_owned(),
                at: command.span()?,
                args: match args {
                    Some(args) => Some(Args {
                        end: args.span()?.end - 1,
                        all: args
                            .iter()
                            .map(|arg| toml_arg(text, arg))
                            .collect::<Option<_>>()?,
                    }),
                    None => None,
                },
                syntax: if inline {
                    Syntax::Inline
                } else {
                    // In a dotted assignment, args must have the same parent
                    // as command. Preserve the actual spelling and quotes.
                    let start = settings.key("command")?.span()?.start;
                    let before = text[..start].rsplit(['\n', '\u{feff}']).next()?;
                    let end = command.span()?.end;
                    let line = text[end..].split('\n').next()?;
                    let (line, ending) = match line.strip_suffix('\r') {
                        Some(line) => (line, "\r\n"),
                        None => (line, "\n"),
                    };
                    Syntax::Table(before.to_owned(), end + line.len(), ending)
                },
            })
        });
        let mut reads_the_vault = false;

        for section in ["env", "http_headers"] {
            let values = settings.get(section).and_then(|item| item.as_table_like());
            for (name, value) in values.iter().flat_map(|v| TableLike::iter(*v)) {
                if let Some(value) = value.as_value() {
                    reads_the_vault |= reading.add(toml_slot(text, number, section, name, value));
                }
            }
        }
        for arg in args.iter().flat_map(|a| a.iter()) {
            reads_the_vault |= reading.add(toml_slot(text, number, "args", "", arg));
        }
        if let Some(url) = value("url") {
            reading.add(toml_slot(text, number, "", "url", url));
        }
        reading.servers.push(Server {
            path: vec![name.to_owned()],
            reads_the_vault,
            has_odd_args: command.is_some() && args.is_none() && settings.get("args").is_some(),
            command,
        });
    }
    Ok(reading)
}

fn toml_arg(text: &str, value: &Toml) -> Option<(String, Range<usize>)> {
    let (word, at) = (value.as_str().unwrap_or_default(), value.span()?);
    Some((word.to_owned(), at.start..with_comma(text, at.end)))
}

/// Like `json_slot`.
fn toml_slot(
    text: &str,
    server: Option<usize>,
    section: &'static str,
    name: &str,
    value: &Toml,
) -> Option<Slot> {
    let (string, at) = (value.as_str()?, value.span()?);
    let raw = &text[at.clone()];
    let is_long = raw.starts_with("\"\"\"") || raw.starts_with("\'\'\'");
    let quotes = if is_long { 3 } else { 1 };
    // The end of the line behind three quotes does not belong to the value.
    let first = raw[quotes..].strip_prefix('\r').unwrap_or(&raw[quotes..]);
    let first = first.strip_prefix('\n').filter(|_| is_long);
    let start = first.map_or(quotes, |first| raw.len() - first.len());
    Some(Slot {
        server,
        section,
        name: name.to_owned(),
        value: string.to_owned(),
        at: at.start + start..at.end - quotes,
        spelling: match raw.starts_with('\'') {
            true => Spelling::Plain,
            false => Spelling::Escapes,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(reading: &Reading) -> Vec<(&str, &str)> {
        let slots = reading.slots.iter();
        slots.map(|s| (s.name.as_str(), s.value.as_str())).collect()
    }

    #[test]
    fn reads_env_files_the_way_dotenv_does() {
        let text = "\u{feff}# A=no\r\nA=one\r\nexport B = \"two # 2\" # note\r\nC='3'\r\nD=four # note\r\n\
                    E=\r\nF=\"line\r\nnext\"\r\nnot a line\r\nno : \"pair\r\nG=seven\r\nH: 8";
        let reading = env(text);
        assert_eq!(
            pairs(&reading),
            [
                ("A", "one"),
                ("B", "two # 2"),
                ("C", "3"),
                ("D", "four"),
                ("E", ""),
                ("F", "line\r\nnext"),
                ("G", "seven"),
                ("H", "8")
            ]
        );
        assert!(reading.slots.iter().all(|s| text[s.at.clone()] == s.value));
    }

    #[test]
    fn wraps_a_server_and_keeps_its_arguments() {
        type Read = fn(&str) -> Result<Reading, Fail>;
        let files: [(&str, Read); 5] = [
            (
                r#"{ "mcpServers": { "a": { "command": "npx", "args": ["-y", "x"] } } }"#,
                json,
            ),
            (
                "{\n  // mine\n  \"servers\": {\"a\": {\"command\": \"C:\\\\x y.exe\", \"args\": [\n    \"one\",\n  ]}}\n}",
                json,
            ),
            (
                r#"{"projects":{"p":{"mcpServers":{"a":{"command":"npx","args":[]}}}}}"#,
                json,
            ),
            (
                "[mcp_servers.a]\ncommand = \"npx\" # why\nargs = [\"-y\", \"x\"]\n",
                toml,
            ),
            (
                "[mcp_servers.a]\ncommand = 'npx'\nargs = [\n  \"x\",\n]\n",
                toml,
            ),
        ];
        for (text, read) in files {
            let before = read(text).unwrap();
            let command = before.servers[0].command.as_ref().unwrap();
            let wrapped = apply(text, command.wrap()).unwrap();
            let after = read(&wrapped).unwrap();
            let now = after.servers[0].command.as_ref().unwrap();
            assert!(now.is_wrapped(), "{wrapped}");
            assert!(wrapped.contains(&format!("\"run\", {}", quote(&command.text))));
        }
    }

    #[test]
    fn adds_arguments_where_there_were_none() {
        let text = r#"{"mcpServers":{"a":{"command":"tool"}}}"#;
        let wrapped = apply(
            text,
            json(text).unwrap().servers[0]
                .command
                .as_ref()
                .unwrap()
                .wrap(),
        )
        .unwrap();
        assert_eq!(
            wrapped,
            r#"{"mcpServers":{"a":{"command":"hushkey", "args": ["run", "tool"]}}}"#
        );
        let text = "[mcp_servers.a]\ncommand = \"tool\"\n";
        let wrapped = apply(
            text,
            toml(text).unwrap().servers[0]
                .command
                .as_ref()
                .unwrap()
                .wrap(),
        )
        .unwrap();
        assert_eq!(
            wrapped,
            "[mcp_servers.a]\ncommand = \"hushkey\"\nargs = [\"run\", \"tool\"]\n"
        );
    }

    #[test]
    fn unwrapping_gives_back_the_command_and_its_arguments() {
        type Read = fn(&str) -> Result<Reading, Fail>;
        let files: [(&str, &str, Read); 4] = [
            (
                r#"{"servers":{"a":{"command":"hushkey","args":["run", "npx",]}}}"#,
                r#"{"servers":{"a":{"command":"npx","args":[]}}}"#,
                json,
            ),
            (
                "{\"servers\":{\"a\":{\"command\":\"hushkey\",\"args\":[\n  \"run\",\n  \"npx\",\n  \"-y\"\n]}}}",
                "{\"servers\":{\"a\":{\"command\":\"npx\",\"args\":[\n  \"-y\"\n]}}}",
                json,
            ),
            (
                "[mcp_servers.a]\r\ncommand = 'hushkey' # why\r\nargs = ['run', 'npx']\r\n",
                "[mcp_servers.a]\r\ncommand = \"npx\" # why\r\nargs = []\r\n",
                toml,
            ),
            // An option of `run`, which no move writes.
            (
                r#"{"servers":{"a":{"command":"hushkey","args":["run", "--with", "A", "npx"]}}}"#,
                "",
                json,
            ),
        ];
        for (text, old, read) in files {
            let reading = read(text).unwrap();
            let edits = reading.servers[0].command.as_ref().unwrap().unwrap();
            let text = edits.map(|edits| apply(text, edits).unwrap());
            assert_eq!(text.unwrap_or_default(), old);
        }
    }

    #[test]
    fn a_new_line_goes_below_the_comment_and_ends_like_the_others() {
        let text = "[mcp_servers.a]\r\ncommand = \"tool\" # why\r\n";
        let reading = toml(text).unwrap();
        let command = reading.servers[0].command.as_ref().unwrap();
        assert_eq!(
            apply(text, command.wrap()).unwrap(),
            "[mcp_servers.a]\r\ncommand = \"hushkey\" # why\r\nargs = [\"run\", \"tool\"]\r\n"
        );
    }

    #[test]
    fn reads_what_old_and_windows_editors_write() {
        assert_eq!(
            pairs(&env("A=1\rB=2\rC=3")),
            [("A", "1"), ("B", "2"), ("C", "3")]
        );
        // Both common readers go on after a quote that is never closed.
        assert_eq!(pairs(&env("A=\"open\nB=2\n")), [("A", "open"), ("B", "2")]);
        let later = env("A=\"open\nB=2\nC=\"three\"\n");
        assert_eq!(pairs(&later), [("A", "open"), ("B", "2"), ("C", "three")]);
        let inside = env("A=\"x\\\"y\"\nB='1'\rC=2\r");
        assert_eq!(pairs(&inside), [("A", "x\\\"y"), ("B", "1"), ("C", "2")]);
        let text = "\u{feff}{\"env\":{\"A\":\"1\"}}";
        let reading = json(text).unwrap();
        assert_eq!(pairs(&reading), [("A", "1")]);
        assert_eq!(&text[reading.slots[0].at.clone()], "1");
        let odd = r#"{"mcpServers":{"a":{"command":"npx","args":"oops"}}}"#;
        assert!(json(odd).unwrap().servers[0].has_odd_args);
    }

    #[test]
    fn wrapper_arguments_belong_to_the_dotted_server() {
        let text = "mcp_servers.'my.tool'.command = 'tool'\n";
        let reading = toml(text).unwrap();
        let command = reading.servers[0].command.as_ref().unwrap();
        let wrapped = apply(text, command.wrap()).unwrap();
        let document = Document::parse(wrapped.as_str()).unwrap();
        assert_eq!(
            document["mcp_servers"]["my.tool"]["args"][1].as_str(),
            Some("tool")
        );
    }

    #[test]
    fn finds_every_place_a_server_keeps_a_key() {
        let text = r#"{"env":{"TOP":"1"},"mcpServers":{"a":{"command":"c","args":["--key","2"],"env":{"E":"3"}},
            "b":{"url":"https://x.test","headers":{"Authorization":"Bearer 4"}}}}"#;
        let reading = json(text).unwrap();
        assert_eq!(
            pairs(&reading),
            [
                ("TOP", "1"),
                ("E", "3"),
                ("", "--key"),
                ("", "2"),
                ("Authorization", "Bearer 4"),
                ("url", "https://x.test")
            ]
        );
        assert!(reading.servers[1].command.is_none());
    }
}
