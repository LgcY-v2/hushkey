//! Where a settings file keeps values, by position, so that a key can be
//! replaced without touching any other byte of the file.

use std::ops::Range;

use jsonc_parser::ast::{Object, Value as Json};
use toml_edit::{Document, TableLike, Value as Toml};

use crate::vault::Fail;

/// One value in a file.
#[derive(Debug)]
pub struct Slot {
    /// The MCP server it belongs to.
    pub server: Option<usize>,
    pub name: String,
    pub value: String,
    pub at: Range<usize>,
}

/// A program an agent starts. Hushkey can stand in front of it.
#[derive(Debug)]
pub struct Server {
    pub name: String,
    /// Nothing for a server that is reached over the network.
    pub command: Option<Command>,
}

#[derive(Debug)]
pub struct Command {
    pub text: String,
    /// The command with its quotes.
    at: Range<usize>,
    /// Between the brackets of the arguments, and whether any stand there.
    args: Option<(Range<usize>, bool)>,
    syntax: Syntax,
}

#[derive(Debug)]
enum Syntax {
    Json,
    Table(String),
    Inline,
}

#[derive(Default, Debug)]
pub struct Reading {
    pub slots: Vec<Slot>,
    pub servers: Vec<Server>,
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
        match &self.args {
            Some((inside, more)) => {
                let comma = if *more { ", " } else { "" };
                let at = inside.start;
                edits.push((at..at, format!("\"run\", {old}{comma}")));
            }
            None => {
                let args = format!("[\"run\", {old}]");
                let text = match self.syntax {
                    Syntax::Json => format!(", \"args\": {args}"),
                    Syntax::Table(ref prefix) => format!("\n{prefix}args = {args}"),
                    Syntax::Inline => format!(", args = {args}"),
                };
                edits.push((self.at.end..self.at.end, text));
            }
        }
        edits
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

pub(super) fn edit(
    text: &str,
    mut edits: Vec<Edit>,
    mut record: impl FnMut(Range<usize>, &str, String),
) -> Result<String, Fail> {
    edits.sort_by_key(|(at, _)| (at.start, at.end));
    let mut out = String::with_capacity(text.len());
    let mut done = 0;
    for (at, new) in edits {
        out.push_str(text.get(done..at.start).ok_or("Overlapping edits.")?);
        let original = text.get(at.clone()).ok_or("Invalid edit range.")?;
        let start = out.len();
        out.push_str(&new);
        record(start..out.len(), original, new);
        done = at.end;
    }
    out.push_str(&text[done..]);
    Ok(out)
}

/// `NAME=value` lines as dotenv tools read them: comments, `export`, quotes,
/// and quoted values over several lines.
pub fn env(text: &str) -> Reading {
    let mut slots = Vec::new();
    let mut at = usize::from(text.starts_with('\u{feff}')) * 3;
    while at < text.len() {
        let end = text[at..].find('\n').map_or(text.len(), |n| at + n);
        let mut next = end + 1;
        if let Some((name, start)) = assignment(&text[at..end]) {
            let start = at + start;
            let value = match text[start..].chars().next() {
                Some(mark @ ('"' | '\'' | '`')) => {
                    let close = text[start + 1..].find(mark).map(|n| start + 1 + n);
                    close.map(|close| {
                        next = text[close..].find('\n').map_or(text.len(), |n| close + n) + 1;
                        start + 1..close
                    })
                }
                _ => {
                    let line = &text[start..end.max(start)];
                    let line = line.find(" #").map_or(line, |comment| &line[..comment]);
                    Some(start..start + line.trim_end().len())
                }
            };
            if let Some(at) = value {
                slots.push(Slot {
                    server: None,
                    name: name.to_owned(),
                    value: text[at.clone()].to_owned(),
                    at,
                });
            }
        }
        at = next;
    }
    Reading {
        slots,
        servers: Vec::new(),
    }
}

fn assignment(line: &str) -> Option<(&str, usize)> {
    let (left, right) = line.split_once('=')?;
    let name = left.trim();
    let name = name.strip_prefix("export ").map_or(name, str::trim_start);
    let valid = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-');
    let space = right.len() - right.trim_start_matches([' ', '\t']).len();
    (!name.is_empty() && name.chars().all(valid)).then_some((name, left.len() + 1 + space))
}

/// The settings of Claude Code, Claude Desktop, Cursor, VS Code, and Gemini:
/// every server list in the file and the variables at its top.
pub fn json(text: &str) -> Result<Reading, Fail> {
    let parsed = jsonc_parser::parse_to_ast(text, &Default::default(), &Default::default())?;
    let mut reading = Reading::default();
    if let Some(Json::Object(root)) = &parsed.value {
        if let Some(env) = root.get_object("env") {
            json_texts(text, env, None, &mut reading.slots);
        }
        json_servers(text, root, &mut reading);
    }
    Ok(reading)
}

fn json_servers(text: &str, object: &Object, reading: &mut Reading) {
    for property in &object.properties {
        let Json::Object(inner) = &property.value else {
            continue;
        };
        if !matches!(property.name.as_str(), "mcpServers" | "servers") {
            json_servers(text, inner, reading);
            continue;
        }
        for server in &inner.properties {
            let Json::Object(settings) = &server.value else {
                continue;
            };
            let number = Some(reading.servers.len());
            let args = settings.get_array("args");
            let command = settings.get_string("command").map(|command| Command {
                text: command.value.to_string(),
                at: command.range.start..command.range.end,
                args: args.map(|a| {
                    let inside = a.range.start + 1..a.range.end - 1;
                    let first = a.elements.first().map(|v| json_range(v).start);
                    (
                        first.unwrap_or(inside.start)..inside.end,
                        !a.elements.is_empty(),
                    )
                }),
                syntax: Syntax::Json,
            });
            for values in ["env", "headers"] {
                if let Some(values) = settings.get_object(values) {
                    json_texts(text, values, number, &mut reading.slots);
                }
            }
            for arg in args.iter().flat_map(|a| &a.elements) {
                json_slot(text, "", arg, number, &mut reading.slots);
            }
            reading.servers.push(Server {
                name: server.name.as_str().to_owned(),
                command,
            });
        }
    }
}

fn json_range(value: &Json) -> Range<usize> {
    use jsonc_parser::common::Ranged;
    let range = value.range();
    range.start..range.end
}

fn json_texts(text: &str, object: &Object, server: Option<usize>, slots: &mut Vec<Slot>) {
    for property in &object.properties {
        json_slot(text, property.name.as_str(), &property.value, server, slots);
    }
}

fn json_slot(text: &str, name: &str, value: &Json, server: Option<usize>, slots: &mut Vec<Slot>) {
    if let Json::StringLit(string) = value {
        let at = string.range.start + 1..string.range.end - 1;
        push_plain(text, name, &string.value, at, server, slots);
    }
}

/// Text written with escapes has no one to one position, and no key needs one.
fn push_plain(
    text: &str,
    name: &str,
    value: &str,
    at: Range<usize>,
    server: Option<usize>,
    slots: &mut Vec<Slot>,
) {
    if !value.is_empty() && text[at.clone()] == *value {
        slots.push(Slot {
            server,
            name: name.to_owned(),
            value: value.to_owned(),
            at,
        });
    }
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
                args: args.and_then(|a| {
                    let list = a.span()?;
                    let first = a.get(0).and_then(Toml::span);
                    let start = first.map_or(list.start + 1, |f| f.start);
                    Some((start..list.end - 1, !a.is_empty()))
                }),
                syntax: if inline {
                    Syntax::Inline
                } else {
                    // In a dotted assignment, args must have the same parent
                    // as command. Preserve the actual spelling and quotes.
                    let start = settings.key("command")?.span()?.start;
                    let prefix = text[..start].rsplit('\n').next()?;
                    Syntax::Table(prefix.to_owned())
                },
            })
        });
        for values in ["env", "http_headers"] {
            let values = settings.get(values).and_then(|item| item.as_table_like());
            for (name, value) in values.iter().flat_map(|v| TableLike::iter(*v)) {
                if let Some(value) = value.as_value() {
                    toml_slot(text, name, value, number, &mut reading.slots);
                }
            }
        }
        for arg in args.iter().flat_map(|a| a.iter()) {
            toml_slot(text, "", arg, number, &mut reading.slots);
        }
        reading.servers.push(Server {
            name: name.to_owned(),
            command,
        });
    }
    Ok(reading)
}

fn toml_slot(text: &str, name: &str, value: &Toml, server: Option<usize>, slots: &mut Vec<Slot>) {
    if let (Some(string), Some(at)) = (value.as_str(), value.span()) {
        push_plain(text, name, string, at.start + 1..at.end - 1, server, slots);
    }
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
                    E=\r\nF=\"line\r\nnext\"\r\nnot a line\r\nG=seven";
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
                ("G", "seven")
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
                ("Authorization", "Bearer 4")
            ]
        );
        assert!(reading.servers[1].command.is_none());
    }
}
