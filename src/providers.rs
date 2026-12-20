//! Known providers, read from `providers.toml`.

use std::sync::LazyLock;

use toml_edit::{Document, Table, Value};

use crate::vault::{Rule, Standing};

#[derive(Debug, PartialEq)]
pub struct Provider {
    pub name: String,
    pub starts: Vec<String>,
    pub vars: Vec<String>,
    /// The only places the key is ever sent.
    pub hosts: Vec<String>,
    pub places: Vec<String>,
    /// Variable the official client reads its address from, and the path it ends with.
    pub base: Option<(String, String)>,
    /// The address differs per account and stands beside the key in one of these.
    pub site_vars: Vec<String>,
    /// Where a person replaces the key.
    pub keys_page: String,
}

struct Known {
    providers: Vec<Provider>,
    /// Beginnings that several providers use.
    shared: Vec<String>,
}

static KNOWN: LazyLock<Known> = LazyLock::new(|| {
    let document = Document::parse(include_str!("../providers.toml")).expect("checked by a test");
    let rows = document["provider"].as_array_of_tables();
    let rows = rows.expect("checked by a test");
    Known {
        providers: rows.iter().map(provider).collect(),
        shared: words(document.as_table(), "shared"),
    }
});

pub fn all() -> &'static [Provider] {
    &KNOWN.providers
}

/// The public beginning of a key, which client libraries check for. Only these
/// go into a stand-in, because any other beginning could be part of the secret.
pub fn known_start(key: &str) -> &'static str {
    let own = all().iter().flat_map(|p| &p.starts);
    own.chain(&KNOWN.shared)
        .filter(|start| key.starts_with(start.as_str()))
        .max_by_key(|start| start.len())
        .map_or("", String::as_str)
}

impl Provider {
    /// Where its keys go and how. Without hosts of its own, the key waits until
    /// someone names the site.
    pub fn rule(&self, name: &str) -> Rule {
        if self.hosts.is_empty() {
            return Rule {
                env: name.to_owned(),
                standing: Standing::NoSite,
                ..Rule::default()
            };
        }
        self.rule_for(name, self.hosts.clone())
    }

    pub fn rule_for(&self, name: &str, hosts: Vec<String>) -> Rule {
        let (base_env, base_path) = self.base.clone().unzip();
        Rule {
            hosts,
            places: self.places.clone(),
            env: name.to_owned(),
            base_env,
            base_path: base_path.unwrap_or_default(),
            ..Rule::default()
        }
    }
}

/// The provider a key belongs to: by how the key begins, otherwise by the
/// variable that holds it.
pub fn find(var: &str, key: &str) -> Option<&'static Provider> {
    let by_start = all()
        .iter()
        .flat_map(|p| p.starts.iter().map(move |start| (p, start)))
        .filter(|(_, start)| key.starts_with(start.as_str()))
        .max_by_key(|(_, start)| start.len())
        .map(|(p, _)| p);
    by_start.or_else(|| {
        all()
            .iter()
            .find(|p| p.vars.iter().any(|v| v.eq_ignore_ascii_case(var)))
    })
}

/// A wrong row fails the tests, which read all of them.
fn words(table: &Table, name: &str) -> Vec<String> {
    let Some(list) = table.get(name) else {
        return Vec::new();
    };
    let list = list
        .as_array()
        .unwrap_or_else(|| panic!("{name} is a list"));
    let word = |item: &Value| item.as_str().map(Into::into);
    let words = list.iter().map(word).collect::<Option<_>>();
    words.unwrap_or_else(|| panic!("{name} holds only text"))
}

fn provider(row: &Table) -> Provider {
    let words = |name: &str| words(row, name);
    let word = |name: &str| row[name].as_str().unwrap_or_default().to_owned();
    Provider {
        name: word("name"),
        starts: words("starts"),
        vars: words("vars"),
        hosts: words("hosts"),
        places: words("places"),
        base: row.get("base").map(|_| {
            let [variable, path] = words("base")
                .try_into()
                .expect("base is a variable and a path");
            (variable, path)
        }),
        site_vars: words("site_var"),
        keys_page: word("keys"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::swap::Place;

    #[test]
    fn every_row_is_complete() {
        for p in all() {
            assert!(!p.vars.is_empty(), "{} has no variable", p.name);
            assert!(
                p.hosts.is_empty() != p.site_vars.is_empty(),
                "{} needs hosts or site_var",
                p.name
            );
            assert!(p.places.iter().all(|place| Place::parse(place).is_some()));
            assert!(!p.places.is_empty() && p.keys_page.starts_with("https://"));
            for host in &p.hosts {
                let plain = host
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || ".-".contains(c));
                assert!(plain && host.contains('.'), "{host} is not one exact host");
            }
        }
    }

    /// Whoever checks a row opens this page.
    #[test]
    fn every_row_names_its_source() {
        let document = Document::parse(include_str!("../providers.toml")).unwrap();
        for row in document["provider"].as_array_of_tables().unwrap() {
            let source = row.get("source").and_then(|source| source.as_str());
            let name = row.get("name").and_then(|name| name.as_str());
            assert!(
                source.is_some_and(|s| s.starts_with("https://")),
                "{name:?}"
            );
        }
    }

    #[test]
    fn the_longest_start_wins() {
        let name = |key| find("X", key).map(|p| p.name.as_str());
        assert_eq!(name("sk-or-v1-abc"), Some("OpenRouter"));
        assert_eq!(name("sk-ant-api03-abc"), Some("Anthropic"));
        assert_eq!(name("sk-proj-abc"), Some("OpenAI"));
        assert_eq!(name("nothing-known"), None);
        assert_eq!(known_start("sk-ant-api03-abc"), "sk-ant-api03-");
        assert_eq!(known_start("sk-old-style"), "sk-");
        assert_eq!(known_start("nothing-known"), "");
        assert_eq!(
            find("OPENAI_API_KEY", "sk-old-style").unwrap().name,
            "OpenAI"
        );
    }
}
