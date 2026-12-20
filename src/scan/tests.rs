//! A made-up PC. Every key is put together at run time, so no text shaped like
//! a key stands in this repository.

use super::*;

struct Fake {
    root: PathBuf,
    pc: Pc,
}

impl Drop for Fake {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.root).ok();
        account::tests::remove(&self.pc.variables);
    }
}

fn random(start: &[&str], length: usize) -> String {
    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut bytes = vec![0u8; length];
    aws_lc_rs::rand::fill(&mut bytes).unwrap();
    let letters = bytes.iter().map(|b| LETTERS[usize::from(*b) % 62] as char);
    start.concat() + &letters.collect::<String>()
}

impl Fake {
    fn new() -> Self {
        let id = random(&[], 12);
        let root = std::env::temp_dir().join(format!("hushkey-scan-{id}"));
        let pc = Pc {
            home: root.join("home"),
            app_data: root.join("home/AppData/Roaming"),
            variables: format!("Software\\HushkeyTest-{id}"),
        };
        Self { root, pc }
    }

    fn write(&self, path: &str, text: &str) -> PathBuf {
        let path = self.pc.home.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        path
    }

    fn files(&self) -> BTreeMap<PathBuf, String> {
        let mut all = BTreeMap::new();
        let mut folders = vec![self.pc.home.clone()];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    folders.push(path);
                } else {
                    all.insert(path.clone(), std::fs::read_to_string(path).unwrap());
                }
            }
        }
        all
    }
}

#[derive(Default)]
struct Memory {
    keys: Vec<(String, Zeroizing<String>, Rule)>,
    change: Option<String>,
}

impl Safe for Memory {
    fn put(&mut self, key: NewKey) -> Result<String, Fail> {
        if let Some((name, ..)) = self.keys.iter().find(|(_, value, _)| *value == key.value) {
            return Ok(name.clone());
        }
        let mut name = key.name.clone();
        let mut next = 2;
        while self.keys.iter().any(|(taken, ..)| *taken == name) {
            name = format!("{}.{next}", key.name);
            next += 1;
        }
        self.keys.push((name.clone(), key.value, key.rule));
        Ok(name)
    }
    fn remember(&mut self, change: &Change) -> Result<(), Fail> {
        self.change = Some(serde_json::to_string(change)?);
        Ok(())
    }
    fn last_change(&mut self) -> Result<Option<Change>, Fail> {
        let change = self.change.as_deref().map(serde_json::from_str);
        Ok(change.transpose()?)
    }
    fn give_back(&mut self) -> Result<Vec<(String, Zeroizing<String>)>, Fail> {
        let keys = self.keys.iter();
        Ok(keys
            .map(|(name, value, _)| (name.clone(), value.clone()))
            .collect())
    }
    fn put_back(&mut self) -> Result<(), Fail> {
        self.change = None;
        Ok(())
    }
}

#[test]
fn a_file_in_use_waits_for_the_next_undo() {
    let folder = std::env::temp_dir().join(format!("hushkey-busy-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let path = folder.join(".env");
    let source = Source::File {
        path: path.clone(),
        format: Format::Copy,
    };
    let held = || {
        use std::os::windows::fs::OpenOptionsExt;
        // Others may read it and nothing else, as with many editors.
        let mut open = std::fs::File::options();
        open.read(true).share_mode(1).open(&path).unwrap()
    };

    std::fs::write(&path, "KEY=hushkey:KEY\n").unwrap();
    let busy = held();
    assert!(write(&source, "KEY=hushkey:KEY\n", "KEY=real\n").is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "KEY=hushkey:KEY\n");
    assert_eq!(
        std::fs::read_dir(&folder).unwrap().count(),
        1,
        "nothing left behind"
    );

    let release = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(200));
        drop(busy);
    });
    assert!(write(&source, "KEY=hushkey:KEY\n", "KEY=real\n").unwrap());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "KEY=real\n");
    release.join().unwrap();

    // Windows can lose the old file halfway. The new one then takes its place.
    let next = path.with_added_extension("hushkey-new");
    std::fs::rename(&path, &next).unwrap();
    replace(&path, &next).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "KEY=real\n");
    std::fs::remove_dir_all(folder).unwrap();
}

#[test]
fn moves_every_key_and_puts_back_every_byte() {
    let fake = Fake::new();
    let shop = random(&["sk", "-proj-"], 40);
    let api = random(&["sk", "-proj-"], 40);
    let stripe = random(&["sk", "_live_"], 40);
    let github = random(&["gh", "p_"], 36);
    let linear = random(&["lin", "_api_"], 40);
    let supabase = random(&["sb", "_secret_"], 30);
    let database = random(&[], 20);
    let jwt = random(&[], 40);
    let sign_in = random(&["sk", "-ant-api03-"], 60);
    let account = random(&["tv", "ly-"], 32);
    let secrets = [
        &shop, &api, &stripe, &github, &linear, &supabase, &database, &jwt, &account,
    ];

    fake.write(
        "code/shop/.env",
        &format!("# shop\r\nPORT=3000\r\nOPENAI_API_KEY={shop}\r\nSTRIPE_SECRET_KEY=\"{stripe}\" # live\r\n"),
    );
    fake.write(
        "code/shop/.env.local",
        &format!("SUPABASE_URL=https://abcdefgh.supabase.co\nSUPABASE_SECRET_KEY={supabase}\nJWT_SECRET={jwt}"),
    );
    fake.write("code/shop/.env.example", "OPENAI_API_KEY=your-key-here\n");
    fake.write(
        "code/shop/node_modules/x/.env",
        &format!("OPENAI_API_KEY={}\n", random(&["sk", "-proj-"], 40)),
    );
    fake.write(
        "code/api/.env",
        &format!("OPENAI_API_KEY={api}\nDATABASE_URL=postgres://shop:{database}@db.internal:5432/shop\nNEXT_PUBLIC_KEY=abc\n"),
    );
    fake.write(
        "code/shop/.mcp.json",
        &format!("{{\n  \"mcpServers\": {{\n    \"stripe\": {{\n      \"command\": \"npx\",\n      \"args\": [\"-y\", \"@stripe/mcp\"],\n      \"env\": {{ \"STRIPE_SECRET_KEY\": \"{stripe}\" }}\n    }}\n  }}\n}}\n"),
    );
    let claude = format!(
        "{{\"numStartups\":1,\"mcpServers\":{{\"github\":{{\"type\":\"http\",\"url\":\"https://x.test\",\"headers\":{{\"Authorization\":\"Bearer {github}\"}}}}}},\
         \"projects\":{{\"C:/p\":{{\"mcpServers\":{{\"linear\":{{\"command\":\"cmd\",\"args\":[\"/c\",\"npx\",\"l\",\"--key={linear}\"]}}}}}}}}}}"
    );
    let claude_file = fake.write(".claude.json", &claude);
    fake.write(".claude/backups/.claude.json.backup.17", &claude);
    fake.write(
        ".claude/settings.json",
        &format!("{{\"env\":{{\"ANTHROPIC_API_KEY\":\"{sign_in}\"}}}}"),
    );
    fake.write(
        ".codex/config.toml",
        &format!("model = \"x\"\n\n[mcp_servers.stripe]\ncommand = \"npx\"\nargs = [\"-y\", \"@stripe/mcp\"]\n\n[mcp_servers.stripe.env]\nSTRIPE_SECRET_KEY = \"{stripe}\"\n"),
    );
    account::tests::create(
        &fake.pc.variables,
        &[("PATH", "C:\\one;C:\\two"), ("TAVILY_API_KEY", &account)],
    );

    let before = fake.files();
    let first = scan(&fake.pc, &fake.pc.home.join("code"));
    assert_eq!(
        first.keys().len(),
        secrets.len() + 1,
        "the sign-in key is found too"
    );
    assert!(first.unread.is_empty());

    let mut safe = Memory::default();
    let stays = |kind: &Kind| !matches!(kind, Kind::SignsIn(_));
    let moved = move_keys(&first, &mut safe, stays, 1).unwrap();
    assert!(moved.skipped.is_empty());
    assert_eq!(moved.files, 8);

    let after = fake.files();
    let (variables, _) = account::read(&fake.pc.variables).unwrap();
    for secret in secrets {
        assert!(
            after
                .values()
                .chain([&variables])
                .all(|text| !text.contains(secret.as_str()))
        );
    }
    assert!(after[&claude_file].contains("Bearer hushkey:GITHUB_TOKEN"));
    assert!(
        after
            .values()
            .any(|t| t.contains(":hushkey:DATABASE_URL@db.internal"))
    );
    assert!(variables.contains("hushkey:TAVILY_API_KEY") && variables.contains("C:\\one;C:\\two"));

    let hosts = |name: &str| {
        let key = safe.keys.iter().find(|(n, ..)| n == name).unwrap();
        key.2.hosts.clone()
    };
    assert_eq!(hosts("SUPABASE_SECRET_KEY"), ["abcdefgh.supabase.co"]);
    assert!(hosts("DATABASE_URL").is_empty());

    let second = scan(&fake.pc, &fake.pc.home.join("code"));
    assert_eq!(second.keys().len(), 1);

    // Claude Code rewrites its settings all the time.
    let busy = after[&claude_file].replace("\"numStartups\":1", "\"numStartups\":2");
    std::fs::write(&claude_file, busy).unwrap();

    let undone = undo(&mut safe).unwrap().unwrap();
    assert_eq!(
        (undone.same, undone.newer.len(), undone.missing.len()),
        (7, 1, 0)
    );
    let mut expected = before;
    expected.insert(
        claude_file,
        claude.replace("\"numStartups\":1", "\"numStartups\":2"),
    );
    assert_eq!(fake.files(), expected);
    let (variables, _) = account::read(&fake.pc.variables).unwrap();
    assert!(variables.contains(&account));
    assert!(undo(&mut safe).unwrap().is_none());
}

#[test]
fn leaves_a_file_alone_that_changed_in_the_meantime() {
    let fake = Fake::new();
    account::tests::create(&fake.pc.variables, &[]);
    let key = random(&["sk", "-proj-"], 40);
    let file = fake.write("code/.env", &format!("OPENAI_API_KEY={key}\n"));
    let found = scan(&fake.pc, &fake.pc.home.join("code"));
    let newer = format!("OPENAI_API_KEY={key}\nNEW=1\n");
    std::fs::write(&file, &newer).unwrap();
    let moved = move_keys(&found, &mut Memory::default(), |_| true, 1).unwrap();
    assert_eq!((moved.files, moved.skipped.len()), (0, 1));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), newer);
    assert_eq!(fake.files().len(), 1, "no second file stays behind");
}

#[test]
fn does_not_take_ordinary_values_for_keys() {
    let fake = Fake::new();
    account::tests::create(&fake.pc.variables, &[]);
    fake.write(
        "code/.env",
        "KEYBOARD_LAYOUT=us\nTOKEN_LIMIT=200000\nSECRET_PATH=C:\\keys\\one\\two\\three\nAPI_KEY=<your key>\n\
         NEXT_PUBLIC_KEY=pk_abcdefghijklmnop\nMONKEY=business-as-usual-1234\nSITE=https://shop.example/a\n\
         OPENAI_API_KEY=\nGITHUB_TOKEN=${OTHER}\nDATABASE_URL=postgres://localhost/shop\n",
    );
    let found = scan(&fake.pc, &fake.pc.home.join("code"));
    let names: Vec<_> = found
        .places
        .iter()
        .flat_map(|p| &p.found)
        .map(|f| &f.name)
        .collect();
    assert!(names.is_empty(), "{names:?}");
}

/// Prints what a person sees: `cargo test show -- --ignored --nocapture`.
#[test]
#[ignore = "shows the report"]
fn show() {
    let fake = Fake::new();
    let k = |start: &[&str], n| random(start, n);
    let stripe = k(&["sk", "_live_"], 40);
    account::tests::create(
        &fake.pc.variables,
        &[("TAVILY_API_KEY", &k(&["tv", "ly-"], 32))],
    );
    fake.write("code/api/.env", &format!("ANTHROPIC_API_KEY={}\nOPENAI_API_KEY={}\nDATABASE_URL=postgres://shop:{}@db.internal:5432/shop\n", k(&["sk", "-ant-api03-"], 60), k(&["sk", "-proj-"], 40), k(&[], 20)));
    fake.write(
        "code/storefront/.env",
        &format!(
            "OPENAI_API_KEY={}\nSTRIPE_SECRET_KEY={stripe}\nNEXT_PUBLIC_KEY=a\nMAP_KEY={}\n",
            k(&["sk", "-proj-"], 40),
            k(&[], 30)
        ),
    );
    fake.write("code/storefront/.mcp.json", &format!("{{\"mcpServers\":{{\"stripe\":{{\"command\":\"npx\",\"args\":[\"-y\",\"@stripe/mcp\"],\"env\":{{\"STRIPE_SECRET_KEY\":\"{stripe}\"}}}}}}}}"));
    fake.write(".claude.json", &format!("{{\"mcpServers\":{{\"github\":{{\"url\":\"https://x.test\",\"headers\":{{\"Authorization\":\"Bearer {}\"}}}}}}}}", k(&["gh", "p_"], 36)));
    let start = std::time::Instant::now();
    let found = scan(&fake.pc, &fake.pc.home.join("code"));
    report::print_found(&found, start.elapsed());
    let moved = move_keys(
        &found,
        &mut Memory::default(),
        |k| !matches!(k, Kind::SignsIn(_)),
        1,
    )
    .unwrap();
    report::print_moved(&moved, found.keys().len(), 0);
}
