//! A made-up PC. Every key is put together at run time, so no text shaped like
//! a key stands in this repository.

use super::*;
use crate::vault::Standing;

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
            for entry in std::fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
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
    lose_key: bool,
    interrupt: bool,
    full: bool,
}

impl Safe for Memory {
    fn put(&mut self, key: NewKey) -> Result<Stored, Fail> {
        // Here the value is its own generation.
        let generation = fingerprint(&*key.value);
        // Like the vault: for a password, a yes would confirm a guess.
        let is_known = |(_, value, rule): &&(String, Zeroizing<String>, Rule)| {
            rule.standing == Standing::StandIn && *value == key.value && *rule == key.rule
        };
        if let Some((name, ..)) = self.keys.iter().find(is_known) {
            let name = name.clone();
            return Ok(Stored { name, generation });
        }
        let mut name = key.name.clone();
        let mut next = 2;
        while self.keys.iter().any(|(taken, ..)| *taken == name) {
            name = format!("{}-{next}", key.name);
            next += 1;
        }
        self.keys.push((name.clone(), key.value, key.rule));
        Ok(Stored { name, generation })
    }
    fn remember(&mut self, change: &Change) -> Result<(), Fail> {
        self.change = Some(serde_json::to_string(change)?);
        Ok(())
    }
    fn last_change(&mut self) -> Result<Option<Change>, Fail> {
        let change = self.change.as_deref().map(serde_json::from_str);
        Ok(change.transpose()?)
    }
    fn give_back(&mut self) -> Result<undo::Keys, Fail> {
        let keys = self.keys.iter();
        Ok(keys
            .map(|(name, value, _)| (name.clone(), (fingerprint(&**value), value.clone())))
            .collect())
    }
    fn verify(&mut self, keys: BTreeMap<String, String>) -> Result<(), Fail> {
        if self.interrupt {
            panic!("terminal closed after replacement");
        }
        if self.lose_key {
            self.keys.clear();
        }
        for (name, generation) in keys {
            let mut keys = self.keys.iter();
            if !keys.any(|(n, value, _)| *n == name && generation == fingerprint(&**value)) {
                return Err("A key is missing.".into());
            }
        }
        Ok(())
    }
    fn finish(&mut self, previous: &Change, remaining: &Change) -> Result<(), Fail> {
        if self.full && remaining.files.is_empty() {
            return Err(std::io::Error::from_raw_os_error(112).into());
        }
        if self.change.as_deref() == Some(&serde_json::to_string(previous)?) {
            self.change =
                (!remaining.files.is_empty()).then(|| serde_json::to_string(remaining).unwrap());
        }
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
    assert!(
        write(
            &source,
            "busy",
            "KEY=hushkey:KEY\n",
            "KEY=real\n",
            || Ok(())
        )
        .is_err()
    );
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
    assert!(
        write(
            &source,
            "busy",
            "KEY=hushkey:KEY\n",
            "KEY=real\n",
            || Ok(())
        )
        .unwrap()
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "KEY=real\n");
    release.join().unwrap();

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
    // The fourth server is a web address, so nothing starts it.
    assert_eq!(moved.servers, 3);

    let after = fake.files();
    let variables: String = account::read(&fake.pc.variables)
        .unwrap()
        .0
        .into_iter()
        .map(|(_, v)| v)
        .collect();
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
    let busy = after[&claude_file].replace("\"numStartups\":1", "\"numStartups\":1000");
    std::fs::write(&claude_file, busy).unwrap();

    let undone = undo(&mut safe, |_| ()).unwrap().unwrap();
    assert_eq!(
        (undone.same, undone.newer.len(), undone.waiting.len()),
        (7, 1, 0)
    );
    let mut expected = before;
    expected.insert(
        claude_file,
        claude.replace("\"numStartups\":1", "\"numStartups\":1000"),
    );
    assert_eq!(fake.files(), expected);
    let variables: String = account::read(&fake.pc.variables)
        .unwrap()
        .0
        .into_iter()
        .map(|(_, v)| v)
        .collect();
    assert!(variables.contains(&account));
    assert!(undo(&mut safe, |_| ()).unwrap().is_none());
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
    assert!(moved.names.is_empty() && moved.stored.contains_key("OPENAI_API_KEY"));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), newer);
    assert_eq!(fake.files().len(), 1, "no second file stays behind");
}

#[test]
fn the_number_of_open_keys_is_unknown_once_a_file_cannot_be_read() {
    let fake = Fake::new();
    account::tests::create(&fake.pc.variables, &[]);
    let (path, text) = one_key(&fake);
    let look = || scan(&fake.pc, &fake.pc.home.join("code"));
    let before = look();
    let moved = move_keys(&before, &mut Memory::default(), |_| true, 1).unwrap();
    let left = |after: &Scan| report::still_open(&before, after, &moved.copies(after));
    assert_eq!(left(&look()), Some(0));
    std::fs::write(&path, b"OPENAI_API_KEY=\xff").unwrap();
    assert_eq!(left(&look()), None);
    fake.write("code/.env.local", &text);
    assert_eq!(left(&look()), None, "one more or two");

    // One that could not be read before either may hold the same key.
    let broken = fake.write("code/broken/.mcp.json", "{");
    std::fs::write(&path, text).unwrap();
    let before = look();
    let moved = move_keys(&before, &mut Memory::default(), |_| true, 1).unwrap();
    let left = |after: &Scan| report::still_open(&before, after, &moved.copies(after));
    assert_eq!((before.unread.len(), left(&look())), (1, None));
    std::fs::remove_file(broken).unwrap();
    assert_eq!(left(&look()), Some(0));
}

/// Someone saves a file between the scan and the move. What it holds then counts.
#[test]
fn what_is_left_is_read_after_the_move() {
    for (now, places) in [
        ("OPENAI_API_KEY=KEY\n# KEY\n", 0),
        ("PORT=1\nOPENAI_API_KEY=KEY\n", 0),
        ("# it was KEY\n", 1),
        ("PORT=1\n", 0),
    ] {
        let fake = Fake::new();
        account::tests::create(&fake.pc.variables, &[]);
        let (_, text) = one_key(&fake);
        let key = text.trim_end().split_once('=').unwrap().1;
        let other = fake.write("code/.env.local", &text);
        let look = || scan(&fake.pc, &fake.pc.home.join("code"));
        let before = look();
        std::fs::write(&other, now.replace("KEY\n", &format!("{key}\n"))).unwrap();
        let moved = move_keys(&before, &mut Memory::default(), |_| true, 1).unwrap();
        assert_eq!((moved.files, moved.skipped.len()), (1, 1));
        let after = look();
        let copies = moved.copies(&after);
        assert_eq!(copies.len(), places, "{now}");
        let left = usize::from(now.contains("KEY\n"));
        assert_eq!(
            report::still_open(&before, &after, &copies),
            Some(left),
            "{now}"
        );
    }
}

#[test]
fn does_not_take_ordinary_values_for_keys() {
    let fake = Fake::new();
    account::tests::create(&fake.pc.variables, &[]);
    fake.write(
        "code/.env",
        "KEYBOARD_LAYOUT=us\nTOKEN_LIMIT=200000\nSECRET_PATH=C:\\keys\\one\\two\\three\nAPI_KEY=<your key>\n\
         NEXT_PUBLIC_KEY=pk_abcdefghijklmnop\nMONKEY=business-as-usual-1234\nSITE=https://shop.example/a\n\
         OPENAI_API_KEY=\nGITHUB_TOKEN=${OTHER}\nDATABASE_URL=postgres://localhost/shop\n\
         DB_PASSWORD=\nMAIL_PASSWORD= # optional\nREDIS_PASSWORD=null\n# DB_PASSWORD=postgres\n\
         #SECRET_KEY_BASE=change-me-in-production\nPASSWORD_MIN_LENGTH=12\nJWT_PRIVATE_KEY_PATH=./key.pem\n\
         DB_PASSWORD_FILE=/run/secrets/db\nAWS_ACCESS_KEY_ID=AKIAQ3EXMPL7TZ5WB2NK\nCACHE=redis://root:root@cache\n\
         REAL_PASSWORD=Abcdef123\n",
    );
    let found = scan(&fake.pc, &fake.pc.home.join("code"));
    let names: Vec<_> = found
        .places
        .iter()
        .flat_map(|p| &p.found)
        .map(|f| &f.name)
        .collect();
    // The last line shows that the file was read to its end.
    assert_eq!(names, ["REAL_PASSWORD"]);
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
    let after = scan(&fake.pc, &fake.pc.home.join("code"));
    report::print_moved(&moved, &found, &after);
}

fn one_key(fake: &Fake) -> (PathBuf, String) {
    let text = format!("OPENAI_API_KEY={}\n", random(&["sk", "-proj-"], 40));
    (fake.write("code/.env", &text), text)
}

fn move_all(fake: &Fake, safe: &mut Memory) -> Moved {
    let found = scan(&fake.pc, &fake.pc.home.join("code"));
    move_keys(&found, safe, |_| true, 1).unwrap()
}

/// The places that still hold a moved key, and the names of the keys.
fn copies(fake: &Fake, moved: &Moved) -> Vec<(String, Vec<String>)> {
    let after = scan(&fake.pc, &fake.pc.home.join("code"));
    let copies = moved.copies(&after);
    let names = |all: BTreeMap<&str, &str>| all.into_keys().map(str::to_owned).collect();
    let copies = copies.into_iter();
    copies
        .map(|(place, all)| (place.to_owned(), names(all)))
        .collect()
}

#[test]
fn a_file_that_is_in_use_is_named_in_plain_words() {
    use std::os::windows::fs::OpenOptionsExt;
    let fake = Fake::new();
    let (path, _) = one_key(&fake);
    let mut open = std::fs::File::options();
    let _busy = open.read(true).share_mode(0).open(&path).unwrap();
    let found = scan(&fake.pc, &fake.pc.home.join("code"));
    let (_, why) = found.unread.iter().find(|(file, _)| *file == path).unwrap();
    assert_eq!(why, "another program has it open");
}

#[test]
fn staging_leaves_a_neighbours_file_alone() {
    let fake = Fake::new();
    one_key(&fake);
    let sibling = fake.write("code/.env.hushkey-new", "other work");
    let mut safe = Memory::default();
    assert_eq!(move_all(&fake, &mut safe).files, 1);
    undo(&mut safe, |_| ()).unwrap();
    assert_eq!(std::fs::read_to_string(sibling).unwrap(), "other work");
}

#[test]
fn a_missing_key_rolls_back_the_file() {
    let fake = Fake::new();
    let (path, old) = one_key(&fake);
    let mut safe = Memory {
        lose_key: true,
        ..Memory::default()
    };
    let moved = move_all(&fake, &mut safe);
    assert_eq!(std::fs::read_to_string(path).unwrap(), old);
    assert_eq!((moved.files, moved.skipped.len()), (0, 1));
}

/// In a file that someone changed, a reference means its key wherever it stands:
/// twice, under another name, in a comment, or in text with escapes.
#[test]
fn every_reference_in_a_changed_file_becomes_its_key() {
    let fake = Fake::new();
    let (path, old) = one_key(&fake);
    let key = old.trim_end().split_once('=').unwrap().1;
    let agent = fake.write(
        "code/.mcp.json",
        &format!(r#"{{"mcpServers":{{"a":{{"command":"node","args":["--token","{key}"]}}}}}}"#),
    );
    let mut safe = Memory::default();
    assert_eq!(move_all(&fake, &mut safe).files, 2);
    let reference = "hushkey:OPENAI_API_KEY";
    let env =
        format!("# {reference}\nA={reference},{reference}\nB='{reference}'\nC=hushkey:OTHER\n");
    std::fs::write(&path, &env).unwrap();
    let json = format!(
        "{{\n// why\n\"mcpServers\":{{\"a\":{{\"command\":\"hushkey\",\"args\":[\"run\",\"node\",\n// this\n\
         \"--other\",\"{reference}\"],\"env\":{{\"NOTE\":\"one\\n{reference}\"}}}}}}}}"
    );
    std::fs::write(&agent, &json).unwrap();
    let undone = undo(&mut safe, |_| ()).unwrap().unwrap();
    // The first line of `.env` is a sentence and no value.
    assert_eq!((undone.newer.len(), undone.stay.len()), (2, 1));
    assert!(undone.stay[0].contains("does not change"));
    let read = |path: &Path| std::fs::read_to_string(path).unwrap();
    let values = env.replace(reference, key);
    let values = values.replacen(key, reference, 1);
    assert_eq!(read(&path), values);
    let json = json
        .replace(reference, key)
        .replace("\"hushkey\"", "\"node\"");
    assert_eq!(read(&agent), json.replace("\"run\",\"node\",\n", ""));
    assert!(undo(&mut safe, |_| ()).unwrap().is_none());
}

/// A key that was replaced since then goes back as it is now.
#[test]
fn a_replaced_key_goes_back_new_and_a_deleted_one_is_named() {
    for deleted in [false, true] {
        let fake = Fake::new();
        let (path, old) = one_key(&fake);
        let line = format!("STRIPE_SECRET_KEY={}\n", random(&["sk", "_live_"], 40));
        std::fs::write(&path, old + &line).unwrap();
        let mut safe = Memory::default();
        move_all(&fake, &mut safe);
        let mut all = safe.keys.iter();
        let at = all.position(|(name, ..)| name == "OPENAI_API_KEY").unwrap();
        let newer = random(&["sk", "-proj-"], 40);
        match deleted {
            true => drop(safe.keys.remove(at)),
            false => safe.keys[at].1 = newer.clone().into(),
        }
        let undone = undo(&mut safe, |_| ()).unwrap().unwrap();
        let stands = if deleted {
            "hushkey:OPENAI_API_KEY"
        } else {
            &newer
        };
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text, format!("OPENAI_API_KEY={stands}\n{line}"));
        let named = undone
            .stay
            .iter()
            .any(|line| line.contains("you deleted the key"));
        assert_eq!((undone.same, named), (0, deleted));
        assert!(safe.change.is_none());
    }
}

#[test]
fn a_renamed_windows_variable_is_not_the_original() {
    let fake = Fake::new();
    let key = &fake.pc.variables;
    let value = random(&["tv", "ly-"], 32);
    account::tests::create(key, &[("TAVILY_API_KEY", &value)]);
    let found = scan(&fake.pc, &fake.pc.home);
    assert_eq!(found.keys().len(), 1);
    account::tests::remove(key);
    account::tests::create(key, &[("SOMETHING_ELSE", &value)]);
    let moved = move_keys(&found, &mut Memory::default(), |_| true, 1).unwrap();
    assert_eq!((moved.files, moved.skipped.len()), (0, 1));
    assert_eq!(account::read(key).unwrap().0[0].1, value);
}

#[test]
fn wrappers_round_trip_inline_tables_and_absent_args() {
    let fake = Fake::new();
    let key = random(&["sk", "-proj-"], 40);
    let path = fake.write(
        "code/.codex/config.toml",
        &format!("[mcp_servers]\r\na = {{command='npx', env={{OPENAI_API_KEY='{key}'}}}}\r\n"),
    );
    let json = fake.write(
        "code/.mcp.json",
        &format!(
            r#"{{"mcpServers":{{"a":{{"command":"node","env":{{"OPENAI_API_KEY":"{key}"}}}}}}}}"#
        ),
    );
    let before = fake.files();
    let mut safe = Memory::default();
    assert_eq!(move_all(&fake, &mut safe).files, 2);
    for reading in [slots::toml(&read(&path)), slots::json(&read(&json))] {
        let servers = reading.unwrap().servers;
        assert!(servers[0].command.as_ref().unwrap().is_wrapped());
    }
    assert_eq!(undo(&mut safe, |_| ()).unwrap().unwrap().same, 2);
    assert_eq!(before, fake.files());
}

#[test]
fn a_declined_equal_password_stays_in_the_url() {
    let fake = Fake::new();
    let key = random(&["sk", "-proj-"], 40);
    let url = format!("DATABASE_URL=postgres://x:{key}@db.invalid/s\n");
    let path = fake.write("code/.env", &format!("OPENAI_API_KEY={key}\n{url}"));
    let backup = fake.write(".claude.json.backup.1", &url);
    let found = scan(&fake.pc, &fake.pc.home.join("code"));
    assert_eq!(found.places[0].found.len(), 2);
    let mut safe = Memory::default();
    move_keys(&found, &mut safe, |k| matches!(k, Kind::StandIn { .. }), 1).unwrap();
    assert_eq!(std::fs::read_to_string(backup).unwrap(), url);
    assert_eq!(
        std::fs::read_to_string(path).unwrap(),
        format!("OPENAI_API_KEY=hushkey:OPENAI_API_KEY\n{url}")
    );
}

#[test]
fn overlapping_backup_matches_never_slice_backwards() {
    let fake = Fake::new();
    let key = random(&["sk", "-proj-"], 40);
    fake.write(
        "code/.env",
        &format!("OPENAI_API_KEY={key}\nOTHER_API_KEY={key}2\n"),
    );
    let copy = fake.write(".claude.json.backup.1", &format!("[\"{key}2\"]"));
    let before = fake.files();
    let mut safe = Memory::default();
    let moved = move_all(&fake, &mut safe);
    assert_eq!(moved.files, 2);
    assert_eq!(
        std::fs::read_to_string(copy).unwrap(),
        "[\"hushkey:OTHER_API_KEY\"]"
    );
    undo(&mut safe, |_| ()).unwrap();
    assert_eq!(before, fake.files());
}

#[test]
fn unread_locations_are_named() {
    let fake = Fake::new();
    let folder = fake.pc.home.join("absent");
    assert_ne!(
        report::scan_at(&fake.pc, &folder, true, &mut Memory::default()).unwrap(),
        0
    );
    let backup = fake.write(".claude.json.backup.1", "");
    std::fs::write(&backup, [0xff]).unwrap();
    let found = scan(&fake.pc, &folder);
    for path in [folder, backup, PathBuf::from(&fake.pc.variables)] {
        assert!(
            found.unread.iter().any(|(p, _)| p == &path),
            "{}",
            path.display()
        );
    }
}

#[test]
fn interrupted_move_resumes_from_the_displaced_file() {
    let fake = Fake::new();
    let (path, old) = one_key(&fake);
    fake.write("code/.env.local", &old);
    let before = fake.files();
    let mut safe = Memory {
        interrupt: true,
        ..Memory::default()
    };
    let result =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| move_all(&fake, &mut safe)));
    assert!(result.is_err());
    assert_ne!(std::fs::read_to_string(&path).unwrap(), old);
    let record = safe.last_change().unwrap().unwrap();
    assert_eq!(record.files.len(), 2);
    assert!(
        !safe
            .change
            .as_ref()
            .unwrap()
            .contains(old.trim_end().split_once('=').unwrap().1)
    );
    for staged in [None, Some("old"), Some("new")] {
        if let Some(name) = staged {
            // The first pass simulated a crash after the swap. Now simulate
            // Windows moving the old file aside but not installing the new one.
            let stage = &record.files[0].stage;
            let dir = path.with_file_name(format!(".hushkey-{stage}"));
            std::fs::create_dir(&dir).unwrap();
            std::fs::rename(&path, dir.join(name)).unwrap();
            safe.change = Some(serde_json::to_string(&record).unwrap());
        }
        let restored = undo(&mut safe, |_| ()).unwrap().unwrap();
        assert_eq!(restored.same, 2);
        assert_eq!(fake.files(), before);
        assert!(undo(&mut safe, |_| ()).unwrap().is_none());
    }
}

#[test]
fn interrupted_undo_can_finish_after_a_full_disk() {
    let fake = Fake::new();
    let (path, old) = one_key(&fake);
    let mut safe = Memory::default();
    move_all(&fake, &mut safe);
    safe.full = true;
    assert!(undo(&mut safe, |_| ()).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), old);
    safe.full = false;
    assert_eq!(undo(&mut safe, |_| ()).unwrap().unwrap().same, 1);
    assert!(undo(&mut safe, |_| ()).unwrap().is_none());
}

/// Each of these once made undo wait for ever, and everything moved before it.
#[test]
fn undo_ends_whatever_someone_did_to_the_file() {
    let key = random(&["sk", "-proj-"], 40);
    let start = r#"{"mcpServers":{"a":{"command":"node","args":["x"],"env":{"OPENAI_API_KEY":""#;
    let old = format!(r#"{start}{key}"}}}}}}}}"#);
    let with = |text: &str, stays: &str| (text.as_bytes().to_vec(), stays.to_owned());
    let utf16 = "{}".encode_utf16().flat_map(u16::to_le_bytes);
    let cases = [
        with(
            r#"{"mcpServers":{"a":{"command":"hushkey"}}}"#,
            "in front of a",
        ),
        with(
            r#"{"mcpServers":{"a":{"command":"hushkey","args":["run","--with","B","node"]}}}"#,
            "",
        ),
        with(
            r#"{"mcpServers":{"a":{"command":"hushkey","args":"run"}}}"#,
            "in front of a",
        ),
        (
            [0xff, 0xfe].into_iter().chain(utf16).collect(),
            "UTF-8".to_owned(),
        ),
    ];
    for (text, stays) in cases {
        let fake = Fake::new();
        let path = fake.write("code/.mcp.json", &old);
        let mut safe = Memory::default();
        assert_eq!(move_all(&fake, &mut safe).files, 1);
        std::fs::write(&path, &text).unwrap();
        let undone = undo(&mut safe, |_| ()).unwrap().unwrap();
        assert!(undone.waiting.is_empty() && safe.change.is_none());
        assert_eq!(undone.stay.len(), usize::from(!stays.is_empty()));
        assert!(
            undone.stay.iter().all(|line| line.contains(&stays)),
            "{:?}",
            undone.stay
        );
        let text = String::from_utf8_lossy(&text).replace("hushkey:OPENAI_API_KEY", &key);
        assert_eq!(
            String::from_utf8_lossy(&std::fs::read(&path).unwrap()),
            text
        );
    }
}

/// The first try had already told the vault which text it would write.
#[test]
fn a_second_undo_after_a_failed_write_does_not_use_old_positions() {
    use std::os::windows::fs::OpenOptionsExt;
    let fake = Fake::new();
    let (path, old) = one_key(&fake);
    let mut safe = Memory::default();
    move_all(&fake, &mut safe);
    let moved = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("PORT=3000\n{moved}")).unwrap();
    let busy = std::fs::File::options()
        .read(true)
        .share_mode(1)
        .open(&path);
    let undone = undo(&mut safe, |_| ()).unwrap().unwrap();
    assert!(
        undone.waiting[0].1.contains("has it open"),
        "{:?}",
        undone.waiting
    );
    drop(busy);
    let undone = undo(&mut safe, |_| ()).unwrap().unwrap();
    assert_eq!((undone.same, undone.newer.len()), (0, 1));
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        format!("PORT=3000\n{old}")
    );
    assert!(safe.change.is_none());
}

/// Someone else's file in the folder of a write stays there and is named.
#[test]
fn a_strangers_file_beside_a_write_is_kept_and_named() {
    for name in ["old", "replaced", "desktop.ini"] {
        let fake = Fake::new();
        let (path, old) = one_key(&fake);
        let mut safe = Memory::default();
        move_all(&fake, &mut safe);
        let stage = &safe.last_change().unwrap().unwrap().files[0].stage;
        let theirs = fake.write(&format!("code/.hushkey-{stage}/{name}"), "PORT=77\n");
        std::fs::write(&path, "PORT=1\nOPENAI_API_KEY=hushkey:OPENAI_API_KEY\n").unwrap();
        let undone = undo(&mut safe, |_| ()).unwrap().unwrap();
        assert!(
            undone.waiting.is_empty() && undone.stay[0].contains(stage),
            "{name}"
        );
        assert_eq!(std::fs::read_to_string(&theirs).unwrap(), "PORT=77\n");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("PORT=1\n{old}")
        );
    }
}

/// Two projects can have a server of the same name.
#[test]
fn undo_leaves_the_server_of_another_project_alone() {
    let fake = Fake::new();
    let key = random(&["sk", "-proj-"], 40);
    let text = format!(
        r#"{{"projects":{{"A":{{"mcpServers":{{"db":{{"command":"node","args":["x"],"env":{{"OPENAI_API_KEY":"{key}"}}}}}}}},"B":{{"mcpServers":{{"db":{{"command":"hushkey","args":["run","python"]}}}}}}}}}}"#
    );
    let path = fake.write(".claude.json", &text);
    let mut safe = Memory::default();
    move_all(&fake, &mut safe);
    let moved = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("{moved}\n")).unwrap();
    undo(&mut safe, |_| ()).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("{text}\n"));
}

/// No program reads a line that is commented out, but an agent can.
#[test]
fn keys_in_comments_and_second_copies_move_too() {
    let fake = Fake::new();
    let (key, password) = (random(&["sk", "-proj-"], 40), random(&[], 20));
    let old = format!(
        "#OPENAI_API_KEY={key}\n  # export OPENAI_API_KEY='{key}' # old\n# see https://x.test/?a=b\n\
         DATABASE_URL=postgres://u:{password}@db/app?password={password}\n"
    );
    let path = fake.write("code/.env", &old);
    let mut safe = Memory::default();
    assert_eq!(move_all(&fake, &mut safe).files, 1);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains(&key) && !text.contains(&password), "{text}");
    assert_eq!(undo(&mut safe, |_| ()).unwrap().unwrap().same, 1);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), old);
}

#[test]
fn a_copy_outside_the_settings_is_named() {
    let fake = Fake::new();
    let key = random(&["sk", "-proj-"], 40);
    fake.write(
        ".claude.json",
        &format!(r#"{{"env":{{"OPENAI_API_KEY":"{key}"}},"history":["use {key}"]}}"#),
    );
    let sign_in = random(&["sk", "-ant-api03-"], 60);
    fake.write(
        ".claude/settings.json",
        &format!(
            r#"{{"env":{{"ANTHROPIC_API_KEY":"{sign_in}","TAVILY_API_KEY":"{key}"}},"note":"or {key}"}}"#
        ),
    );
    let found = scan(&fake.pc, &fake.pc.home.join("code"));
    let chosen = |kind: &Kind| !matches!(kind, Kind::SignsIn(_));
    let moved = move_keys(&found, &mut Memory::default(), chosen, 1).unwrap();
    assert_eq!(moved.files, 2);
    let copies = copies(&fake, &moved);
    // The second file has a key that stays, and a copy of the one that does not.
    assert_eq!(copies.len(), 2);
    assert!(copies[0].0.ends_with(".claude.json"));
    let is_one = |(_, names): &(String, Vec<String>)| names.len() == 1 && names == &copies[0].1;
    assert!(copies.iter().all(is_one), "{copies:?}");
}

#[test]
fn a_link_to_a_folder_is_named_and_not_followed() {
    let fake = Fake::new();
    let (path, _) = one_key(&fake);
    let outside = fake.write("outside/.env", "OUTSIDE_PASSWORD=Abcdef123\n");
    let link = path.with_file_name("link");
    let made = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .args([&link, outside.parent().unwrap()])
        .output();
    assert!(made.unwrap().status.success());
    let found = scan(&fake.pc, &fake.pc.home.join("code"));
    assert!(found.unread.iter().any(|(path, _)| *path == link));
    assert_eq!(found.keys().len(), 1);
    std::fs::remove_dir(&link).unwrap();
}

#[test]
fn a_second_move_or_undo_is_refused_until_the_first_ends() {
    let pipe = random(&[], 26);
    let guard = exclusive(&pipe).unwrap();
    let mut safe = InVault(pipe.clone());
    assert!(
        undo(&mut safe, |_| ())
            .err()
            .unwrap()
            .to_string()
            .contains("Another hushkey command")
    );
    assert!(move_keys(&Scan::default(), &mut safe, |_| true, 1).is_err());
    drop(guard);
    exclusive(&pipe).unwrap();
}

#[test]
fn a_retry_recognizes_restored_bytes_with_a_later_comment() {
    let fake = Fake::new();
    let (path, old) = one_key(&fake);
    let mut safe = Memory::default();
    move_all(&fake, &mut safe);
    let comment = "# a later note\n";
    let moved = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, moved + comment).unwrap();
    safe.full = true;
    assert!(undo(&mut safe, |_| ()).is_err());
    safe.full = false;
    assert!(undo(&mut safe, |_| ()).unwrap().unwrap().waiting.is_empty());
    assert_eq!(std::fs::read_to_string(path).unwrap(), old + comment);
    assert!(safe.change.is_none());
}

#[test]
fn a_reference_to_an_unknown_key_does_not_keep_others_in_plain_text() {
    let fake = Fake::new();
    let (path, old) = one_key(&fake);
    std::fs::write(&path, format!("{old}OTHER=hushkey:MISSING\n")).unwrap();
    assert_eq!(move_all(&fake, &mut Memory::default()).files, 1);
    let text = std::fs::read_to_string(path).unwrap();
    assert_eq!(
        text,
        "OPENAI_API_KEY=hushkey:OPENAI_API_KEY\nOTHER=hushkey:MISSING\n"
    );
}

#[test]
fn a_line_that_was_copied_gets_the_key_twice() {
    let fake = Fake::new();
    let (path, old) = one_key(&fake);
    let mut safe = Memory::default();
    move_all(&fake, &mut safe);
    let text = std::fs::read_to_string(&path).unwrap().repeat(2);
    std::fs::write(&path, &text).unwrap();
    assert_eq!(undo(&mut safe, |_| ()).unwrap().unwrap().newer.len(), 1);
    assert_eq!(std::fs::read_to_string(path).unwrap(), old.repeat(2));
}

#[test]
fn failed_verification_rolls_back_a_windows_variable() {
    let fake = Fake::new();
    let key = &fake.pc.variables;
    let value = random(&["tv", "ly-"], 32);
    account::tests::create(key, &[("TAVILY_API_KEY", &value)]);
    let before = account::read(key).unwrap();
    let mut safe = Memory {
        lose_key: true,
        ..Memory::default()
    };
    let moved = move_all(&fake, &mut safe);
    assert_eq!((moved.files, moved.skipped.len()), (0, 1));
    assert_eq!(account::read(key).unwrap(), before);
    assert!(safe.change.is_none());
}

/// Agents write their settings file at every start, and people add lines on top.
#[test]
fn undo_finds_a_key_whose_place_in_the_file_moved() {
    let fake = Fake::new();
    let (github, linear) = (random(&["gh", "p_"], 36), random(&["lin", "_api_"], 40));
    let settings = |starts: &str| {
        format!(
            r#"{{"starts":{starts},"mcpServers":{{"github":{{"url":"https://x.test","headers":{{"Authorization":"Bearer {github}"}}}},"linear":{{"command":"npx","args":["l"],"env":{{"LINEAR_API_KEY":"{linear}"}}}}}}}}"#
        )
    };
    let agent = fake.write(".claude.json", &settings("9"));
    let (env, old) = one_key(&fake);
    let mut safe = Memory::default();
    assert_eq!(move_all(&fake, &mut safe).files, 2);

    let read = |path: &Path| std::fs::read_to_string(path).unwrap();
    std::fs::write(&agent, read(&agent).replacen("9", "1000", 1)).unwrap();
    std::fs::write(&env, format!("PORT=3000\n{}", read(&env))).unwrap();
    let undone = undo(&mut safe, |_| ()).unwrap().unwrap();
    assert!(undone.waiting.is_empty(), "{:?}", undone.waiting);
    assert_eq!(read(&agent), settings("1000"));
    assert_eq!(read(&env), format!("PORT=3000\n{old}"));
}

/// Claude Code writes its whole file anew, with its own layout.
#[test]
fn undo_unwraps_a_server_in_another_layout() {
    let fake = Fake::new();
    let key = random(&["sk", "-proj-"], 40);
    let agent = fake.write(
        ".claude.json",
        &format!(
            r#"{{"mcpServers":{{"a":{{"command":"npx","args":["-y","x"],"env":{{"OPENAI_API_KEY":"{key}"}}}},"b":{{"command":"tool","env":{{"OPENAI_API_KEY":"{key}"}}}}}}}}"#
        ),
    );
    let mut safe = Memory::default();
    assert_eq!(move_all(&fake, &mut safe).servers, 2);
    let moved: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&agent).unwrap()).unwrap();
    std::fs::write(&agent, serde_json::to_string_pretty(&moved).unwrap()).unwrap();
    assert_eq!(undo(&mut safe, |_| ()).unwrap().unwrap().newer.len(), 1);
    let now: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&agent).unwrap()).unwrap();
    let env = serde_json::json!({ "OPENAI_API_KEY": key });
    assert_eq!(
        now["mcpServers"],
        serde_json::json!({
            "a": { "command": "npx", "args": ["-y", "x"], "env": env },
            "b": { "command": "tool", "args": [], "env": env },
        })
    );
}

#[test]
fn a_server_that_reads_on_from_the_vault_keeps_hushkey_in_front() {
    let fake = Fake::new();
    let key = random(&["sk", "-proj-"], 40);
    let agent = fake.write(
        ".claude.json",
        &format!(r#"{{"mcpServers":{{"a":{{"command":"npx","args":[],"env":{{"OPENAI_API_KEY":"{key}"}}}}}}}}"#),
    );
    let mut safe = Memory::default();
    move_all(&fake, &mut safe);
    let moved = std::fs::read_to_string(&agent).unwrap();
    let more = moved.replace(r#""env":{"#, r#""env":{"OTHER":"hushkey:OTHER","#);
    std::fs::write(&agent, &more).unwrap();
    undo(&mut safe, |_| ()).unwrap();
    let text = std::fs::read_to_string(&agent).unwrap();
    assert_eq!(text, more.replace("hushkey:OPENAI_API_KEY", &key));
}

#[test]
fn files_that_are_gone_do_not_stand_in_the_way() {
    let fake = Fake::new();
    let (path, old) = one_key(&fake);
    let second = fake.write("code/.env.local", &old);
    let third = fake.write("code/.env.test", &old);
    let mut safe = Memory::default();
    assert_eq!(move_all(&fake, &mut safe).files, 3);
    std::fs::remove_file(&second).unwrap();
    std::fs::write(&third, "PORT=1\n").unwrap();
    let undone = undo(&mut safe, |_| ()).unwrap().unwrap();
    assert_eq!((undone.same, undone.waiting.len()), (1, 0));
    assert_eq!(undone.gone.len(), 1);
    assert_eq!(std::fs::read_to_string(path).unwrap(), old);
    assert_eq!(std::fs::read_to_string(third).unwrap(), "PORT=1\n");
    assert!(undo(&mut safe, |_| ()).unwrap().is_none());
}

#[test]
fn one_file_with_two_names_is_read_once_and_as_what_it_is() {
    let fake = Fake::new();
    let key = random(&["sk", "-ant-api03-"], 60);
    let settings = format!(r#"{{"env":{{"ANTHROPIC_API_KEY":"{key}"}}}}"#);
    fake.write(".claude/settings.json", &settings);
    let shouting = fake.pc.home.display().to_string().to_ascii_uppercase();
    let found = scan(&fake.pc, Path::new(&shouting));
    let kinds: Vec<_> = found
        .places
        .iter()
        .flat_map(|p| &p.found)
        .map(|f| &f.kind)
        .collect();
    assert_eq!(kinds, [&Kind::SignsIn("Claude Code")]);
}

#[test]
fn an_agent_keeps_each_key_it_signs_in_with() {
    let fake = Fake::new();
    let key = random(&["AI", "zaSy"], 33);
    let settings = format!(r#"{{"env":{{"GOOGLE_API_KEY":"{key}","GEMINI_API_KEY":"{key}"}}}}"#);
    fake.write(".gemini/settings.json", &settings);
    let found = scan(&fake.pc, &fake.pc.home);
    let kinds = found.places.iter().flat_map(|p| &p.found).map(|f| &f.kind);
    let stays = Kind::SignsIn("Gemini");
    assert_eq!(kinds.collect::<Vec<_>>(), [&stays, &stays]);
}

#[test]
fn a_file_with_a_second_name_elsewhere_is_left_alone() {
    let fake = Fake::new();
    let (path, old) = one_key(&fake);
    std::fs::hard_link(&path, fake.pc.home.join("other.txt")).unwrap();
    let mut safe = Memory::default();
    let moved = move_all(&fake, &mut safe);
    assert!(
        moved.skipped[0].contains("hard link"),
        "{:?}",
        moved.skipped
    );
    assert_eq!(std::fs::read_to_string(path).unwrap(), old);
    assert!(safe.change.is_none());
}

/// Only Cursor itself can send this key, and Cursor starts from the desktop.
#[test]
fn a_key_that_a_desktop_app_sends_itself_stays() {
    let fake = Fake::new();
    let key = random(&["gh", "p_"], 36);
    let text = format!(
        r#"{{"mcpServers":{{"web":{{"url":"https://x.test","headers":{{"Authorization":"Bearer {key}"}}}},"own":{{"command":"npx","env":{{"GITHUB_TOKEN":"{key}"}}}}}}}}"#
    );
    fake.write(".cursor/mcp.json", &text);
    fake.write("code/.vscode/mcp.json", &text);
    fake.write("code/.mcp.json", &text);
    let found = scan(&fake.pc, &fake.pc.home.join("code"));
    let stays = |place: &Place| {
        let kinds = place.found.iter().map(|f| match f.kind {
            Kind::SentBy(app) => app,
            _ => "",
        });
        kinds.collect::<Vec<_>>()
    };
    let all: BTreeSet<_> = found.places.iter().map(stays).collect();
    assert_eq!(
        all,
        BTreeSet::from([vec!["", ""], vec!["Cursor", ""], vec!["VS Code", ""]])
    );
}

#[test]
fn a_backup_gives_up_only_whole_keys_that_were_accepted() {
    let fake = Fake::new();
    let (sign_in, password) = (random(&["sk", "-ant-api03-"], 60), random(&[], 20));
    fake.write(
        ".claude/settings.json",
        &format!(r#"{{"env":{{"ANTHROPIC_API_KEY":"{sign_in}"}}}}"#),
    );
    fake.write(
        "code/.env",
        &format!("OTHER_API_KEY={sign_in}EXTRA\nDATABASE_URL=postgres://u:{password}@db/app\n"),
    );
    let text = format!(
        r#"{{"a":"{sign_in}EXTRA","b":"{password}123","c":"{password}","d":"hushkey:MISSING"}}"#
    );
    let backup = fake.write(".claude.json.backup.1", &text);
    let found = scan(&fake.pc, &fake.pc.home.join("code"));
    let chosen = |kind: &Kind| !matches!(kind, Kind::SignsIn(_));
    let moved = move_keys(&found, &mut Memory::default(), chosen, 1).unwrap();
    assert_eq!(
        (moved.files, moved.skipped.len()),
        (2, 0),
        "{:?}",
        moved.skipped
    );
    let whole = format!(r#""{password}""#);
    assert_eq!(
        std::fs::read_to_string(backup).unwrap(),
        text.replace(&whole, r#""hushkey:DATABASE_URL""#)
    );
}

#[test]
fn a_long_windows_variable_hides_no_other() {
    let fake = Fake::new();
    let key = random(&["tv", "ly-"], 32);
    let long = "x".repeat(70_000);
    account::tests::create(
        &fake.pc.variables,
        &[("BIG", &long), ("TAVILY_API_KEY", &key)],
    );
    let found = scan(&fake.pc, &fake.pc.home);
    assert_eq!(found.keys(), BTreeSet::from([key.as_str()]));
    let mut safe = Memory::default();
    assert_eq!(move_all(&fake, &mut safe).variables, ["TAVILY_API_KEY"]);
}

#[test]
fn two_keys_under_one_long_name_both_move() {
    let fake = Fake::new();
    let name = format!("{}_API_KEY", "A".repeat(91));
    for folder in ["a", "b"] {
        let line = format!("{name}={}\n", random(&["sk", "-proj-"], 40));
        fake.write(&format!("code/{folder}/.env"), &line);
    }
    let mut safe = Memory::default();
    assert_eq!(move_all(&fake, &mut safe).files, 2);
    assert_eq!(safe.keys.len(), 2);
    assert_ne!(safe.keys[0].0, safe.keys[1].0);
    for (name, ..) in &safe.keys {
        vault::check_name(name).unwrap();
    }
}

/// `~/.claude.json` also holds what the person typed, and other projects.
#[test]
fn undo_leaves_sentences_and_earlier_moves_alone() {
    let fake = Fake::new();
    let key = random(&["sk", "-proj-"], 40);
    let server = |value: &str| {
        format!(r#"{{"mcpServers":{{"db":{{"url":"u","env":{{"OPENAI_API_KEY":"{value}"}}}}}}}}"#)
    };
    let file = |starts: u8, a: &str, b: &str| {
        format!(
            r#"{{"starts":{starts},"projects":{{"a":{},"b":{}}},"said":"what is hushkey:OPENAI_API_KEY?"}}"#,
            server(a),
            server(b)
        )
    };
    let reference = "hushkey:OPENAI_API_KEY";
    let path = fake.write(".claude.json", &file(1, reference, &key));
    let mut safe = Memory::default();
    assert_eq!(move_all(&fake, &mut safe).files, 1);
    std::fs::write(&path, file(2, reference, reference)).unwrap();
    let undone = undo(&mut safe, |_| ()).unwrap().unwrap();
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        file(2, reference, &key)
    );
    assert_eq!((undone.newer.len(), undone.stay.len()), (1, 1));

    // What someone wrote since then becomes the key, and the earlier one still stays.
    move_all(&fake, &mut safe);
    let more = file(3, reference, reference)
        .replace(r#""url":"u""#, r#""args":["hushkey:OPENAI_API_KEY"]"#);
    std::fs::write(&path, &more).unwrap();
    undo(&mut safe, |_| ()).unwrap();
    let said =
        |text: &str| text.replace(&format!("what is {key}"), &format!("what is {reference}"));
    let wanted = said(&more.replace(reference, &key));
    let wanted = wanted.replacen(
        &format!(r#""OPENAI_API_KEY":"{key}""#),
        &format!(r#""OPENAI_API_KEY":"{reference}""#),
        1,
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), wanted);
}

/// The vault takes any password, and a file has its own way to write one.
#[test]
fn a_password_with_marks_goes_back_so_that_the_file_still_reads() {
    let json = |value: &str| {
        let value = Spelling::Escapes.spell(value);
        format!(
            r#"{{"mcpServers":{{"a":{{"command":"x","args":[],"env":{{"DB_PASSWORD":"{value}"}}}}}}}}"#
        )
    };
    let toml = |value: &str| {
        let value = Spelling::Escapes.spell(value);
        format!(
            "[mcp_servers.a]\ncommand = \"x\"\nargs = []\n[mcp_servers.a.env]\nDB_PASSWORD = \"{value}\"\n"
        )
    };
    let env = |value: &str| format!("DB_PASSWORD={value}\n");
    let (old, new) = (r#"Tr0ub4"dor\3"#, r#"new pa"ss\next #1"#);
    for line in ["", "\n"] {
        let fake = Fake::new();
        let files = [
            fake.write("code/.mcp.json", &json(old)),
            fake.write("code/.codex/config.toml", &toml(old)),
            fake.write("code/.env", &env(old)),
        ];
        let read = || {
            files
                .each_ref()
                .map(|path| std::fs::read_to_string(path).unwrap())
        };
        let mut safe = Memory::default();
        assert_eq!(move_all(&fake, &mut safe).files, 3);
        assert!(read().iter().all(|text| !text.contains("dor")));
        assert_eq!(undo(&mut safe, |_| ()).unwrap().unwrap().same, 3);
        assert_eq!(read(), [json(old), toml(old), env(old)]);

        move_all(&fake, &mut safe);
        for path in &files {
            let text = std::fs::read_to_string(path).unwrap() + line;
            std::fs::write(path, text).unwrap();
        }
        assert_eq!(safe.keys.len(), 2);
        safe.keys[1].1 = Zeroizing::new(new.to_owned());
        let undone = undo(&mut safe, |_| ()).unwrap().unwrap();
        let [a, b, c] = read();
        assert_eq!((a, b), (json(new) + line, toml(new) + line));
        // Without quotes this line would end at the `#`.
        assert_eq!(c, env("hushkey:DB_PASSWORD-2") + line);
        assert_eq!((undone.newer.len(), undone.stay.len()), (2, 1));
        assert!(undone.stay[0].contains("cannot write this key"));
    }
}

#[test]
fn a_key_in_an_unusual_spelling_is_named() {
    let fake = Fake::new();
    let text =
        r#"{"mcpServers":{"a":{"command":"x","env":{"DB_PASSWORD":"Tr0ub4dor\u00263xyz"}}}}"#;
    let path = fake.write("code/.mcp.json", text);
    let note =
        "# PRIVATE_KEY=\"-----BEGIN PRIVATE KEY-----\n# MIIE\n# -----END PRIVATE KEY-----\"\n";
    fake.write("code/.env", note);
    let found = scan(&fake.pc, &fake.pc.home.join("code"));
    let all = found.places.iter().flat_map(|place| &place.found);
    let stuck = all.filter(|found| matches!(found.kind, Kind::Stuck(_)));
    let stuck: BTreeSet<_> = stuck.map(|found| found.shown.as_str()).collect();
    assert_eq!(stuck, ["# PRIVATE_KEY", "a > DB_PASSWORD"].into());
    assert!(found.is_incomplete());
    move_all(&fake, &mut Memory::default());
    assert_eq!(std::fs::read_to_string(path).unwrap(), text);
}

/// The vault fails at its last write, or the terminal closes before it.
#[test]
fn the_undo_after_a_failure_still_names_what_stays() {
    let key = random(&["sk", "-proj-"], 40);
    let json = format!(
        r#"{{"servers":{{"a":{{"command":"node","args":["x"],"env":{{"OPENAI_API_KEY":"{key}"}}}}}}}}"#
    );
    for (case, why) in ["you deleted the key", "in front of a", "someone else saved"]
        .into_iter()
        .enumerate()
    {
        let fake = Fake::new();
        let path = match case {
            1 => fake.write("code/.mcp.json", &json),
            _ => fake.write(
                "code/.env",
                &format!("OPENAI_API_KEY={key}\nDB_PASSWORD=Tr0ub4dor3\n"),
            ),
        };
        let mut safe = Memory::default();
        move_all(&fake, &mut safe);
        let text = std::fs::read_to_string(&path).unwrap();
        match case {
            0 => safe.keys.retain(|(name, ..)| name != "OPENAI_API_KEY"),
            1 => {
                let other = text.replace(r#""run", "#, r#""run" /* c */, "#);
                std::fs::write(&path, other).unwrap();
            }
            _ => {
                let stage = &safe.last_change().unwrap().unwrap().files[0].stage;
                fake.write(&format!("code/.hushkey-{stage}/replaced"), "PORT=1\n");
                std::fs::write(&path, text + "PORT=2\n").unwrap();
            }
        }
        safe.full = true;
        assert!(undo(&mut safe, |_| ()).is_err());
        safe.full = false;
        let undone = undo(&mut safe, |_| ()).unwrap().unwrap();
        assert_eq!((undone.newer.len(), undone.stay.len()), (1, 1), "{why}");
        assert!(undone.stay[0].contains(why), "{:?}", undone.stay);
        assert!(safe.change.is_none());
    }
}

/// A program held the file at the first try, and the person went on working.
#[test]
fn an_undo_that_could_not_write_starts_afresh() {
    use std::os::windows::fs::OpenOptionsExt;
    for text in ["", "PORT=1\n"] {
        let fake = Fake::new();
        let (path, old) = one_key(&fake);
        let mut safe = Memory::default();
        move_all(&fake, &mut safe);
        let moved = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, format!("# note\n{moved}")).unwrap();
        let busy = std::fs::File::options()
            .read(true)
            .share_mode(1)
            .open(&path)
            .unwrap();
        assert_eq!(undo(&mut safe, |_| ()).unwrap().unwrap().waiting.len(), 1);
        drop(busy);
        let is_moved = text.is_empty();
        std::fs::write(&path, if is_moved { &moved } else { text }).unwrap();
        let undone = undo(&mut safe, |_| ()).unwrap().unwrap();
        assert_eq!(
            (undone.same, undone.newer.len()),
            (usize::from(is_moved), 0)
        );
        let wanted = if is_moved { &old } else { text };
        assert_eq!(std::fs::read_to_string(&path).unwrap(), wanted);
    }
}

#[test]
fn a_server_that_keeps_hushkey_without_a_reason_is_named() {
    let key = random(&["sk", "-proj-"], 40);
    let text = format!(
        r#"{{"mcpServers":{{"a":{{"command":"node","args":["x"],"env":{{"OPENAI_API_KEY":"{key}"}}}}}}}}"#
    );
    for (old, new, name) in [
        (r#""a":"#, r#""search":"#, "in front of search"),
        (r#""run", "#, r#""run" /* c */, "#, "in front of a"),
        // It has a key that no file names.
        (r#""run", "#, r#""run", "--with", "OTHER", "#, ""),
    ] {
        let fake = Fake::new();
        let path = fake.write("code/.mcp.json", &text);
        let mut safe = Memory::default();
        move_all(&fake, &mut safe);
        let moved = std::fs::read_to_string(&path).unwrap().replace(old, new);
        std::fs::write(&path, &moved).unwrap();
        let undone = undo(&mut safe, |_| ()).unwrap().unwrap();
        let stay: Vec<_> = undone
            .stay
            .iter()
            .filter(|line| line.contains(name))
            .collect();
        assert_eq!(
            stay.len(),
            usize::from(!name.is_empty()),
            "{:?}",
            undone.stay
        );
        assert_eq!(stay.len(), undone.stay.len(), "{:?}", undone.stay);
        let now = std::fs::read_to_string(&path).unwrap();
        assert_eq!(now, moved.replace("hushkey:OPENAI_API_KEY", &key));
    }
}

#[test]
fn every_place_that_still_holds_a_moved_key_is_named() {
    let fake = Fake::new();
    let (_, old) = one_key(&fake);
    let key = old.trim_end().split_once('=').unwrap().1;
    fake.write(".claude.json", &format!(r#"{{"history":["use {key}"]}}"#));
    let url = "postgres://u:s3cret@db.internal/app?password=s3cret&ssl=on";
    let path = fake.write(
        "code/.env.local",
        &format!("DATABASE_URL={url}\nSAME=postgres://hushkey:{key}@db\n"),
    );
    let mut safe = Memory::default();
    let moved = move_all(&fake, &mut safe);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains("s3cret") && !text.contains(key), "{text}");
    let copies = copies(&fake, &moved);
    assert_eq!(copies.len(), 1);
    assert!(copies[0].0.contains(".claude.json"));
}

/// Some installers write two zeros at the end of a value.
#[test]
fn a_broken_windows_variable_hides_no_other() {
    let fake = Fake::new();
    fake.write("code/notes.txt", "");
    let name = &fake.pc.variables;
    let value = random(&["tv", "ly-"], 32);
    let two_zeros = format!("{value}\0");
    account::tests::create(name, &[("TAVILY_API_KEY", &two_zeros), ("BROKEN", "a\0b")]);
    let before = account::read(name).unwrap();
    let found = scan(&fake.pc, &fake.pc.home);
    assert_eq!((found.keys().len(), found.unread.len()), (1, 1));
    let mut safe = Memory::default();
    assert_eq!(move_all(&fake, &mut safe).variables, ["TAVILY_API_KEY"]);
    assert_eq!(undo(&mut safe, |_| ()).unwrap().unwrap().same, 1);
    assert_eq!(account::read(name).unwrap(), before);

    // Windows takes a name in other letters for the same variable.
    move_all(&fake, &mut safe);
    account::tests::remove(name);
    account::tests::create(name, &[("Tavily_Api_Key", "hushkey:TAVILY_API_KEY")]);
    assert_eq!(undo(&mut safe, |_| ()).unwrap().unwrap().same, 1);
    assert_eq!(account::read(name).unwrap().0[0].1, value);
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

/// Moves what stands in one file, and says how the file looks then.
fn moved(path: &str, text: &str) -> (Fake, Memory, PathBuf, String) {
    let fake = Fake::new();
    account::tests::create(&fake.pc.variables, &[]);
    let path = fake.write(path, text);
    let mut safe = Memory::default();
    move_all(&fake, &mut safe);
    let now = read(&path);
    (fake, safe, path, now)
}

const ENV: &str = "code/.env";
const JSON: &str = "code/.mcp.json";
const TOML: &str = "code/.codex/config.toml";

#[test]
fn every_copy_of_a_password_moves_and_every_byte_comes_back() {
    let toml = |value: &str| format!("[mcp_servers.a.env]\nDATABASE_URL={value}\n");
    let cases = [
        (
            TOML,
            toml(r#""postgres://u:Abcd1234@db/app?x=\U00000041&password=Abcd1234""#),
        ),
        (
            TOML,
            toml("\"\"\"\r\npostgres://u:Abcd1234@db/app?password=Abcd1234\"\"\""),
        ),
        (TOML, toml("'''postgres://u:Abcd1234@db/app'''")),
        (
            ENV,
            "DATABASE_URL=postgres://user:abc123@db/app?password=abc123&password=abc123\n".into(),
        ),
        (
            ENV,
            "DATABASE_URL=postgres://hushkey:ABC1234@db/app\n".into(),
        ),
        (
            ENV,
            "repo_url=https://ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789@github.com/a\n".into(),
        ),
        (
            ENV,
            "repo2=https://ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789@github.com/a\nDB_PASSWORD=Abcd1234\n".into(),
        ),
        (ENV, "URL=postgres://Abcd1234xy:Abcd1234xy@db/app\n".into()),
        (
            ENV,
            "URL=postgres://u@db/app?password=abc123&sslpassword=abc123\n".into(),
        ),
        (
            ENV,
            "DB_PASSWORD=Abcd1234\n123=postgres://u:Abcd1234@db/app\n".into(),
        ),
        (
            TOML,
            "\u{feff}mcp_servers.a.command='x'\nmcp_servers.a.env.DB_PASSWORD='Abcd1234'\n".into(),
        ),
        (
            ENV,
            "# DB_PASSWORD=\"start\rOTHER_PASSWORD=Abcd1234\r# end\"\r".into(),
        ),
    ];
    for (path, old) in cases {
        let (_fake, mut safe, path, now) = moved(path, &old);
        let keys = ["Abcd1234", "abc123", "ABC1234", "ghp_"];
        assert!(!keys.iter().any(|key| now.contains(key)), "{now}");
        assert!(now.contains("hushkey:"), "{now}");
        assert_eq!(undo(&mut safe, |_| ()).unwrap().unwrap().same, 1, "{old}");
        assert_eq!(read(&path), old);
    }
}

#[test]
fn a_password_that_stands_twice_in_a_line_is_shown_once() {
    let fake = Fake::new();
    let url = "postgres://u:Abcd1234@db/app?password=Abcd1234";
    fake.write(ENV, &format!("DATABASE_URL={url}\nOTHER_URL={url}\n"));
    let found = scan(&fake.pc, &fake.pc.home.join("code"));
    assert_eq!(found.places[0].found.len(), 4);
    assert_eq!(found.places[0].rows().len(), 2);
}

/// `scan` must not call a folder clean while one of these stands in it.
#[test]
fn a_secret_behind_the_question_mark_is_found() {
    let second = "postgres://db/app?sslmode=require&password=Second123";
    let token = format!(
        "https://x.test/mcp?tavilyApiKey={}",
        random(&["tv", "ly-"], 32)
    );
    for (address, key) in [(second, "Second123"), (&token, &token[32..])] {
        let text = format!("DATABASE_URL={address}\n");
        let (_fake, mut safe, path, now) = moved(ENV, &text);
        assert_eq!(now, text.replace(key, "hushkey:DATABASE_URL"));
        assert_eq!(undo(&mut safe, |_| ()).unwrap().unwrap().same, 1);
        assert_eq!(read(&path), text);
    }

    // One that has a name in the vault hides no other.
    for address in [
        "postgres://u:hushkey:DATABASE_URL@db/app?password=Second123",
        "https://hushkey:LOGIN:Second123@x.test/app",
        "postgres://db/app?password=Second123&note=hushkey:Second123",
    ] {
        let (.., now) = moved(ENV, &format!("DATABASE_URL={address}\n"));
        assert!(!now.replace("hushkey:Second123", "").contains("Second123"));
        assert!(now.contains("hushkey:DATABASE_URL"), "{now}");
    }
}

#[test]
fn an_address_with_two_secrets_is_named_and_one_without_is_not() {
    let token = random(&["gh", "p_"], 36);
    let value = random(&["A1b2C3d4E5"], 20);
    let first = |text: String| {
        let fake = Fake::new();
        fake.write(ENV, &text);
        let found = scan(&fake.pc, &fake.pc.home.join("code"));
        let place = found.places.first()?;
        Some((place.found[0].kind.clone(), place.found.len()))
    };
    for address in [
        "postgres://u:Abcd1234@db/app?password=Second123".to_owned(),
        format!("https://{token}:Other123@x.test/app"),
    ] {
        let (kind, _) = first(format!("DATABASE_URL={address}\n")).unwrap();
        assert!(matches!(kind, Kind::Stuck(why) if why.contains("two")));
    }
    // As a password of a person, these are passwords.
    for password in ["x", "X", "x-oauth-basic"] {
        let (kind, count) = first(format!("URL=postgres://shop:{password}@db/app\n")).unwrap();
        assert_eq!(count, 1);
        assert_eq!(kind, Kind::HandedOver(judge::Reason::InsideAddress));
    }
    // What GitHub wants there when the user is the key.
    let alone = first(format!("REPO=https://{token}:x-oauth-basic@github.com/a\n"));
    assert_eq!(
        alone,
        Some((Kind::HandedOver(judge::Reason::InsideAddress), 1))
    );
    // Also if no rule knows the key. A database has users with long names.
    let unknown = random(&["A1b2C3d4E5"], 30);
    for (address, left) in [
        ("https://KEY:x@x.test/a", "https://hushkey:REPO:x@x.test/a"),
        (
            "git+https://KEY:X@x.test/a",
            "git+https://hushkey:REPO:X@x.test/a",
        ),
        ("HTTPS://KEY:x@x.test/a", "HTTPS://hushkey:REPO:x@x.test/a"),
        (
            "postgres://KEY:x@db/app",
            "postgres://KEY:hushkey:REPO@db/app",
        ),
    ] {
        let line = |address: &str| format!("REPO={}\n", address.replace("KEY", &unknown));
        assert_eq!(moved(ENV, &line(address)).3, line(left));
    }
    for name in ["apiKey", "x-access-token", "client_secret", "authtoken"] {
        assert!(first(format!("URL=https://x.test/a?{name}={value}\n")).is_some());
    }
    for address in [
        "https://hushkey:LOGIN@x.test/app".to_owned(),
        "https://someone:x-oauth-basic@x.test/app".to_owned(),
        "https://x.test/a?page=2&lang=de&password=&token=short".to_owned(),
        format!("https://x.test/a?publicKey={value}&pageToken={value}&monkey={value}"),
        format!("https://x.test/a#b?password=Abc1234&apiKey={value}"),
    ] {
        assert_eq!(first(format!("URL={address}\n")), None, "{address}");
    }
}

#[test]
fn a_run_looks_into_the_nearest_folders_first() {
    let fake = Fake::new();
    for (folder, key) in [("a/b/c/d", "DEEP"), ("z", "NEAR")] {
        fake.write(
            &format!("code/{folder}/.env"),
            &format!("K=hushkey:{key}\n"),
        );
    }
    let names = |most| {
        let (files, is_all) = env_files_below(&fake.pc.home.join("code"), most);
        let values = files
            .into_iter()
            .flat_map(|(_, reading)| reading.unwrap().slots);
        (values.map(|slot| slot.value).collect::<Vec<_>>(), is_all)
    };
    assert_eq!(
        names(5),
        (vec!["hushkey:NEAR".into(), "hushkey:DEEP".into()], true)
    );
    assert_eq!(names(3), (vec!["hushkey:NEAR".into()], false));
}

/// The agent takes the last of the two, and a search that takes one passes over the other.
#[test]
fn a_field_that_stands_twice_is_named_and_not_passed_over() {
    let twice = [
        r#"{"env":{"DB_PASSWORD":"Abcd1234"},"env":{"OTHER_PASSWORD":"Zyxw98765"}}"#,
        r#"{"mcpServers":{"a":{"command":"x","args":["--token=Abcd1234"],"args":[]}}}"#,
        r#"{"a":{"servers":{"b":{"headers":{"X-Key":"Abcd1234"},"headers":{}}}}}"#,
        r#"{"mcpServers":{"a":{"url":"https://a.example/?key=Abcd1234","url":"b"}}}"#,
    ];
    for text in twice {
        let fake = Fake::new();
        fake.write("code/.mcp.json", text);
        let found = scan(&fake.pc, &fake.pc.home.join("code"));
        assert!(found.places.is_empty() && found.is_incomplete(), "{text}");
        assert!(found.unread[0].1.contains("in one place"), "{text}");
    }
}

#[test]
fn two_lines_that_say_the_same_are_two_places() {
    let fake = Fake::new();
    fake.write(ENV, "DB_PASSWORD=Abcdef123\nDB_PASSWORD=Abcdef123\n");
    let found = scan(&fake.pc, &fake.pc.home.join("code"));
    assert_eq!(found.places[0].rows().len(), 2);
}

/// The agent sends this address as it stands, so nothing can be swapped in it.
#[test]
fn a_key_in_the_address_of_a_server_is_shown_and_stays() {
    let key = random(&["tv", "ly-"], 32);
    let json =
        format!(r#"{{"mcpServers":{{"t":{{"url":"https://x.test/mcp?tavilyApiKey={key}"}}}}}}"#);
    let toml = format!("[mcp_servers.t]\nurl = \"https://x.test/mcp?tavilyApiKey={key}\"\n");
    let cases = [
        (JSON, &json, false),
        (TOML, &toml, false),
        ("code/.cursor/mcp.json", &json, true),
    ];
    for (path, text, by_the_app) in cases {
        let fake = Fake::new();
        let path = fake.write(path, text);
        let found = scan(&fake.pc, &fake.pc.home.join("code"));
        let kind = &found.places[0].found[0].kind;
        assert_eq!(
            matches!(kind, Kind::SentBy("Cursor")),
            by_the_app,
            "{kind:?}"
        );
        assert_eq!(matches!(kind, Kind::Stuck(_)), !by_the_app, "{kind:?}");
        if !by_the_app {
            move_all(&fake, &mut Memory::default());
            assert_eq!(read(&path), **text);
        }
    }
}

#[test]
fn a_key_goes_only_to_the_one_site_that_stands_beside_it() {
    let key = random(&["sb", "_secret_"], 32);
    let sites = |found: &Scan| match &found.places[0].found[0].kind {
        Kind::StandIn { hosts, .. } => hosts.clone(),
        _ => Vec::new(),
    };
    let cases: [(&str, &[&str]); 6] = [
        ("SUPABASE_URL=https://a.test", &["a.test"]),
        ("Supabase_Url=https://a.test", &["a.test"]),
        ("SUPABASE_URL=https://a.test:8443/x", &["a.test:8443"]),
        (
            "SUPABASE_URL=\nVITE_SUPABASE_URL=https://a.test:443",
            &["a.test"],
        ),
        (
            "SUPABASE_URL=https://a.test\nVITE_SUPABASE_URL=https://b.test",
            &[],
        ),
        ("SUPABASE_URL=http://a.test", &[]),
    ];
    for (text, wanted) in cases {
        let fake = Fake::new();
        fake.write(ENV, &format!("{text}\nSUPABASE_SECRET_KEY={key}\n"));
        assert_eq!(
            sites(&scan(&fake.pc, &fake.pc.home.join("code"))),
            wanted,
            "{text}"
        );
    }
    let fake = Fake::new();
    fake.write("code/notes.txt", "");
    let variables = [
        ("SUPABASE_SECRET_KEY", &*key),
        ("SUPABASE_URL", "https://a.test"),
    ];
    account::tests::create(&fake.pc.variables, &variables);
    assert_eq!(
        sites(&scan(&fake.pc, &fake.pc.home.join("code"))),
        ["a.test"]
    );
}

/// An empty history and one that cannot be read are not the same.
#[test]
fn a_broken_log_is_not_an_empty_one() {
    let line = |at: u64| format!(r#"{{"at":{at},"what":"no","program":"a","key":"K","host":"h"}}"#);
    let shown = report::log_line(&line(1_800_000_000)).unwrap();
    assert!(
        shown.contains("2027-01-1") && shown.contains("K"),
        "{shown}"
    );
    // The second number is too large by so little that it would become the year 1601.
    let without_site = line(1_800_000_000).replace(r#","host":"h""#, "");
    let (far, farther) = (line(u64::MAX), line(1_833_029_933_771));
    for broken in [&far, &farther, &without_site, "{}", "\u{fffd}"] {
        assert_eq!(report::log_line(broken), None, "{broken}");
    }

    let fake = Fake::new();
    let log = fake.write("log.jsonl", "");
    std::fs::write(&log, b"\xff\xff\n{}\n").unwrap();
    assert!(report::log(&fake.pc.home).is_ok());
    // The file before this one, which ended in the middle of a line.
    fake.write("log.old.jsonl", "first\nsecond");
    let lines = report::log_lines(&fake.pc.home).unwrap();
    assert_eq!(lines, ["first", "second", "\u{fffd}\u{fffd}", "{}"]);
    std::fs::remove_file(&log).unwrap();
    std::fs::create_dir(&log).unwrap();
    assert!(report::log(&fake.pc.home).is_err());
}

/// Undo could not write these bytes again, or nothing can stand in front of the
/// server.
#[test]
fn what_undo_could_not_put_back_is_named_and_not_moved() {
    let url = r#"{"env":{"DATABASE_URL":"postgres://u:Abcd1234@db/app?password=\u0041bcd1234"}}"#;
    let args = r#"{"servers":{"a":{"command":"x","args":"y","env":{"DB_PASSWORD":"Abcd1234"}}}}"#;
    for (text, why) in [(url, "written in a way"), (args, "are not a list")] {
        let fake = Fake::new();
        let path = fake.write(JSON, text);
        let found = scan(&fake.pc, &fake.pc.home.join("code"));
        let kind = &found.places[0].found[0].kind;
        assert!(matches!(kind, Kind::Stuck(line) if line.contains(why)));
        assert!(found.is_incomplete());
        move_all(&fake, &mut Memory::default());
        assert_eq!(read(&path), text);
    }
}

#[test]
fn undo_of_a_changed_file_gives_each_field_its_own() {
    let two = "OTHER=hushkey:DB_PASSWORD\nDB_PASSWORD=Abcdef123\n";
    let json = r#"{"env":{"DB_PASSWORD":"Abcdef123"},"history":["hushkey:DB_PASSWORD"]}"#;
    let toml = "[mcp_servers.a.env]\nDB_PASSWORD=\"Abcdef123\"\nOTHER_PASSWORD=\"Zyxw98765\"\n";
    let url = "DATABASE_URL=postgres://hushkey:Abcdef123@db/app\n";
    let headers = r#"{"servers":{"a":{"env":{"DB_PASSWORD":"Abcdef123"},"headers":{"DB_PASSWORD":"hushkey:DB_PASSWORD"}}}}"#;
    let twice = "DB_PASSWORD=hushkey:DB_PASSWORD\nDB_PASSWORD=Abcdef123\n";
    let noted = "DB_PASSWORD=hushkey:DB_PASSWORD # kept\nDB_PASSWORD=Abcdef123 # moved\n";
    let projects = r#"{"projects":{"a":{"mcpServers":{"s":{"url":"https://x.test","headers":{"DB_PASSWORD":"hushkey:DB_PASSWORD"}}}},"b":{"mcpServers":{"s":{"url":"https://x.test","headers":{"DB_PASSWORD":"Abcdef123"}}}},"c":{}}}"#;
    let third = r#""c":{"mcpServers":{"s":{"url":"https://x.test","headers":{"DB_PASSWORD":"hushkey:DB_PASSWORD"}}}}"#;
    let cases = [
        // Another order.
        (
            ENV,
            two,
            two.replace("Abcdef123", "hushkey:DB_PASSWORD")
                .lines()
                .rev()
                .map(|line| format!("{line}\n"))
                .collect(),
            "DB_PASSWORD=Abcdef123\nOTHER=hushkey:DB_PASSWORD\n".to_owned(),
        ),
        // The reference from before is gone, and the new one is as the move wrote it.
        (
            ENV,
            two,
            "DB_PASSWORD=hushkey:DB_PASSWORD\n".to_owned(),
            "DB_PASSWORD=Abcdef123\n".to_owned(),
        ),
        // A server that is written wrong, in a file that is not.
        (
            JSON,
            json,
            json.replace("Abcdef123", "hushkey:DB_PASSWORD").replace(
                "{\"env\"",
                "{\"servers\":{\"a\":{\"args\":\"bad\"}},\"env\"",
            ),
            json.replace(
                "{\"env\"",
                "{\"servers\":{\"a\":{\"args\":\"bad\"}},\"env\"",
            ),
        ),
        // Other quotes.
        (
            TOML,
            toml,
            toml.replace("\"Abcdef123\"", "\"\"\"猫hushkey:DB_PASSWORD\"\"\"")
                .replace("Zyxw98765", "hushkey:OTHER_PASSWORD"),
            toml.replace("\"Abcdef123\"", "\"\"\"猫Abcdef123\"\"\""),
        ),
        // A third project got a copy of the server. The first had its reference before.
        (
            JSON,
            projects,
            projects
                .replace("Abcdef123", "hushkey:DB_PASSWORD")
                .replace("\"c\":{}", third),
            projects.replace(
                "\"c\":{}",
                &third.replace("hushkey:DB_PASSWORD", "Abcdef123"),
            ),
        ),
        // The same field twice.
        (
            JSON,
            headers,
            headers.replace("Abcdef123", "hushkey:DB_PASSWORD") + "\n",
            headers.to_owned() + "\n",
        ),
        (
            ENV,
            twice,
            twice.replace("Abcdef123", "hushkey:DB_PASSWORD") + "PORT=1\n",
            twice.to_owned() + "PORT=1\n",
        ),
        // The same field twice, and then in another order, or with only one of them.
        (
            ENV,
            noted,
            "DB_PASSWORD=hushkey:DB_PASSWORD # moved\nDB_PASSWORD=hushkey:DB_PASSWORD # kept\n"
                .to_owned(),
            "DB_PASSWORD=Abcdef123 # moved\nDB_PASSWORD=hushkey:DB_PASSWORD # kept\n".to_owned(),
        ),
        (
            ENV,
            noted,
            "DB_PASSWORD=hushkey:DB_PASSWORD # moved\n".to_owned(),
            "DB_PASSWORD=Abcdef123 # moved\n".to_owned(),
        ),
        // Nothing but the space in front tells them apart.
        (
            ENV,
            "DB_PASSWORD=hushkey:DB_PASSWORD\n  DB_PASSWORD=Abcdef123\n",
            "  DB_PASSWORD=hushkey:DB_PASSWORD\nDB_PASSWORD=hushkey:DB_PASSWORD\n".to_owned(),
            "  DB_PASSWORD=Abcdef123\nDB_PASSWORD=hushkey:DB_PASSWORD\n".to_owned(),
        ),
        // Another layout, in which no line is as it was.
        (
            JSON,
            headers,
            headers
                .replace("Abcdef123", "hushkey:DB_PASSWORD")
                .replace("},\"", "},\n\""),
            headers.replace("},\"", "},\n\""),
        ),
        // The line that the move wrote has another comment now.
        (
            ENV,
            noted,
            "DB_PASSWORD=hushkey:DB_PASSWORD # new\nDB_PASSWORD=hushkey:DB_PASSWORD # kept\n"
                .to_owned(),
            "DB_PASSWORD=Abcdef123 # new\nDB_PASSWORD=hushkey:DB_PASSWORD # kept\n".to_owned(),
        ),
        // One earlier line is gone and another one has a note. The new one stands.
        (
            ENV,
            "OLD=hushkey:DB_PASSWORD\nALIAS=hushkey:DB_PASSWORD\nDB_PASSWORD=Abcdef123\n",
            "OLD=hushkey:DB_PASSWORD # new\nDB_PASSWORD=hushkey:DB_PASSWORD\n".to_owned(),
            "OLD=hushkey:DB_PASSWORD # new\nDB_PASSWORD=Abcdef123\n".to_owned(),
        ),
        // A user with our name.
        (
            ENV,
            url,
            url.replace("Abcdef123", "hushkey:DATABASE_URL") + "PORT=1\n",
            url.to_owned() + "PORT=1\n",
        ),
    ];
    for (path, old, changed, wanted) in cases {
        let (_fake, mut safe, file, _) = moved(path, old);
        std::fs::write(&file, &changed).unwrap();
        let undone = undo(&mut safe, |_| ()).unwrap().unwrap();
        let mut stay = undone.stay.iter();
        assert!(!stay.any(|why| why.contains("cannot tell")), "{changed}");
        assert_eq!(read(&file), wanted);

        let (_fake, mut safe, path, _) = moved(path, old);
        std::fs::write(&path, &changed).unwrap();
        // The vault fails at the end, and the second undo finds its own work.
        safe.full = true;
        assert!(undo(&mut safe, |_| ()).is_err());
        assert_eq!(read(&path), wanted);
        safe.full = false;
        let undone = undo(&mut safe, |_| ()).unwrap().unwrap();
        assert_eq!((undone.newer.len(), undone.waiting.len()), (1, 0));
        assert_eq!(read(&path), wanted);
    }
}

/// Programs that read `.env` files do not agree on these letters.
#[test]
fn a_password_with_marks_does_not_go_between_other_quotes() {
    for (key, quotes) in [
        (r"Abcd\new123", "\""),
        ("Abcd\"ef123", "\""),
        ("Abcd#ef123", ""),
    ] {
        let line =
            |value: &str, quotes: &str| format!("DB_PASSWORD={quotes}{value}{quotes} # memo\n");
        let (_fake, mut safe, path, now) = moved(ENV, &line(key, "'"));
        assert_eq!(now, line("hushkey:DB_PASSWORD", "'"));
        let changed = line("hushkey:DB_PASSWORD", quotes);
        std::fs::write(&path, &changed).unwrap();
        let undone = undo(&mut safe, |_| ()).unwrap().unwrap();
        assert!(undone.stay[0].contains("cannot write this key"), "{key}");
        assert_eq!(read(&path), changed);

        // Between the same quotes it still means the same.
        let (_fake, mut safe, path, now) = moved(ENV, &line(key, "'"));
        std::fs::write(&path, now + "PORT=1\n").unwrap();
        assert!(undo(&mut safe, |_| ()).unwrap().unwrap().is_all());
        assert_eq!(read(&path), line(key, "'") + "PORT=1\n");
    }
}

/// `\n` in double quotes ends the line.
#[test]
fn a_password_does_not_go_behind_a_backslash() {
    let (_fake, mut safe, path, _) = moved(ENV, "DB_PASSWORD=nAbc1234\n");
    let changed = "DB_PASSWORD=\"\\hushkey:DB_PASSWORD\"\n";
    std::fs::write(&path, changed).unwrap();
    let undone = undo(&mut safe, |_| ()).unwrap().unwrap();
    assert!(undone.stay[0].contains("cannot write this key"));
    assert_eq!(read(&path), changed);
}

/// After the move, no settings hold the key, so the next scan would miss it.
#[test]
fn a_backup_that_cannot_change_is_counted() {
    let fake = Fake::new();
    fake.write(ENV, "DB_PASSWORD=Abcdef123\n");
    let path = fake.write(".claude.json.backup.1", "[\"Abcdef123\"]");
    let read_only = |yes| {
        let mut rights = std::fs::metadata(&path).unwrap().permissions();
        rights.set_readonly(yes);
        std::fs::set_permissions(&path, rights).unwrap();
    };
    read_only(true);
    let moved = move_all(&fake, &mut Memory::default());
    read_only(false);
    assert_eq!((moved.files, moved.skipped.len()), (1, 1));
    let copies = copies(&fake, &moved);
    assert_eq!((copies.len(), &*copies[0].1[0]), (1, "DB_PASSWORD"));
}

/// Someone took the key out of the settings. The backup from before still has it.
#[test]
fn a_key_that_only_a_backup_has_is_found() {
    let fake = Fake::new();
    let (key, newer) = (random(&["gh", "p_"], 36), random(&["gh", "p_"], 36));
    let settings = |key: &str| {
        format!(
            r#"{{"mcpServers":{{"a":{{"type":"http","url":"https://x.test","headers":{{"Authorization":"Bearer {key}"}}}}}},"history":["{key}"]}}"#
        )
    };
    let path = fake.write(".claude/backups/.claude.json.backup.17", &settings(&key));
    let mut safe = Memory::default();
    let moved = move_all(&fake, &mut safe);
    assert_eq!((moved.files, moved.servers), (1, 0));
    assert_eq!(read(&path), settings("hushkey:GITHUB_TOKEN"));
    assert!(undo(&mut safe, |_| ()).unwrap().unwrap().is_all());
    assert_eq!(read(&path), settings(&key));

    // The first of two has a copy of what only the second one names.
    let chat = fake.write(".claude.json.backup.1", &format!("[\"{key}\"]"));
    move_all(&fake, &mut safe);
    assert_eq!(read(&chat), "[\"hushkey:GITHUB_TOKEN\"]");
    undo(&mut safe, |_| ()).unwrap();

    fake.write(".claude.json", &settings(&newer));
    let found = scan(&fake.pc, &fake.pc.home.join("code"));
    assert_eq!(found.keys(), [key.as_str(), newer.as_str()].into());
}

/// A backup is read like settings, whatever its fields are called and however they stand.
#[test]
fn a_backup_keeps_its_names_and_says_what_stays() {
    let run = |text: &str| {
        let fake = Fake::new();
        let path = fake.write(".claude.json.backup.1", text);
        let found = scan(&fake.pc, &fake.pc.home.join("code"));
        let mut safe = Memory::default();
        let chosen = |kind: &Kind| !matches!(kind, Kind::SignsIn(_));
        let moved = move_keys(&found, &mut safe, chosen, 1).unwrap();
        let now = read(&path);
        if moved.files > 0 {
            assert!(undo(&mut safe, |_| ()).unwrap().unwrap().is_all());
            assert_eq!(read(&path), text);
        }
        (found, now)
    };
    let env = |fields: &str| format!(r#"{{"env":{{{fields}}}}}"#);

    // The password is the name of its field, and of a reference beside it.
    let fields = |value: &str| {
        env(&format!(
            r#""DB_PASSWORD":"{value}","OLD":"hushkey:DB_PASSWORD""#
        ))
    };
    let (_, now) = run(&fields("DB_PASSWORD"));
    assert_eq!(now, fields("hushkey:DB_PASSWORD"));

    // An agent signs in with it, so it stays, in any order.
    let key = random(&["A1b2C3d4E5"], 20);
    let fields = [
        format!(r#""OTHER_API_KEY":"{key}""#),
        format!(r#""ANTHROPIC_AUTH_TOKEN":"{key}""#),
    ];
    for fields in [fields.join(","), [&*fields[1], &*fields[0]].join(",")] {
        let (found, now) = run(&env(&fields));
        assert_eq!((found.places[0].rows().len(), now), (2, env(&fields)));
    }

    // The name of a project stays, and its history does not.
    let project = |value: &str| {
        let history = format!(r#""Abcdef123":{{"history":["{value}"]}}"#);
        let projects = format!(r#""C:/Abcdef123":{{{history}}}"#);
        format!(r#"{{"env":{{"DB_PASSWORD":"{value}"}},"projects":{{{projects}}}}}"#)
    };
    let (_, now) = run(&project("Abcdef123"));
    assert_eq!(now, project("hushkey:DB_PASSWORD"));

    // Short, all digits, or the same word in another place.
    for password in ["Abc123", "12345678"] {
        let fields = |value: &str| env(&format!(r#""DB_PASSWORD":"{value}","N":12345678"#));
        assert_eq!(run(&fields(password)).1, fields("hushkey:DB_PASSWORD"));
    }

    // What cannot move is named.
    let (found, _) = run(&env(r#""DB_PASSWORD":"\u0041bcdef123""#));
    assert!(matches!(found.places[0].found[0].kind, Kind::Stuck(_)));
    let twice = r#"{"env":{"DB_PASSWORD":"Abcdef123"},"env":{}}"#;
    for broken in [twice, r#"{"env":{"DB_PASSWORD":"Abcdef123"#] {
        let (found, now) = run(broken);
        let mut unread = found.unread.iter();
        assert!(unread.any(|(path, _)| path.ends_with(".claude.json.backup.1")));
        assert_eq!(now, broken);
    }
}

/// Claude Code sets a file aside that it could not read, and an empty one holds nothing.
#[test]
fn a_backup_that_was_cut_short_is_named() {
    let fake = Fake::new();
    account::tests::create(&fake.pc.variables, &[]);
    fake.write("code/.env", "PORT=1\n");
    let path = fake.write(".claude/backups/.claude.json.corrupted.17", "{\"env\":{");
    fake.write(".claude.json.tmp.1.a", "");
    let found = scan(&fake.pc, &fake.pc.home.join("code"));
    let unread: Vec<_> = found.unread.iter().map(|(path, _)| path).collect();
    assert_eq!(unread, [&path]);

    // With a key of another file in it, also as a name, it stays and is named.
    let broken = r#"{"env":{},"env":{},"names":{"Abcdef123":"x","hushkey:DB_PASSWORD":"y"}}"#;
    std::fs::write(&path, broken).unwrap();
    fake.write(ENV, "DB_PASSWORD=Abcdef123\n");
    let moved = move_all(&fake, &mut Memory::default());
    assert_eq!((moved.files, read(&path)), (1, broken.to_owned()));
    assert_eq!(copies(&fake, &moved).len(), 1);
    assert!(!unread[0].to_str().unwrap()[fake.pc.home.to_str().unwrap().len()..].contains('/'));
}

#[test]
fn undo_tells_the_references_of_a_changed_backup_apart() {
    let fake = Fake::new();
    fake.write(ENV, "DB_PASSWORD=Abcdef123\n");
    let old = "[\"hushkey:DB_PASSWORD\",\"Abcdef123\"]";
    let path = fake.write(".claude.json.backup.1", old);
    let mut safe = Memory::default();
    assert_eq!(move_all(&fake, &mut safe).files, 2);
    std::fs::write(&path, read(&path) + "\n").unwrap();
    undo(&mut safe, |_| ()).unwrap().unwrap();
    assert_eq!(read(&path), format!("{old}\n"));
}

#[test]
fn undo_names_the_wrapper_of_a_copied_server() {
    let server = r#"{"command":"npx","args":["x"],"env":{"DB_PASSWORD":"Abcdef123"}}"#;
    let old = format!(r#"{{"servers":{{"a":{server}}}}}"#);
    let (_fake, mut safe, path, now) = moved(JSON, &old);
    let wrapped = &now[r#"{"servers":{"a":"#.len()..now.len() - 2];
    let both = format!(r#"{{"servers":{{"a":{wrapped},"b":{wrapped}}}}}"#);
    std::fs::write(&path, both).unwrap();
    let undone = undo(&mut safe, |_| ()).unwrap().unwrap();
    assert!(read(&path).starts_with(&old[..old.len() - 2]));
    assert_eq!(undone.stay.len(), 1);
    assert!(undone.stay[0].contains("in front of b"));
}

/// A key in the wrong line would look like a file that is as before.
#[test]
fn undo_names_a_reference_that_it_cannot_tell_apart() {
    let reference = "hushkey:DB_PASSWORD";
    let cases = [
        // One of two lines that look the same is gone, whichever was first.
        (
            "DB_PASSWORD=hushkey:DB_PASSWORD\nDB_PASSWORD=Abcdef123\n",
            format!("DB_PASSWORD={reference}\n"),
        ),
        (
            "DB_PASSWORD=Abcdef123\nDB_PASSWORD=hushkey:DB_PASSWORD\n",
            format!("DB_PASSWORD={reference}\n"),
        ),
        // The earlier line and the new one were both written anew.
        (
            "DB_PASSWORD=hushkey:DB_PASSWORD # kept\nDB_PASSWORD=Abcdef123 # moved\n",
            format!("DB_PASSWORD={reference} # a\nDB_PASSWORD={reference} # b\n"),
        ),
        // A second reference beside an earlier one.
        (
            "OTHER=hushkey:DB_PASSWORD\nDB_PASSWORD=Abcdef123\n",
            format!("OTHER={reference},{reference}\n"),
        ),
        // One of them was written like the other.
        (
            "DB_PASSWORD=hushkey:DB_PASSWORD # kept\nDB_PASSWORD=Abcdef123 # moved\n",
            format!("DB_PASSWORD={reference} # moved\n").repeat(2),
        ),
        (
            "DB_PASSWORD=hushkey:DB_PASSWORD # kept\nDB_PASSWORD=Abcdef123 # moved\n",
            format!("DB_PASSWORD={reference} # kept\n").repeat(2),
        ),
        // The earlier one has another name now, and the new one another note.
        (
            "DB_PASSWORD=hushkey:DB_PASSWORD # kept\nDB_PASSWORD=Abcdef123 # moved\n",
            format!("RENAMED={reference} # kept\nDB_PASSWORD={reference} # b\n"),
        ),
        // The earlier one has the name of the new one now.
        (
            "OLD=hushkey:DB_PASSWORD\nDB_PASSWORD=Abcdef123\n",
            format!("DB_PASSWORD={reference}\n").repeat(2),
        ),
    ];
    for (old, left) in cases {
        let (_fake, mut safe, path, _) = moved(ENV, old);
        std::fs::write(&path, &left).unwrap();
        let undone = undo(&mut safe, |_| ()).unwrap().unwrap();
        assert!(undone.stay[0].contains("cannot tell"), "{left}");
        assert_eq!(read(&path), left);
    }

    // The one that stands as the move wrote it is clear all the same.
    let old = "DB_PASSWORD=hushkey:DB_PASSWORD # kept\nDB_PASSWORD=Abcdef123 # moved\n";
    let (_fake, mut safe, path, _) = moved(ENV, old);
    let left = format!("DB_PASSWORD={reference} # moved\nRENAMED={reference} # kept\n");
    std::fs::write(&path, &left).unwrap();
    assert!(undo(&mut safe, |_| ()).unwrap().unwrap().stay.is_empty());
    let restored = format!("DB_PASSWORD=Abcdef123 # moved\nRENAMED={reference} # kept\n");
    assert_eq!(read(&path), restored);

    // Two new ones cannot both be the one that is gone.
    let left = format!("DB_PASSWORD={reference} # moved\nNEXT={reference}\nBACKUP={reference}\n");
    let (_fake, mut safe, path, _) = moved(ENV, &old.replace("DB_PASSWORD=hushkey", "OLD=hushkey"));
    std::fs::write(&path, &left).unwrap();
    assert_eq!(undo(&mut safe, |_| ()).unwrap().unwrap().stay.len(), 1);
    assert_eq!(read(&path), left.replacen(reference, "Abcdef123", 1));

    // A line that is gone says nothing about another key.
    let old = "OLD=hushkey:DB_PASSWORD\nDB_PASSWORD=Abcdef123\nOTHER_PASSWORD=Other12345\n";
    let (_fake, mut safe, path, now) = moved(ENV, old);
    let edited = |text: &str| {
        text.replace("OTHER_PASSWORD=", "RENAMED=")
            .split_off(now.find('\n').unwrap())
    };
    std::fs::write(&path, edited(&now)).unwrap();
    assert!(undo(&mut safe, |_| ()).unwrap().unwrap().stay.is_empty());
    assert_eq!(read(&path), edited(old));
}

/// Two that have each other's names now, and one that has the name of a third.
#[test]
fn undo_does_not_go_by_names() {
    let json = r#"{"projects":{"old":{"mcpServers":{"x":{"env":{"DB_PASSWORD":"old=hushkey:DB_PASSWORD"}}}},"active":{"mcpServers":{"x":{"env":{"DB_PASSWORD":"Abcdef123"}}}}}}"#;
    let toml = "[mcp_servers.old.env]\nDB_PASSWORD=\"hushkey:DB_PASSWORD\" # kept\n\
                [mcp_servers.active.env]\nDB_PASSWORD=\"Abcdef123\" # moved\n";
    let env = "OLD=hushkey:DB_PASSWORD # kept\nDB_PASSWORD=Abcdef123 # moved\n";
    for (file, text, old, new, other) in [
        (ENV, env, "OLD=", "DB_PASSWORD=", "NEW="),
        (JSON, json, "\"old\":", "\"active\":", "\"archive\":"),
        (".codex/config.toml", toml, ".old.", ".active.", ".archive."),
    ] {
        for is_swapped in [false, true] {
            let (_fake, mut safe, path, now) = moved(file, text);
            let edited = now.replace(old, other).replace(new, old);
            let edited = match is_swapped {
                true => edited.replace(other, new),
                false => edited,
            };
            std::fs::write(&path, &edited).unwrap();
            let undone = undo(&mut safe, |_| ()).unwrap().unwrap();
            assert_eq!((read(&path), undone.stay.len()), (edited, 1));
        }
    }
}

/// Every way to drop, comment out, rename, annotate, and turn around the lines of some
/// files. The key never goes into a line that had a reference before the move, and
/// undo names what stays.
#[test]
fn undo_writes_a_key_only_where_the_move_took_one() {
    let edited = |line: &str, edit: &str| {
        let (name, value) = line.split_once('=').unwrap();
        Some(match edit {
            "drop" => return None,
            "same" => line.to_owned(),
            "comment" => format!("#{line}"),
            "note" => format!("{name}={} # new", value.split(" #").next().unwrap()),
            other => format!("{other}={value}"),
        })
    };
    let edits = [
        "drop",
        "same",
        "comment",
        "note",
        "OLD",
        "ALIAS",
        "DB_PASSWORD",
        "NEW",
    ];
    let (mut tried, mut wrong) = (0, Vec::new());
    // The last line of each is the one that moves.
    for old in [
        "OLD=hushkey:DB_PASSWORD\nDB_PASSWORD=Abcdef123\n",
        "OLD=hushkey:DB_PASSWORD # kept\nDB_PASSWORD=Abcdef123 # moved\n",
        "DB_PASSWORD=hushkey:DB_PASSWORD # kept\nDB_PASSWORD=Abcdef123 # moved\n",
        "OLD=hushkey:DB_PASSWORD\nALIAS=hushkey:DB_PASSWORD\nDB_PASSWORD=Abcdef123\n",
        "OLD=hushkey:DB_PASSWORD # kept\nALIAS=hushkey:DB_PASSWORD # too\nDB_PASSWORD=Abcdef123 # moved\n",
        "OLD=hushkey:DB_PASSWORD # kept\nDB_PASSWORD=hushkey:DB_PASSWORD # too\nDB_PASSWORD=Abcdef123 # moved\n",
    ] {
        let (_fake, mut safe, _, after) = moved(ENV, old);
        let change = safe.last_change().unwrap().unwrap();
        let keys = safe.give_back().unwrap();
        let after: Vec<&str> = after.lines().collect();
        let last = after.len() - 1;
        for n in 0..edits.len().pow(after.len() as u32) {
            let edit = |at: usize| edits[n / edits.len().pow(at as u32) % edits.len()];
            let lines = after.iter().enumerate();
            let mut now: Vec<(usize, String)> = lines
                .filter_map(|(at, line)| Some((at, edited(line, edit(at))?)))
                .collect();
            for _ in 0..2 {
                now.reverse();
                let text: String = now.iter().map(|(_, line)| format!("{line}\n")).collect();
                let (undone, stay) = change.files[0].restored(&text, &keys).unwrap();
                let count = |line: &str| now.iter().filter(|(_, now)| now == line).count();
                // One that looks just like a line after the move cannot be told from it.
                let looks_like = |line: &str, known: &[&str]| {
                    let then = known.iter().filter(|known| **known == line).count();
                    (1..=then).contains(&count(line))
                };
                let are_all_there = after[..last].iter().all(|line| looks_like(line, &after));
                // A line that stands as the move wrote it got the key, so none is missing.
                let is_back = now.iter().any(|(_, line)| looks_like(line, &after[last..]));
                if are_all_there && now.len() == last && !stay.is_empty() {
                    wrong.push(format!("doubt without a reason, in\n{text}"));
                }
                for ((at, line), undone) in now.iter().zip(undone.lines()) {
                    let is_earlier = looks_like(line, &after[..last]);
                    let is_ours = looks_like(line, &after[last..]) || are_all_there && !is_earlier;
                    if *at != last && !is_ours && line != undone {
                        wrong.push(format!("a key in {line}, in\n{text}"));
                    }
                    if looks_like(line, &after[last..]) && !is_earlier {
                        assert_eq!(undone, line.replace("hushkey:DB_PASSWORD", "Abcdef123"));
                    }
                    let is_told = line != undone || !stay.is_empty() || is_earlier || is_back;
                    if *at == last && !is_told {
                        wrong.push(format!("not a word about {line}, in\n{text}"));
                    }
                }
                tried += 1;
            }
        }
    }
    assert_eq!(tried, 2 * (3 * 64 + 3 * 512));
    assert!(
        wrong.is_empty(),
        "{}:\n{}",
        wrong.len(),
        wrong[..6.min(wrong.len())].join("\n")
    );
}

/// Only its first line would move, and the key would stay.
#[test]
fn a_private_key_without_quotes_is_listed_and_stays() {
    let fake = Fake::new();
    let text = "A_KEY=-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq\n-----END PRIVATE KEY-----\n";
    let path = fake.write(ENV, text);
    let found = scan(&fake.pc, &fake.pc.home.join("code"));
    assert!(matches!(found.places[0].found[0].kind, Kind::Stuck(_)));
    let moved = move_all(&fake, &mut Memory::default());
    assert_eq!((moved.files, read(&path)), (0, text.to_owned()));
}

/// The person can end both, and undo says how.
#[test]
fn undo_waits_for_a_broken_file_and_for_a_second_name() {
    let old = r#"{"env":{"DB_PASSWORD":"Abcdef123"}}"#;
    let (fake, mut safe, path, now) = moved(JSON, old);
    std::fs::write(&path, now.replace("}}", "}")).unwrap();
    let waiting = |safe: &mut Memory| undo(safe, |_| ()).unwrap().unwrap().waiting;
    assert!(waiting(&mut safe)[0].1.ends_with("Repair it first."));
    assert_eq!(read(&path), now.replace("}}", "}"));
    std::fs::write(&path, now).unwrap();
    let second = fake.pc.home.join("other.txt");
    std::fs::hard_link(&path, &second).unwrap();
    assert!(waiting(&mut safe)[0].1.contains("Delete the other name"));
    std::fs::remove_file(&second).unwrap();
    assert_eq!(undo(&mut safe, |_| ()).unwrap().unwrap().same, 1);
    assert_eq!(read(&path), old);
}

/// Undo could not say which of them started through Hushkey.
#[test]
fn two_servers_with_one_name_are_named_and_stay() {
    let server = |command: &str, key: &str| {
        format!(r#""a":{{"command":"{command}","args":[],"env":{{"DB_PASSWORD":"{key}"}}}}"#)
    };
    let (one, two) = (server("node", "Abcdef123"), server("python", "Zyxw98765"));
    let old = format!(r#"{{"servers":{{{one},{two}}}}}"#);
    let (fake, safe, path, now) = moved(JSON, &old);
    assert_eq!(now, old);
    assert!(safe.keys.is_empty());
    let found = scan(&fake.pc, &fake.pc.home.join("code"));
    let (_, why) = found.unread.iter().find(|(file, _)| *file == path).unwrap();
    assert!(why.contains(r#"two servers "a""#), "{why}");

    let apart = format!(
        r#"{{"projects":{{"x":{{"mcpServers":{{{one}}}}},"y":{{"mcpServers":{{{two}}}}}}}}}"#
    );
    let (_fake, mut safe, path, now) = moved(JSON, &apart);
    std::fs::write(&path, now + "\n").unwrap();
    assert!(undo(&mut safe, |_| ()).unwrap().unwrap().is_all());
    assert_eq!(read(&path), apart + "\n");
}

/// The terminal closed before anyone could read the result.
#[test]
fn the_next_undo_repeats_a_report_that_nobody_saw() {
    let old = "DB_PASSWORD=Abcdef123\nOTHER_PASSWORD=Other12345\n";
    let (_fake, mut safe, path, _) = moved(ENV, old);
    safe.keys.retain(|(name, ..)| name != "OTHER_PASSWORD");
    let closed = std::panic::AssertUnwindSafe(|| undo(&mut safe, |_| panic!("closed")));
    assert!(std::panic::catch_unwind(closed).is_err());
    let undone = undo(&mut safe, |_| ()).unwrap().unwrap();
    assert_eq!(undone.newer.len(), 1);
    assert!(undone.stay[0].contains("hushkey:OTHER_PASSWORD, because you deleted"));
    assert_eq!(
        read(&path),
        old.replace("Other12345", "hushkey:OTHER_PASSWORD")
    );
    assert!(undo(&mut safe, |_| ()).unwrap().is_none());
}

/// Without the blank that someone added, the text is the one from before the move.
#[test]
fn a_repeated_report_is_the_same_also_for_the_old_text() {
    let old = r#"{"servers":{"a":{"command":"node","args":["x"],"env":{"DB_PASSWORD":"Abcdef123"}}},"history":["hushkey:DB_PASSWORD"]}"#;
    let (_fake, mut safe, path, now) = moved(JSON, old);
    let changed = now.replace(r#""run", "#, r#""run",  "#);
    assert_ne!(changed, now);
    std::fs::write(&path, changed).unwrap();
    let mut first = Vec::new();
    safe.full = true;
    assert!(undo(&mut safe, |undone| first.clone_from(&undone.stay)).is_err());
    assert_eq!(read(&path), old);
    safe.full = false;
    let second = undo(&mut safe, |_| ()).unwrap().unwrap().stay;
    assert_eq!((first.len(), first), (1, second));
}

/// A write was cut off after the swap, and someone had saved just before it.
#[test]
fn recovery_puts_a_save_back_only_over_our_own_text() {
    use std::os::windows::fs::OpenOptionsExt;
    let file = |key: &str, port: u8| format!("DB_PASSWORD={key}\nPORT={port}\n");
    let (key, reference) = ("Abcdef123", "hushkey:DB_PASSWORD");
    // What stands there now, what it is afterwards, and whether the save is named.
    for (now, wanted, named) in [
        (file(key, 1), file(key, 2), false),
        (file(reference, 0), file(key, 0), true),
    ] {
        let (_fake, mut safe, path, _) = moved(ENV, &file(key, 0));
        std::fs::write(&path, file(reference, 1)).unwrap();
        let busy = std::fs::File::options()
            .read(true)
            .share_mode(1)
            .open(&path);
        assert_eq!(undo(&mut safe, |_| ()).unwrap().unwrap().waiting.len(), 1);
        drop(busy);
        let stage = &safe.last_change().unwrap().unwrap().files[0].stage;
        let dir = path.with_file_name(format!(".hushkey-{stage}"));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("old"), file(reference, 2)).unwrap();
        std::fs::write(&path, now).unwrap();
        let undone = undo(&mut safe, |_| ()).unwrap().unwrap();
        assert_eq!(read(&path), wanted);
        assert_eq!(undone.stay.len(), usize::from(named), "{:?}", undone.stay);
        assert_eq!(dir.join("old").exists(), named);
    }
}

/// Windows does not take the Kelvin sign for a `K`.
#[test]
fn two_windows_variables_that_only_look_alike_stay_apart() {
    let fake = Fake::new();
    let key = &fake.pc.variables;
    account::tests::create(key, &[("\u{212a}_PASSWORD", "Other12345")]);
    let mut safe = Memory::default();
    assert_eq!(move_all(&fake, &mut safe).variables, ["\u{212a}_PASSWORD"]);
    account::tests::remove(key);
    let now = [
        ("K_PASSWORD", "hushkey:KEY"),
        ("\u{212a}_PASSWORD", "owner-change"),
    ];
    account::tests::create(key, &now);
    let undone = undo(&mut safe, |_| ()).unwrap().unwrap();
    assert_eq!((undone.same, undone.newer.len()), (0, 0));
    let all = account::read(key).unwrap().0;
    let all: Vec<_> = all.iter().map(|(v, value)| (&*v.name, &**value)).collect();
    assert_eq!(all, now);
}

#[test]
fn tells_passwords_from_paths_sizes_and_examples() {
    let keys = [
        "OTHER_PASSWORD=$7Bk!f2Yp8",
        "DATABASE_URL=postgres://u:%40abc12@localhost",
        "SECOND_URL=postgres://u:Abcd1234@db/app?token=hushkey:FOO",
        "MY_PASSWORD=Abctodo77&55",
        "'QUOTED_PASSWORD'=Abcdef123",
        "KEY_PASSWORD=/9jQ2+xR7k",
        "DOT_PASSWORD=/9jQ2.xR7k",
        "OPEN_PASSWORD=$(k92yTm!",
        "A_PASSWORD=äb:c12345",
        "REPO=https://ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789@github.com/a/b.git",
        "VAULT_SECRET_ID=84896a0c-1347-aa90-a4f6-aca8b7558780",
    ];
    let others = [
        "TENCENT_SECRET_ID=84896a0c-1347-aa90-a4f6-aca8b7558780",
        "DB_PASSWORD=/run/secrets/DB",
        "PRIVATE_KEY=C:\\config\\my.pem",
        "B_PRIVATE_KEY=/Users/Ada/PrivateKeys/db",
        "C_PRIVATE_KEY=.\\secrets\\prod.txt",
        "D_PRIVATE_KEY=\\\\server\\share\\db.txt",
        "PASSWORD_LEN=24",
        "B_PASSWORD=$OTHER",
        "C_PASSWORD=%OTHER%",
        "D_PASSWORD={{ secret }}",
        "E_PASSWORD=$(cat x)",
        "F_PASSWORD=<password>",
        "G_PASSWORD=put-your-password-here",
        "H_PASSWORD=~/key",
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "DSN=https://0123456789abcdef0123456789abcdef@o1.ingest.sentry.io/1",
        "'COLON_PASSWORD': Abcdef123",
        "LOG_MESSAGE=no -----BEGIN PRIVATE KEY----- in it",
    ];
    let fake = Fake::new();
    fake.write(ENV, &[&keys[..], &others[..]].concat().join("\n"));
    let found = scan(&fake.pc, &fake.pc.home.join("code"));
    let found = found.places[0].found.iter().map(|f| &*f.name);
    let name = |line: &'static str| line.split('=').next().unwrap().trim_matches('\'');
    assert_eq!(found.collect::<Vec<_>>(), keys.map(name));
}

/// A number in JSON has no quotes, so a reference in its place would break the file.
#[test]
fn a_password_of_digits_stays_in_a_backup_and_is_named() {
    let fake = Fake::new();
    fake.write(ENV, "DB_PASSWORD=12345678\n");
    let backup = r#"{"number":12345678,"text":"12345678"}"#;
    let path = fake.write(".claude.json.backup.1", backup);
    let moved = move_all(&fake, &mut Memory::default());
    assert_eq!((moved.files, copies(&fake, &moved).len()), (1, 1));
    assert_eq!(read(&path), backup);
}

#[test]
fn a_file_that_cannot_move_stops_no_other() {
    use std::os::windows::ffi::OsStringExt;
    let odd: Vec<u16> = ".env.".encode_utf16().chain([0xd800]).collect();
    let odd = std::ffi::OsString::from_wide(&odd);
    // `args` would end up in another table.
    let toml = "mcp_servers = { a.command='tool', a.env.DB_PASSWORD='Abcd1234' }\n";
    let fake = Fake::new();
    let settings = fake.write(TOML, toml);
    let path = fake.write(ENV, "OTHER_PASSWORD=Other1234\n");
    std::fs::write(path.with_file_name(odd), "ODD_PASSWORD=Oddly1234\n").unwrap();
    let moved = move_all(&fake, &mut Memory::default());
    assert_eq!((moved.files, moved.skipped.len()), (1, 2));
    assert_eq!(read(&path), "OTHER_PASSWORD=hushkey:OTHER_PASSWORD\n");
    assert_eq!(read(&settings), toml);
}

#[test]
fn a_key_in_two_spellings_takes_two_lines_of_the_list() {
    let fake = Fake::new();
    let text = r#"{"servers":{"a":{"env":{"DB_PASSWORD":"Abcdef123"},"headers":{"DB_PASSWORD":"\u0041bcdef123"}}}}"#;
    fake.write(JSON, text);
    let found = scan(&fake.pc, &fake.pc.home.join("code"));
    assert_eq!(found.places[0].rows().len(), 2);
}
