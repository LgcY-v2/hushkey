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
    lose_key: bool,
    interrupt: bool,
    full: bool,
}

impl Safe for Memory {
    fn put(&mut self, key: NewKey) -> Result<Stored, Fail> {
        // Here the value is its own generation.
        let generation = fingerprint(&*key.value);
        if let Some((name, ..)) = self
            .keys
            .iter()
            .find(|(_, value, rule)| *value == key.value && *rule == key.rule)
        {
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
    fn give_back(&mut self) -> Result<Vec<(String, Zeroizing<String>)>, Fail> {
        let keys = self.keys.iter();
        Ok(keys
            .map(|(name, value, _)| (name.clone(), value.clone()))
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

    let undone = undo(&mut safe).unwrap().unwrap();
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
        .into_iter()
        .map(|(_, v)| v)
        .collect();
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

fn one_key(fake: &Fake) -> (PathBuf, String) {
    let text = format!("OPENAI_API_KEY={}\n", random(&["sk", "-proj-"], 40));
    (fake.write("code/.env", &text), text)
}

fn move_all(fake: &Fake, safe: &mut Memory) -> Moved {
    let found = scan(&fake.pc, &fake.pc.home.join("code"));
    move_keys(&found, safe, |_| true, 1).unwrap()
}

#[test]
fn staging_leaves_a_neighbours_file_alone() {
    let fake = Fake::new();
    one_key(&fake);
    let sibling = fake.write("code/.env.hushkey-new", "other work");
    let mut safe = Memory::default();
    assert_eq!(move_all(&fake, &mut safe).files, 1);
    undo(&mut safe).unwrap();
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

#[test]
fn undo_only_restores_its_own_occurrence() {
    let fake = Fake::new();
    let (path, old) = one_key(&fake);
    let mut safe = Memory::default();
    move_all(&fake, &mut safe);
    let extra = "# hushkey:OPENAI_API_KEY\nOTHER=hushkey:OPENAI_API_KEY\n";
    std::fs::write(
        &path,
        format!("OPENAI_API_KEY=hushkey:OPENAI_API_KEY\n{extra}"),
    )
    .unwrap();
    let restored = undo(&mut safe).unwrap().unwrap();
    assert_eq!(Path::new(&restored.newer[0]), path);
    assert_eq!(std::fs::read_to_string(path).unwrap(), old + extra);
}

/// Undo can do nothing about such a key, now or later. The others go back, and
/// what was moved before can be undone too.
#[test]
fn a_forgotten_or_rotated_key_stays_and_the_others_go_back() {
    for forget in [false, true] {
        let fake = Fake::new();
        let other = random(&["sk", "_live_"], 40);
        let line = format!("STRIPE_SECRET_KEY={other}\n");
        let (path, old) = one_key(&fake);
        std::fs::write(&path, old + &line).unwrap();
        let mut safe = Memory::default();
        move_all(&fake, &mut safe);
        let at = safe
            .keys
            .iter()
            .position(|(name, ..)| name == "OPENAI_API_KEY");
        match forget {
            true => drop(safe.keys.remove(at.unwrap())),
            false => safe.keys[at.unwrap()].1 = random(&[], 40).into(),
        }
        let undone = undo(&mut safe).unwrap().unwrap();
        let reference = "OPENAI_API_KEY=hushkey:OPENAI_API_KEY\n";
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text, format!("{reference}{line}"));
        assert!(undone.stay[0].contains("hushkey:OPENAI_API_KEY, because"));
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
    assert_eq!(account::read(key).unwrap()[0].1, value);
}

#[test]
fn wrappers_round_trip_inline_tables_and_absent_args() {
    let fake = Fake::new();
    let key = random(&["sk", "-proj-"], 40);
    let path = fake.write(
        "code/.codex/config.toml",
        &format!("[mcp_servers]\r\na = {{command='npx', env={{OPENAI_API_KEY='{key}'}}}}\r\n"),
    );
    fake.write(
        "code/.mcp.json",
        &format!(
            r#"{{"mcpServers":{{"a":{{"command":"node","env":{{"OPENAI_API_KEY":"{key}"}}}}}}}}"#
        ),
    );
    let before = fake.files();
    let mut safe = Memory::default();
    assert_eq!(move_all(&fake, &mut safe).files, 2);
    let text = std::fs::read_to_string(path).unwrap();
    assert!(
        slots::toml(&text).unwrap().servers[0]
            .command
            .as_ref()
            .unwrap()
            .is_wrapped()
    );
    assert_eq!(undo(&mut safe).unwrap().unwrap().same, 2);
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
    let copy = fake.write(".claude.json.backup.1", &format!("{key}2"));
    let before = fake.files();
    let mut safe = Memory::default();
    let moved = move_all(&fake, &mut safe);
    assert_eq!(moved.files, 2);
    assert_eq!(
        std::fs::read_to_string(copy).unwrap(),
        "hushkey:OTHER_API_KEY"
    );
    undo(&mut safe).unwrap();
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
        let restored = undo(&mut safe).unwrap().unwrap();
        assert_eq!(restored.same, 2);
        assert_eq!(fake.files(), before);
        assert!(undo(&mut safe).unwrap().is_none());
    }
}

#[test]
fn interrupted_undo_can_finish_after_a_full_disk() {
    let fake = Fake::new();
    let (path, old) = one_key(&fake);
    let mut safe = Memory::default();
    move_all(&fake, &mut safe);
    safe.full = true;
    assert!(undo(&mut safe).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), old);
    safe.full = false;
    assert_eq!(undo(&mut safe).unwrap().unwrap().same, 1);
    assert!(undo(&mut safe).unwrap().is_none());
}

#[test]
fn a_reference_that_someone_moved_stays_and_is_named() {
    let fake = Fake::new();
    let (_, old) = one_key(&fake);
    let second = fake.write("code/.env.local", &old);
    let mut safe = Memory::default();
    move_all(&fake, &mut safe);
    let reference = std::fs::read_to_string(&second).unwrap();
    let renamed = reference.replacen("OPENAI_API_KEY", "ANOTHER_SECRET", 1);
    std::fs::write(&second, &renamed).unwrap();
    let undone = undo(&mut safe).unwrap().unwrap();
    assert_eq!((undone.same, undone.stay.len()), (1, 1));
    assert!(undone.stay[0].contains("because someone moved it"));
    assert_eq!(std::fs::read_to_string(&second).unwrap(), renamed);
    assert!(undo(&mut safe).unwrap().is_none());
}

#[test]
fn a_second_move_or_undo_is_refused_until_the_first_ends() {
    let pipe = random(&[], 26);
    let guard = exclusive(&pipe).unwrap();
    let mut safe = InVault(pipe.clone());
    assert!(
        undo(&mut safe)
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
    let comment = "# a later note about hushkey:OPENAI_API_KEY\n";
    let moved = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, moved + comment).unwrap();
    safe.full = true;
    assert!(undo(&mut safe).is_err());
    safe.full = false;
    assert!(undo(&mut safe).unwrap().unwrap().waiting.is_empty());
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
fn duplicate_assignments_are_ambiguous_even_at_the_old_offset() {
    let fake = Fake::new();
    let (path, _) = one_key(&fake);
    let mut safe = Memory::default();
    move_all(&fake, &mut safe);
    let text = std::fs::read_to_string(&path).unwrap().repeat(2);
    std::fs::write(&path, &text).unwrap();
    let result = undo(&mut safe).unwrap().unwrap();
    assert_eq!(Path::new(&result.waiting[0].0), path);
    assert_eq!(std::fs::read_to_string(path).unwrap(), text);
    assert!(safe.change.is_some());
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
    let undone = undo(&mut safe).unwrap().unwrap();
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
    assert_eq!(undo(&mut safe).unwrap().unwrap().newer.len(), 1);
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
    undo(&mut safe).unwrap();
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
    let undone = undo(&mut safe).unwrap().unwrap();
    assert_eq!((undone.same, undone.waiting.len()), (1, 0));
    assert_eq!(std::fs::read_to_string(path).unwrap(), old);
    assert_eq!(std::fs::read_to_string(third).unwrap(), "PORT=1\n");
    assert!(undo(&mut safe).unwrap().is_none());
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
    for (name, ..) in &safe.keys {
        vault::check_name(name).unwrap();
    }
}
