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
    fn put(&mut self, key: NewKey) -> Result<String, Fail> {
        if let Some((name, ..)) = self
            .keys
            .iter()
            .find(|(_, value, rule)| *value == key.value && *rule == key.rule)
        {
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
    fn verify(&mut self, keys: BTreeMap<String, Option<String>>) -> Result<(), Fail> {
        if self.interrupt {
            panic!("terminal closed after replacement");
        }
        if self.lose_key {
            self.keys.clear();
        }
        for (name, digest) in keys {
            if !self
                .keys
                .iter()
                .any(|(n, v, _)| *n == name && digest.as_ref().is_none_or(|d| *d == fingerprint(v)))
            {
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
    assert_eq!(restored.newer, std::slice::from_ref(&path));
    assert_eq!(std::fs::read_to_string(path).unwrap(), old + extra);
}

#[test]
fn a_forgotten_or_rotated_key_stays_pending() {
    for forget in [false, true] {
        let fake = Fake::new();
        let (path, _) = one_key(&fake);
        let mut safe = Memory::default();
        move_all(&fake, &mut safe);
        let moved = std::fs::read(&path).unwrap();
        if forget {
            safe.keys.clear();
        } else {
            safe.keys[0].1 = random(&[], 40).into();
        }
        let undone = undo(&mut safe).unwrap().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), moved);
        assert!(undone.gone.contains("OPENAI_API_KEY"));
        assert!(safe.change.is_some());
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
fn changed_fields_stay_pending_without_revisiting_restored_files() {
    let fake = Fake::new();
    let (path, old) = one_key(&fake);
    let second = fake.write("code/.env.local", &old);
    let mut safe = Memory::default();
    move_all(&fake, &mut safe);
    let reference = std::fs::read_to_string(&second).unwrap();
    let renamed = reference.replacen("OPENAI_API_KEY", "ANOTHER_SECRET", 1);
    std::fs::write(&second, &renamed).unwrap();
    let undo1 = undo(&mut safe).unwrap().unwrap();
    assert_eq!(undo1.same, 1);
    assert_eq!(undo1.missing, std::slice::from_ref(&second));
    assert_eq!(std::fs::read_to_string(&second).unwrap(), renamed);
    assert_eq!(safe.last_change().unwrap().unwrap().files.len(), 1);
    std::fs::write(&path, &reference).unwrap();
    std::fs::write(&second, &reference).unwrap();
    assert_eq!(undo(&mut safe).unwrap().unwrap().same, 1);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), reference);
    assert_eq!(std::fs::read_to_string(&second).unwrap(), old);
}

#[test]
fn a_second_move_or_undo_waits_for_the_client_to_close() {
    let pipe = random(&[], 26);
    let guard = exclusive(&pipe).unwrap();
    let mut safe = InVault(pipe.clone());
    assert!(
        undo(&mut safe)
            .err()
            .unwrap()
            .to_string()
            .contains("in progress")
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
    assert!(undo(&mut safe).unwrap().unwrap().missing.is_empty());
    assert_eq!(std::fs::read_to_string(path).unwrap(), old + comment);
    assert!(safe.change.is_none());
}

#[test]
fn existing_missing_references_also_roll_back_the_move() {
    let fake = Fake::new();
    let (path, old) = one_key(&fake);
    let text = format!("{old}OTHER=hushkey:MISSING\n");
    std::fs::write(&path, &text).unwrap();
    let mut safe = Memory::default();
    let moved = move_all(&fake, &mut safe);
    assert_eq!((moved.files, moved.skipped.len()), (0, 1));
    assert_eq!(std::fs::read_to_string(path).unwrap(), text);
    assert!(safe.change.is_none());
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
    assert_eq!(result.missing, std::slice::from_ref(&path));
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
    assert_eq!(undone.missing, Vec::<PathBuf>::new());
    assert_eq!(read(&agent), settings("1000"));
    assert_eq!(read(&env), format!("PORT=3000\n{old}"));
}
