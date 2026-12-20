//! Everything the core promises, tried on this PC with fake keys. Each check
//! fails when the protection it is about is taken away.

mod bench;

use std::io::Write;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::process::{Stdio, exit};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use bench::proxy::Proxy;
use bench::real::{
    Real, Watcher, load, plant_libraries, play_helper, play_window, powers, processes, rights_over,
    run_ordinary, windows_of,
};
use bench::*;
use hushkey::ask::{AtThisPc, Person, Stop, file_name};
use hushkey::harden::{Together, as_ordinary, is_administrator, protect_own, start_ordinary};
use hushkey::helper::{NotAllowed, Order, Reply, send};
use hushkey::roads::Roads;
use hushkey::run::run;
use hushkey::session::RunOrder;
use hushkey::site::{Site, say};
use hushkey::vault::{Change, Rule};
use hushkey::window::{Answer, Standing};
use hushkey::{prove, who};
use serde_json::{Value, json};
use tokio::net::windows::named_pipe::ServerOptions;
use windows_sys::Win32::System::Threading::GetProcessId;

const SECOND: Duration = Duration::from_secs(1);

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["run", pipe, ..] => exit(play_run(pipe, &args[2..])),
        ["agent", steps] => {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            let seen = runtime.block_on(agent(serde_json::from_str(steps).unwrap()));
            println!("{}", Value::from(seen));
        }
        ["agent-to", file, steps] => {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            let seen = runtime.block_on(agent(serde_json::from_str(steps).unwrap()));
            let part = format!("{file}.part");
            std::fs::write(&part, Value::from(seen).to_string()).unwrap();
            std::fs::rename(part, file).unwrap();
        }
        ["show", ..] => println!("{}", json!(args[1..])),
        ["cat"] => {
            std::io::copy(&mut std::io::stdin(), &mut std::io::stdout()).unwrap();
        }
        ["begin", arguments] => hushkey::start::start(arguments).unwrap(),
        ["start", ..] => hushkey::start::start_for_administrator(&args[1..]),
        ["ordinary", ..] => exit(run_ordinary()),
        ["take", pipe] => {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            let _in_runtime = runtime.enter();
            let _taken = ServerOptions::new().create(pipe).unwrap();
            std::io::stdin().read_line(&mut String::new()).unwrap();
        }
        ["administrator"] => println!("{}", is_administrator()),
        ["signer", file] => println!("{:?}", who::signer(Path::new(file))),
        ["claim", pipe, program, steps, shell] => play_claim(pipe, program, steps, shell),
        ["two"] => {
            // The second one has the lower chance to be taken for the first.
            let begin = || quiet(me()).arg("cat").stdin(Stdio::piped()).spawn();
            let two = [begin().unwrap(), begin().unwrap()];
            println!("{} {}", two[0].id(), two[1].id());
            std::io::stdin().read_line(&mut String::new()).unwrap();
        }
        ["prove-agent", ..] => exit(prove::agent(&args[1..]).unwrap()),
        ["prove", helper, vault] => exit(prove::prove(helper, Path::new(vault)).unwrap()),
        ["hatch", waiting, ..] => hushkey::start::hatch(waiting, &args[2..]).unwrap(),
        ["window"] => exit(play_window()),
        ["helper", folder, pipe, how] => exit(play_helper(folder, pipe, how)),
        ["order", pipe] => match hushkey::helper::ask(pipe, Order::LastChange) {
            Ok(_) => println!("answered"),
            Err(error) => println!("{error}"),
        },
        _ => exit(run_tests(&words)),
    }
}

/// What the `hushkey run` command does.
fn play_run(pipe: &str, args: &[String]) -> i32 {
    if is_administrator() {
        // Windows may name nobody else on what an administrator starts.
        protect_own("D:(A;;GA;;;SY)(A;;GA;;;BA)").unwrap();
    }
    let split = args.iter().position(|a| a == "--").unwrap();
    let with: Vec<String> = args[..split].iter().skip(1).step_by(2).cloned().collect();
    let ended = run(pipe, &args[split + 1..], &with, |before| {
        for name in &before.missing {
            eprintln!("missing {name}");
        }
        for name in &before.without_site {
            eprintln!("without a site {name}");
        }
    });
    ended.map_or_else(
        |error| {
            eprintln!("{error}");
            error.downcast_ref::<NotAllowed>().map_or(1, |n| n.code)
        },
        |ended| ended.code,
    )
}

/// A `hushkey run` that names another program than the one it starts.
fn play_claim(pipe: &str, program: &str, steps: &str, shell: &str) {
    let together = Together::new().unwrap();
    let order = RunOrder {
        names: vec!["OPENAI_API_KEY".into()],
        below: Vec::new(),
        with: Vec::new(),
        signs_in: Vec::new(),
        program: program.into(),
        arguments: String::new(),
        folder: "C:\\shop".into(),
        job: together.name.clone(),
        proxy: String::new(),
        no_proxy: String::new(),
    };
    let Ok((Reply::Run(opened), _open)) = send(pipe, Order::Run(order)) else {
        panic!("no run");
    };
    let mut command = quiet(shell);
    match shell {
        "cmd" => command.args(["/c", me_text(), "agent", steps, "&", "rem", program]),
        _ => command.args(["agent", steps]),
    };
    command.env("OPENAI_API_KEY", opened.values[0].1.as_str());
    command.env("OPENAI_BASE_URL", &opened.addresses[0].1);
    command.status().unwrap();
}

macro_rules! tests {
    ($($name:ident)*) => {
        const TESTS: &[(&str, fn())] = &[$((stringify!($name), $name)),*];
    };
}

tests! {
    a_request_carries_the_real_key_and_the_program_never_has_it
    a_name_works_wherever_the_key_would_go
    requests_that_must_not_carry_a_key
    a_key_for_reading_only_reads
    a_redirect_to_another_host_gets_no_key
    replies_that_repeat_the_key_are_cleaned
    replies_packed_twice_are_refused_and_parts_are_all_read
    events_arrive_one_by_one
    uploads_are_passed_on_while_they_arrive
    a_canceled_request_ends_at_the_site
    errors_pass_unchanged
    a_websocket_carries_the_key_and_hides_it
    nothing_is_asked_before_the_key_is_needed_and_then_once
    a_key_that_only_a_folder_below_names_works_there
    the_question_shows_what_windows_sees
    a_run_cannot_borrow_the_name_of_another_program
    the_first_program_of_a_run_is_the_one_it_began_with
    this_project_is_remembered_for_the_same_program_and_folder
    two_noes_are_enough_for_ten_minutes
    an_answer_that_comes_late_counts_for_the_next_try
    dismissing_an_old_question_is_no_answer
    a_run_that_ends_takes_its_question_with_it
    a_key_marked_every_time_asks_every_time
    a_key_that_is_handed_over_needs_a_yes_first
    forgetting_a_key_ends_it_in_open_runs
    a_websocket_ends_with_its_key_and_with_its_run
    a_key_replaced_during_a_run_asks_again_or_ends
    a_question_ends_with_the_key_it_is_about
    each_site_of_a_key_asks_for_itself
    a_touch_that_is_canceled_is_a_no
    a_run_that_has_ended_uses_no_key
    a_prompt_that_outlives_its_run_is_no_answer
    a_vault_file_changed_during_a_question_stays_as_it_is
    a_key_is_deleted_or_replaced_only_after_a_yes
    names_that_are_missing_are_reported
    with_and_discovery_request_one_key
    scan_then_run_then_undo
    forgetting_a_key_during_a_move_is_refused
    finishing_twice_keeps_the_older_record
    an_agent_keeps_its_own_sign_in
    a_program_outside_the_run_gets_nothing
    a_silent_host_is_given_up_and_a_slow_one_is_not
    a_host_that_never_shakes_hands_is_given_up
    a_run_uses_the_proxy_of_the_person
    a_proxy_is_never_gone_around_and_never_trusted
    a_long_user_name_stops_no_run
    only_gh_fails_without_its_socket
    the_stand_in_dies_with_the_command
    ending_hushkey_ends_the_command
    only_hushkey_talks_to_the_helper
    two_helpers_never_run_at_once
    windows_starts_the_helper_and_nobody_gets_in
    an_ordinary_copy_has_no_administrator_rights
    a_window_closes_when_nobody_needs_its_answer
    a_command_that_is_gone_closes_its_window
    prove_stops_every_attempt
    a_helper_that_fails_leaves_nothing_behind
    a_helper_that_was_not_closed_at_birth_refuses
    libraries_beside_the_exe_are_ignored
    lock_ends_every_run
    orders_for_scan_and_undo
    a_vault_changed_by_someone_else_sends_nothing
    cmd_files_get_their_arguments_unchanged
    a_planted_program_is_ignored
    bytes_pass_unchanged
    tools_on_this_pc
}

fn run_tests(filter: &[&str]) -> i32 {
    let filter: Vec<&&str> = filter.iter().filter(|f| !f.starts_with('-')).collect();
    let chosen: Vec<_> = TESTS
        .iter()
        .filter(|(name, _)| filter.is_empty() || filter.iter().any(|f| name.contains(**f)))
        .collect();
    if chosen.is_empty() {
        println!("no test has such a name");
        return 1;
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let failed = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..6 {
            scope.spawn(|| {
                while let Some((name, test)) = chosen.get(next.fetch_add(1, Ordering::SeqCst)) {
                    let begin = Instant::now();
                    let passed = std::panic::catch_unwind(test).is_ok();
                    let word = if passed { "ok" } else { "FAILED" };
                    println!("{word:6} {name} ({:.1} s)", begin.elapsed().as_secs_f32());
                    if !passed {
                        failed.lock().unwrap().push(name);
                    }
                }
            });
        }
    });
    let failed = failed.into_inner().unwrap();
    println!("{} of {} passed", chosen.len() - failed.len(), chosen.len());
    i32::from(!failed.is_empty())
}

fn bearer() -> Value {
    json!({ "authorization": "Bearer $OPENAI_API_KEY" })
}

fn status(seen: &Value) -> u64 {
    seen["status"].as_u64().unwrap_or_default()
}

fn statuses(seen: &[Value]) -> Vec<u64> {
    seen.iter().map(status).collect()
}

fn body(seen: &Value) -> &str {
    seen["body"].as_str().unwrap_or_default()
}

fn a_request_carries_the_real_key_and_the_program_never_has_it() {
    let bench = Bench::new();
    let seen = bench.simple(json!([
        get("/v1/json"),
        far("api.openai.com", "/v1/json", bearer()),
        { "print": "$OPENAI_API_KEY $OPENAI_BASE_URL" },
    ]));
    assert_eq!((status(&seen[0]), status(&seen[1])), (200, 200), "{seen:?}");
    let stand_in = seen[2].as_str().unwrap();
    assert!(stand_in.starts_with("sk-proj-hushkey"));
    assert_eq!(stand_in.split(' ').next().unwrap().len(), OPENAI.len());
    let arrived = bench.arrived();
    assert_eq!(arrived.len(), 2);
    for request in arrived {
        assert_eq!(request["key"], "real");
        assert_eq!(request["outside"], false);
        assert_eq!(request["host"], "api.openai.com");
    }
}

fn a_name_works_wherever_the_key_would_go() {
    let bench = Bench::new();
    let anthropic = rule(
        &["api.anthropic.com"],
        &["header:x-api-key"],
        "ANTHROPIC_API_KEY",
    );
    bench.add("ANTHROPIC_API_KEY", ANTHROPIC, anthropic);
    let github = rule(
        &["api.github.com", "github.com"],
        &["bearer", "basic"],
        "GH_TOKEN",
    );
    bench.add("GITHUB", GITHUB, github);
    let folder = bench.project(
        "shop",
        "OPENAI_API_KEY=hushkey:OPENAI_API_KEY\nA=hushkey:ANTHROPIC_API_KEY\nB=hushkey:GITHUB",
    );
    let seen = bench.agent(
        &folder,
        json!([
            far("api.openai.com", "/v1/json", json!({ "authorization": "Bearer hushkey:OPENAI_API_KEY" })),
            far("api.anthropic.com", "/v1/json", json!({ "x-api-key": "hushkey:ANTHROPIC_API_KEY" })),
            far("api.github.com", "/v1/json", json!({ "authorization": "Basic x:hushkey:GITHUB" })),
            far("github.com", "/v1/json", json!({ "authorization": "Basic x:$B" })),
            far("evil.example", "/v1/json", json!({ "authorization": "Bearer hushkey:OPENAI_API_KEY" })),
            { "path": "/v1/json", "headers": { "authorization": "Bearer hushkey:OPENAI_API_KEY" } },
        ]),
    );
    let all: Vec<u64> = seen.iter().map(status).collect();
    assert_eq!(all, [200, 200, 200, 200, 401, 200], "{seen:?}");
    let keys: Vec<Value> = bench.arrived().iter().map(|r| r["key"].clone()).collect();
    assert_eq!(keys, ["real", "real", "real", "real", "other", "real"]);
}

fn requests_that_must_not_carry_a_key() {
    let bench = Bench::new();
    let anthropic = rule(&["api.anthropic.com"], &["bearer"], "ANTHROPIC_API_KEY");
    bench.add("ANTHROPIC_API_KEY", ANTHROPIC, anthropic);
    let env = "OPENAI_API_KEY=hushkey:OPENAI_API_KEY\nANTHROPIC_API_KEY=hushkey:ANTHROPIC_API_KEY";
    let folder = bench.project("shop", env);
    let other = json!({ "authorization": "Bearer $ANTHROPIC_API_KEY" });
    let made_up = json!({ "authorization": "Bearer sk-proj-hushkeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" });
    let seen = bench.agent(
        &folder,
        json!([
            { "path": "/v1/json", "headers": other },
            far("api.openai.com", "/v1/json", other),
            { "path": "/v1/json", "headers": made_up },
            far("api.openai.com", "/v1/json", made_up),
            { "path": "/v1/json" },
            { "path": "/v1/json", "says_host": "api.anthropic.com", "headers": bearer() },
            { "host": "api.openai.com", "says_host": "api.anthropic.com", "headers": bearer() },
            far("api.openai.com", "/v1/json", json!({ "x-api-key": "$OPENAI_API_KEY" })),
            { "path": "/v1/json", "name": "NOBODY", "headers": bearer() },
            // The header that names the key is one of those that go no further.
            { "path": "/v1/json", "headers": {
                "authorization": "Bearer $OPENAI_API_KEY", "connection": "authorization",
            } },
        ]),
    );
    let all: Vec<u64> = seen.iter().map(status).collect();
    assert_eq!(
        all,
        [403, 403, 401, 401, 401, 421, 421, 403, 404, 401],
        "{seen:?}"
    );
    assert!(body(&seen[0]).contains("ANTHROPIC_API_KEY does not belong to api.openai.com"));
    // The made-up key went through the proxy as it was. Nothing else arrived.
    let arrived = bench.arrived();
    assert_eq!(arrived.len(), 1);
    assert_eq!(arrived[0]["key"], "other");
    assert_eq!(bench.person.times(), 0, "nothing was worth a question");
    let log = std::fs::read_to_string(bench.home.join("log.jsonl")).unwrap();
    assert!(log.contains("stopped") && log.contains("api.openai.com"));

    let body_and_agent = bench.simple(json!([{
        "path": "/v1/echo", "method": "POST", "body": "key $OPENAI_API_KEY",
        "headers": { "authorization": "Bearer $OPENAI_API_KEY", "user-agent": "x $OPENAI_API_KEY" },
    }]));
    assert_eq!(status(&body_and_agent[0]), 200);
    assert!(body(&body_and_agent[0]).contains("key sk-proj-hushkey"));
    assert_eq!(bench.arrived()[0]["outside"], false);
}

fn a_key_for_reading_only_reads() {
    let bench = Bench::new();
    let reading = Rule {
        read_only: true,
        ..openai()
    };
    bench.add("OPENAI_API_KEY", OPENAI, reading);
    let seen = bench.simple(json!([
        get("/v1/json"),
        { "path": "/v1/json", "method": "POST", "headers": bearer() },
    ]));
    assert_eq!((status(&seen[0]), status(&seen[1])), (200, 403));
    assert!(body(&seen[1]).contains("reading only"));
    assert_eq!(bench.arrived().len(), 1);
}

fn a_redirect_to_another_host_gets_no_key() {
    let bench = Bench::new();
    let seen = bench.simple(json!([
        get("/v1/to-other"),
        far("evil.example", "/steal", bearer()),
        get("/v1/to-same"),
        get("/v1/to-path"),
        get("/v1/to-this-host"),
        { "print": "$OPENAI_BASE_URL" },
    ]));
    assert_eq!(seen[0]["headers"]["location"], "https://evil.example/steal");
    let own = format!("{}/json", seen[5].as_str().unwrap());
    for (reply, end) in seen[2..5].iter().zip(["", "?a=1#b", ""]) {
        let to = reply["headers"]["location"].as_str().unwrap();
        assert_eq!(to, format!("{own}{end}"), "stays on the local address");
    }
    let arrived = bench.arrived();
    let evil: Vec<_> = arrived
        .iter()
        .filter(|r| r["host"] == "evil.example")
        .collect();
    assert_eq!(evil.len(), 1);
    assert_eq!(
        evil[0]["key"], "other",
        "the stand-in, which is worth nothing"
    );
}

fn replies_that_repeat_the_key_are_cleaned() {
    let bench = Bench::new();
    let mut steps = Vec::new();
    for path in [
        "echo",
        "echo-gzip",
        "echo-br",
        "echo-zstd",
        "echo-header",
        "echo-odd",
        "echo-base64",
    ] {
        steps.push(get(&format!("/v1/{path}")));
        steps.push(far("api.openai.com", &format!("/v1/{path}"), bearer()));
    }
    steps.push(json!({ "print": "$OPENAI_API_KEY" }));
    // `simple` fails when a real key is anywhere in what the program prints.
    let seen = bench.simple(steps.into());
    let stand_in = format!("Bearer {}", seen.last().unwrap().as_str().unwrap());
    for pair in seen[..8].chunks(2) {
        for reply in pair {
            assert_eq!(status(reply), 200);
            assert!(body(reply).contains(&stand_in), "{reply}");
            assert_eq!(reply["headers"]["content-encoding"], Value::Null);
        }
    }
    assert_eq!(seen[8]["headers"]["x-you-sent"], stand_in);
    assert_eq!(status(&seen[10]), 502, "a compression that cannot be read");
    for reply in &seen[12..14] {
        let encoded = B64.decode(body(reply)).unwrap();
        // The last letter shares a character of base64 with what follows the key.
        let inside = ..stand_in.len() - 1;
        assert_eq!(encoded[inside], stand_in.as_bytes()[inside]);
    }
}

fn replies_packed_twice_are_refused_and_parts_are_all_read() {
    let bench = Bench::new();
    let paths = [
        "twice",
        "twice-in-one-line",
        "twice-on-the-way",
        "parts-gzip",
        "parts-zstd",
        "parts-gzip-cut",
    ];
    let seen = bench.simple(paths.map(|path| get(&format!("/v1/{path}"))).into());
    for reply in &seen[..3] {
        assert_eq!(status(reply), 502, "{reply}");
        assert!(body(reply).contains("cannot be checked"));
    }
    for reply in &seen[3..5] {
        let text = body(reply);
        assert!(
            text.starts_with("one you sent Bearer sk-proj-hushkey"),
            "{reply}"
        );
        assert_eq!(reply["cut"], false);
    }
    let whole = seen[5]["cut"] == false;
    assert!(!whole, "a part that ends early is no whole reply");
}

fn events_arrive_one_by_one() {
    let bench = Bench::new();
    let seen = bench.simple(json!([
        get("/v1/json"),
        get("/v1/events"),
        far("api.openai.com", "/v1/events", bearer()),
    ]));
    for reply in &seen[1..] {
        let times: Vec<u64> = serde_json::from_value(reply["times"].clone()).unwrap();
        assert_eq!(times.len(), 10, "ten events in ten pieces");
        assert!(times[9] - times[0] >= 9 * 55, "{times:?}");
        assert_eq!(body(reply).matches("data:").count(), 10);
    }
}

fn uploads_are_passed_on_while_they_arrive() {
    let bench = Bench::new();
    let size = 64 * 1024 * 1024;
    let step = |way: &str, host: Value| {
        let marker = bench.temp.0.join(way);
        json!({
            "host": host, "path": "/v1/upload", "method": "POST", "upload": size,
            "headers": { "authorization": "Bearer $OPENAI_API_KEY", "x-marker": marker },
        })
    };
    let seen = bench.simple(json!([
        step("near", Value::Null),
        step("far", "api.openai.com".into()),
    ]));
    for reply in &seen {
        assert_eq!(status(reply), 200, "{reply}");
        let got: Value = serde_json::from_str(body(reply)).unwrap();
        assert_eq!(got, json!({ "size": size, "sha": reply["sha"] }));
    }
}

fn a_canceled_request_ends_at_the_site() {
    let bench = Bench::new();
    let cancel = |host: Value| json!({ "host": host, "path": "/v1/endless", "headers": bearer(), "cancel": true });
    let seen = bench.simple(json!([
        cancel(Value::Null),
        cancel("api.openai.com".into()),
        { "pause": 1000 },
    ]));
    assert_eq!(seen[0]["canceled"], true, "{seen:?}");
    let arrived = bench.arrived();
    let gone = arrived.iter().filter(|event| event["gone"].is_u64());
    assert_eq!(gone.count(), 2);
}

fn errors_pass_unchanged() {
    let bench = Bench::new();
    let seen = bench.simple(json!([get("/v1/error")]));
    assert_eq!(status(&seen[0]), 429);
    assert_eq!(seen[0]["headers"]["retry-after"], "7");
    assert!(body(&seen[0]).contains("slow down"));
}

fn a_websocket_carries_the_key_and_hides_it() {
    let bench = Bench::new();
    let open = |host: Value, path: &str| json!({ "host": host, "path": path, "headers": bearer(), "message": "hello s" });
    let seen = bench.simple(json!([
        open(Value::Null, "/v1/socket"),
        open("api.openai.com".into(), "/v1/socket-in-pieces"),
        { "print": "$OPENAI_API_KEY" },
        open(Value::Null, "/v1/socket-masked"),
        open(Value::Null, "/v1/socket-reserved"),
        open(Value::Null, "/v1/socket-extension"),
    ]));
    for reply in &seen[3..5] {
        assert!(reply["failed"].is_string(), "{reply}");
    }
    assert_eq!(status(&seen[5]), 502, "nobody asked for an extension");
    for reply in &seen[..2] {
        assert_eq!(status(reply), 101, "{reply}");
        let stand_in = seen[2].as_str().unwrap();
        let first = format!("you sent Bearer {stand_in}, compressed false");
        // The message ends like a key begins, and still arrives at once.
        assert_eq!(reply["messages"], json!([first, "hello s"]));
    }
    let keys: Vec<_> = bench.arrived().iter().map(|r| r["key"].clone()).collect();
    assert_eq!(keys, ["real"; 5]);
}

fn nothing_is_asked_before_the_key_is_needed_and_then_once() {
    let bench = Bench::new();
    let said = bench.simple(json!([{ "print": "nothing" }]));
    assert_eq!(said, [json!("nothing")]);
    assert_eq!(bench.person.times(), 0);
    bench.person.says(None);
    let mut steps = vec![];
    for n in 0..20 {
        let host = if n % 2 == 0 {
            Value::Null
        } else {
            "api.openai.com".into()
        };
        steps.push(json!({ "host": host, "headers": bearer(), "together": true }));
    }
    steps.push(get("/v1/json"));
    std::thread::scope(|scope| {
        let seen = scope.spawn(|| bench.simple(steps.into()));
        assert!(until(20 * SECOND, || bench.person.times() > 0));
        std::thread::sleep(SECOND);
        assert!(bench.arrived().is_empty(), "nothing leaves before the yes");
        bench.person.says(Answer::Once);
        let seen = seen.join().unwrap();
        assert_eq!(statuses(&seen), [200; 21], "{seen:?}");
    });
    assert_eq!(bench.person.times(), 1, "21 requests, one question");
    bench.simple(json!([get("/v1/json")]));
    assert_eq!(bench.person.times(), 2, "Once is over with its run");
}

fn a_key_that_only_a_folder_below_names_works_there() {
    let bench = Bench::new();
    let password = Rule {
        standing: hushkey::vault::Standing::HandedOver,
        ..Rule::default()
    };
    bench.add("DATABASE_URL", "Abcdef123", password);
    let folder = bench.project("shop", "");
    let files =
        "OPENAI_API_KEY=hushkey:OPENAI_API_KEY\nDATABASE_URL=db://u:hushkey:DATABASE_URL@x\n";
    bench.temp.write("shop/api/.env", files);
    // What a program there finds in its file and sends. Hushkey also reads the command
    // and the variables, so the whole name must not stand in them.
    let named = json!({ "authorization": "Bearer $HALF:OPENAI_API_KEY" });
    let steps = json!([
        far("api.openai.com", "/v1/json", named),
        { "has": "OPENAI_API_KEY" },
        { "has": "OPENAI_BASE_URL" },
        { "has": "DATABASE_URL" },
    ]);
    let steps = steps.to_string();
    let mut run = bench.command(&folder, &[], &[me_text(), "agent", &steps]);
    let seen = seen(&run.env("HALF", "hushkey").output().unwrap());
    assert_eq!(status(&seen[0]), 200, "{seen:?}");
    assert_eq!(bench.arrived()[0]["key"], "real");
    assert_eq!(
        seen[1..],
        [false, false, false],
        "the agent itself finds no variables"
    );
    assert_eq!(bench.person.times(), 1, "and no password was asked for");
}

fn the_question_shows_what_windows_sees() {
    let bench = Bench::new();
    let folder = bench.project("shop", "OPENAI_API_KEY=hushkey:OPENAI_API_KEY");
    std::fs::create_dir_all(folder.join(".git")).unwrap();
    std::fs::create_dir_all(folder.join("web")).unwrap();
    let steps = json!([get("/v1/json"), { "print": "--token=abcdef1234" }]);
    bench.agent(&folder.join("web"), steps);
    let question = bench.person.last();
    assert_eq!(question.program, me_text());
    assert_eq!((question.asker, question.signer), (None, None));
    assert_eq!(question.key, "OPENAI_API_KEY");
    assert_eq!(question.host, "api.openai.com");
    assert_eq!(
        question.folder,
        folder.to_str().unwrap(),
        "the project, not the folder in it"
    );
    assert_eq!(question.standing, Standing::StandIn);
    assert!(question.args.starts_with("agent ") && question.args.contains("/v1/json"));
    assert!(!question.args.contains("abcdef1234"), "{}", question.args);
    // The window names the program it would remember, not only the one that asks.
    let steps = json!([get("/v1/json")]).to_string();
    let command = ["cmd", "/c", me_text(), "agent", &steps];
    let output = bench.command(&folder, &[], &command).output().unwrap();
    assert_eq!(status(&seen_first(&output)), 200);
    let question = bench.person.last();
    assert_eq!(question.program, me_text());
    assert_eq!(question.asker.as_deref(), Some("cmd.exe"));
}

fn a_run_cannot_borrow_the_name_of_another_program() {
    let bench = Bench::new();
    let notepad = "C:\\Windows\\System32\\notepad.exe";
    let steps = json!([get("/v1/json")]).to_string();
    let output = quiet(me())
        .args(["claim", &bench.pipe, notepad, &steps, "cmd"])
        .output()
        .unwrap();
    assert_eq!(status(&seen_first(&output)), 200);
    assert_eq!(bench.person.last().asker.as_deref(), Some("cmd.exe"));

    // Another program that is called cmd.exe, with a file in its arguments.
    let shell = bench.temp.0.join("cmd.exe");
    std::fs::copy(me(), &shell).unwrap();
    let script = "C:/shop/build.cmd";
    let steps = json!([get("/v1/json"), { "print": script }]).to_string();
    let output = quiet(me())
        .args(["claim", &bench.pipe, script, &steps])
        .arg(&shell)
        .output()
        .unwrap();
    assert_eq!(status(&seen_first(&output)), 200);
    let question = bench.person.last();
    assert_eq!(question.program, shell.display().to_string());
    assert_eq!(question.asker, None);

    // A program cannot say where Windows is.
    let windows = bench.temp.0.join("windows");
    let file = windows.join("System32").join("tool.exe");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::copy(me(), &file).unwrap();
    let mut signer = quiet(me());
    signer.arg("signer").arg(&file).env("SystemRoot", &windows);
    assert_eq!(text(&signer.output().unwrap().stdout), "None");
}

fn the_first_program_of_a_run_is_the_one_it_began_with() {
    use std::io::{BufRead, BufReader};
    let mut two = quiet(me());
    two.arg("two").stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut two = two.spawn().unwrap();
    let mut line = String::new();
    let mut said = BufReader::new(two.stdout.take().unwrap());
    said.read_line(&mut line).unwrap();
    let first: u32 = line.split(' ').next().unwrap().parse().unwrap();
    for _ in 0..30 {
        assert_eq!(who::started_by(two.id()).unwrap().id, first);
    }
    drop(two.stdin.take());
    two.wait().unwrap();
}

fn this_project_is_remembered_for_the_same_program_and_folder() {
    let mut bench = Bench::new();
    bench.person.says(Answer::Project);
    bench.simple(json!([get("/v1/json")]));
    assert_eq!(bench.person.times(), 1);
    // Also after the helper has ended, and whatever else the command says.
    bench.start();
    bench.person.says(Answer::Once);
    let seen = bench.simple(json!([get("/v1/json"), { "print": "another script" }]));
    assert_eq!((status(&seen[0]), bench.person.times()), (200, 1));

    let other = bench.project("other", "OPENAI_API_KEY=hushkey:OPENAI_API_KEY");
    bench.agent(&other, json!([get("/v1/json")]));
    assert_eq!(bench.person.times(), 2, "another folder asks");

    let copy = bench.temp.0.join("another-program.exe");
    std::fs::copy(me(), &copy).unwrap();
    let steps = json!([get("/v1/json")]).to_string();
    let folder = bench.temp.0.join("shop");
    let run = [copy.to_str().unwrap(), "agent", &steps];
    let output = bench.command(&folder, &[], &run).output().unwrap();
    assert_eq!(status(&seen_first(&output)), 200);
    assert_eq!(bench.person.times(), 3, "another program asks");

    bench.add("OPENAI_API_KEY", OPENAI, openai());
    bench.simple(json!([get("/v1/json")]));
    assert_eq!(bench.person.times(), 4, "a key that was replaced asks");
}

fn seen_first(output: &std::process::Output) -> Value {
    seen(output)[0].clone()
}

fn two_noes_are_enough_for_ten_minutes() {
    let bench = Bench::new();
    bench.person.says(Answer::No);
    let seen = bench.simple(json!([get("/v1/json"), get("/v1/json"), get("/v1/json")]));
    assert_eq!(statuses(&seen), [403; 3], "{seen:?}");
    assert!(body(&seen[0]).contains("said no to OPENAI_API_KEY at api.openai.com"));
    assert_eq!(bench.person.times(), 2, "the third try opens no window");
    let seen = bench.simple(json!([get("/v1/json")]));
    assert_eq!(statuses(&seen), [403], "{seen:?}");
    assert_eq!(bench.person.times(), 2, "and neither does another run");
    assert!(bench.arrived().is_empty());
}

fn an_answer_that_comes_late_counts_for_the_next_try() {
    let bench = Bench::new();
    bench.person.says(None);
    let begin = Instant::now();
    let seen = bench.simple(json!([get("/v1/json")]));
    assert_eq!(status(&seen[0]), 503);
    assert!(begin.elapsed() >= 60 * SECOND);
    assert!(body(&seen[0]).contains("Nobody answered within 60 seconds"));
    // The run is over, and the question still waits for a person.
    assert_eq!(bench.person.closed.load(Ordering::SeqCst), 0);
    bench.person.says(Answer::Project);
    std::thread::sleep(SECOND);
    bench.person.says(Answer::No);
    let seen = bench.simple(json!([get("/v1/json")]));
    assert_eq!((status(&seen[0]), bench.person.times()), (200, 1));
}

/// The button says "leave access unchanged".
fn dismissing_an_old_question_is_no_answer() {
    let bench = Bench::new();
    for times in 1..4 {
        bench.person.says(Answer::Dismiss);
        let seen = bench.simple(json!([get("/v1/json")]));
        assert_eq!((status(&seen[0]), bench.person.times()), (403, times));
        assert!(!body(&seen[0]).contains("said no"), "{seen:?}");
    }
    bench.person.says(Answer::Once);
    let seen = bench.simple(json!([get("/v1/json")]));
    assert_eq!((status(&seen[0]), bench.person.times()), (200, 4));
}

fn a_run_that_ends_takes_its_question_with_it() {
    let bench = Bench::new();
    bench.person.says(None);
    let folder = bench.project("shop", "OPENAI_API_KEY=hushkey:OPENAI_API_KEY");
    let steps = json!([get("/v1/json")]).to_string();
    let mut run = bench.command(&folder, &[], &[me_text(), "agent", &steps]);
    let mut run = run.stdout(Stdio::null()).spawn().unwrap();
    assert!(until(20 * SECOND, || bench.person.times() == 1));
    run.kill().unwrap();
    run.wait().unwrap();
    let closed = || bench.person.closed.load(Ordering::SeqCst) == 1;
    assert!(until(5 * SECOND, closed), "the window closes");
    assert!(bench.arrived().is_empty());
    // The next run starts from nothing.
    bench.person.says(Answer::Once);
    let seen = bench.simple(json!([get("/v1/json")]));
    assert_eq!((status(&seen[0]), bench.person.times()), (200, 2));
}

fn a_key_marked_every_time_asks_every_time() {
    let bench = Bench::with(true);
    let every = Rule {
        every_time: true,
        ..openai()
    };
    bench.add("OPENAI_API_KEY", OPENAI, every);
    bench.person.says(Answer::Project);
    let seen = bench.simple(json!([get("/v1/json"), get("/v1/json"), get("/v1/json")]));
    assert_eq!(statuses(&seen), [200; 3], "{seen:?}");
    assert_eq!(bench.person.last().standing, Standing::EveryTime);
    assert_eq!(bench.person.times(), 3);
    assert_eq!(bench.person.touches.load(Ordering::SeqCst), 3);
}

fn a_key_that_is_handed_over_needs_a_yes_first() {
    let bench = Bench::new();
    bench.add_password();
    let url = "DATABASE_URL=postgres://shop:hushkey:DB_PASSWORD@db.internal:5432/shop";
    let folder = bench.project("shop", url);
    let file = bench.temp.0.join("what-it-got");
    let steps = json!([{ "write": file, "text": "$DATABASE_URL" }]).to_string();
    let run = || {
        let mut run = bench.command(&folder, &[], &[me_text(), "agent", &steps]);
        run.output().unwrap()
    };
    bench.person.says(Answer::No);
    let refused = run();
    assert_eq!(refused.status.code(), Some(77));
    assert!(text(&refused.stderr).contains("said no to DB_PASSWORD"));
    assert!(!file.exists(), "the program did not start");
    for times in 2..4 {
        bench.person.says(Answer::Project);
        assert_eq!(run().status.code(), Some(0));
        let got = std::fs::read_to_string(&file).unwrap();
        assert_eq!(
            got,
            format!("postgres://shop:{PASSWORD}@db.internal:5432/shop")
        );
        std::fs::remove_file(&file).unwrap();
        assert_eq!(bench.person.times(), times, "never remembered");
        assert_eq!(bench.person.last().standing, Standing::HandedOver);
        assert_eq!(bench.person.last().program, me_text());
    }
}

fn forgetting_a_key_ends_it_in_open_runs() {
    let bench = Bench::new();
    let (ready, go) = (bench.temp.0.join("ready"), bench.temp.0.join("go"));
    std::thread::scope(|scope| {
        let seen = scope.spawn(|| {
            bench.simple(json!([
                get("/v1/json"), { "write": ready }, { "wait_for": go }, get("/v1/json"),
            ]))
        });
        assert!(until(20 * SECOND, || ready.exists()));
        let name = "OPENAI_API_KEY".to_owned();
        bench.order(Order::Forget { name }).unwrap();
        std::fs::write(&go, "").unwrap();
        let seen = seen.join().unwrap();
        assert_eq!((status(&seen[0]), status(&seen[3])), (200, 403), "{seen:?}");
        assert!(body(&seen[3]).contains("hushkey add OPENAI_API_KEY"));
    });
}

/// Opens a WebSocket and says when it has ended.
fn socket_until_end(open: &Path) -> Value {
    json!({ "path": "/v1/socket", "headers": bearer(), "message": "hello", "until_end": open })
}

fn a_websocket_ends_with_its_key_and_with_its_run() {
    let bench = Bench::with(true);
    let every = Rule {
        every_time: true,
        ..openai()
    };
    bench.person.says(Answer::Once);
    for (rule, change) in [
        (openai(), "replaced"),
        (openai(), "forgotten"),
        (every, "replaced"),
    ] {
        bench.add("OPENAI_API_KEY", OPENAI, rule.clone());
        let open = bench.temp.0.join("open");
        std::thread::scope(|scope| {
            let seen = scope.spawn(|| bench.simple(json!([socket_until_end(&open)])));
            assert!(until(20 * SECOND, || open.exists()), "no socket");
            let name = "OPENAI_API_KEY".to_owned();
            match change {
                "replaced" => bench.add(&name, NEWER, rule),
                _ => drop(bench.order(Order::Forget { name }).unwrap()),
            }
            assert_eq!(seen.join().unwrap()[0]["ended"], true, "{change}");
        });
        std::fs::remove_file(open).unwrap();
    }

    bench.add("OPENAI_API_KEY", OPENAI, openai());
    let (left, open) = (bench.temp.0.join("left"), bench.temp.0.join("open"));
    let folder = bench.project("shop", "OPENAI_API_KEY=hushkey:OPENAI_API_KEY");
    let behind = json!([socket_until_end(&open)]).to_string();
    let steps = json!([
        { "start": [me_text(), "agent-to", left, behind], "leave": true },
        { "wait_for": open },
    ])
    .to_string();
    let mut run = bench.command(&folder, &[], &[me_text(), "agent", &steps]);
    assert!(run.output().unwrap().status.success());
    assert!(until(20 * SECOND, || left.exists()));
    let seen: Value = serde_json::from_str(&std::fs::read_to_string(&left).unwrap()).unwrap();
    assert_eq!(seen[0]["ended"], true, "{seen}");
}

fn a_key_replaced_during_a_run_asks_again_or_ends() {
    let bench = Bench::new();
    let file = |name: &str| bench.temp.0.join(name);
    let steps = json!([
        get("/v1/json"), { "write": file("one") }, { "wait_for": file("go-1") },
        get("/v1/json"), { "write": file("two") }, { "wait_for": file("go-2") },
        get("/v1/json"),
    ]);
    std::thread::scope(|scope| {
        let seen = scope.spawn(|| bench.simple(steps));
        assert!(until(20 * SECOND, || file("one").exists()));
        bench.add("OPENAI_API_KEY", NEWER, openai());
        std::fs::write(file("go-1"), "").unwrap();
        assert!(until(20 * SECOND, || file("two").exists()));
        let other = Rule {
            read_only: true,
            ..openai()
        };
        bench.add("OPENAI_API_KEY", NEWER, other);
        std::fs::write(file("go-2"), "").unwrap();
        let seen = seen.join().unwrap();
        let all = [&seen[0], &seen[3], &seen[6]].map(status);
        assert_eq!(all, [200, 200, 403], "{seen:?}");
        assert!(body(&seen[6]).contains("OPENAI_API_KEY was changed. Start the command again."));
    });
    let arrived = bench.arrived();
    let ends: Vec<&Value> = arrived.iter().map(|request| &request["end"]).collect();
    assert_eq!(ends, ["0001", "0005"], "the new key, after a new yes");
    assert_eq!(bench.person.times(), 2);
}

fn a_question_ends_with_the_key_it_is_about() {
    let bench = Bench::new();
    let person = &bench.person;
    bench.add_password();
    let of_password = bench.project("db", "URL=hushkey:DB_PASSWORD");
    person.lets_change.store(true, Ordering::SeqCst);
    person.is_late.store(true, Ordering::SeqCst);
    let handed_over = Rule {
        standing: hushkey::vault::Standing::HandedOver,
        ..rule(&[], &[], "DB_PASSWORD")
    };
    for (name, change) in [
        ("OPENAI_API_KEY", Some((NEWER, openai()))),
        ("DB_PASSWORD", Some(("another password", handed_over))),
        // Forgotten.
        ("DB_PASSWORD", None),
    ] {
        person.says(None);
        let asked = person.times();
        std::thread::scope(|scope| {
            let folder = match name {
                "DB_PASSWORD" => of_password.clone(),
                _ => bench.project("shop", "OPENAI_API_KEY=hushkey:OPENAI_API_KEY"),
            };
            let steps = json!([get("/v1/json")]).to_string();
            let mut run = bench.command(&folder, &[], &[me_text(), "agent", &steps]);
            let output = scope.spawn(move || run.output().unwrap());
            assert!(until(20 * SECOND, || person.times() > asked));
            match change {
                Some((value, rule)) => bench.add(name, value, rule),
                None => drop(bench.order(Order::Forget { name: name.into() }).unwrap()),
            }
            // The yes comes after the change.
            person.says(Answer::Project);
            let output = output.join().unwrap();
            let said = format!("{}{}", text(&output.stdout), text(&output.stderr));
            assert!(said.contains("The question was closed"), "{said}");
        });
        assert!(bench.arrived().is_empty(), "{name} went out");
    }
    let asked = person.times();
    bench.simple(json!([get("/v1/json")]));
    assert_eq!(person.times(), asked + 1, "and nothing was remembered");
}

fn each_site_of_a_key_asks_for_itself() {
    let bench = Bench::new();
    let sites = ["api.github.com", "github.com"];
    bench.add("GITHUB", GITHUB, rule(&sites, &["bearer"], "GH_TOKEN"));
    let folder = bench.project("shop", "GH_TOKEN=hushkey:GITHUB");
    let key = || json!({ "authorization": "Bearer $GH_TOKEN" });
    let one = |n: usize| far(sites[n], "/v1/json", key());
    for (answer, times) in [(Answer::Once, 2), (Answer::Project, 4), (Answer::No, 4)] {
        bench.person.says(answer);
        let seen = bench.agent(&folder, json!([one(0), one(1), one(0)]));
        assert_eq!(statuses(&seen), [200; 3], "{seen:?}");
        assert_eq!(bench.person.times(), times, "{answer:?}");
    }
    let asked = bench.person.asked.lock().unwrap();
    let hosts: Vec<&str> = asked.iter().map(|question| &*question.host).collect();
    assert_eq!(hosts, [sites, sites].concat());
}

fn a_touch_that_is_canceled_is_a_no() {
    let mut bench = Bench::with(true);
    let every = Rule {
        every_time: true,
        ..openai()
    };
    bench.add("OPENAI_API_KEY", OPENAI, every);
    bench.person.says(Answer::Once);
    bench.person.cancels.store(true, Ordering::SeqCst);
    let seen = bench.simple(json!([get("/v1/json"), get("/v1/json"), get("/v1/json")]));
    assert_eq!(statuses(&seen), [403; 3], "{seen:?}");
    assert_eq!(bench.person.times(), 2, "the third try opens no window");

    // So is the touch that opens a locked vault.
    bench.person.cancels.store(false, Ordering::SeqCst);
    bench.add("OPENAI_API_KEY", OPENAI, openai());
    bench.start();
    bench.person.cancels.store(true, Ordering::SeqCst);
    bench.person.touches.store(0, Ordering::SeqCst);
    let seen = bench.simple(json!([get("/v1/json"), get("/v1/json"), get("/v1/json")]));
    assert_eq!(statuses(&seen), [403; 3], "{seen:?}");
    assert_eq!(bench.person.touches.load(Ordering::SeqCst), 2);
}

fn a_run_that_has_ended_uses_no_key() {
    let mut bench = Bench::with(true);
    bench.add("OPENAI_API_KEY", OPENAI, openai());
    bench.person.says(Answer::Project);
    bench.simple(json!([get("/v1/json")]));
    // A locked vault needs a touch, and the run ends before it comes.
    bench.start();
    bench.person.is_slow.store(true, Ordering::SeqCst);
    let folder = bench.temp.0.join("shop");
    let steps = json!([get("/v1/json")]).to_string();
    let mut run = bench.command(&folder, &[], &[me_text(), "agent", &steps]);
    let mut run = run.stdout(Stdio::null()).spawn().unwrap();
    assert!(until(20 * SECOND, || bench
        .person
        .touches
        .load(Ordering::SeqCst)
        == 1));
    run.kill().unwrap();
    run.wait().unwrap();
    let runs = bench.home.join("runs");
    let ended = || std::fs::read_dir(&runs).unwrap().count() == 0;
    assert!(until(10 * SECOND, ended));
    bench.person.is_slow.store(false, Ordering::SeqCst);
    // It needs the vault too, so it is answered after the request.
    bench.order(Order::LastChange).unwrap();
    let log = std::fs::read_to_string(bench.home.join("log.jsonl")).unwrap();
    assert!(!log.contains("used, this project"), "{log}");
}

/// Windows does not take its prompt back, so the person has to cancel it.
fn a_prompt_that_outlives_its_run_is_no_answer() {
    let mut bench = Bench::with(true);
    bench.add("OPENAI_API_KEY", OPENAI, openai());
    bench.person.says(Answer::Once);
    bench.simple(json!([get("/v1/json")]));
    bench.start();
    bench.person.cancels.store(true, Ordering::SeqCst);
    let touches = || bench.person.touches.load(Ordering::SeqCst);
    let steps = json!([get("/v1/json")]).to_string();
    let folder = bench.temp.0.join("shop");
    for _ in 0..2 {
        bench.person.is_slow.store(true, Ordering::SeqCst);
        let before = touches();
        let mut run = bench.command(&folder, &[], &[me_text(), "agent", &steps]);
        let mut run = run.stdout(Stdio::null()).spawn().unwrap();
        assert!(until(20 * SECOND, || touches() > before));
        run.kill().unwrap();
        run.wait().unwrap();
        let runs = bench.home.join("runs");
        let ended = || std::fs::read_dir(&runs).unwrap().count() == 0;
        assert!(until(10 * SECOND, ended));
        bench.person.is_slow.store(false, Ordering::SeqCst);
        // It waits for the vault, so it comes after the canceled prompt.
        assert!(bench.order(Order::LastChange).is_err());
    }
    bench.person.cancels.store(false, Ordering::SeqCst);
    let seen = bench.simple(json!([get("/v1/json")]));
    assert_eq!(status(&seen[0]), 200, "two canceled leftovers are no No");
}

fn a_vault_file_changed_during_a_question_stays_as_it_is() {
    let bench = Bench::new();
    let file = bench.home.join("vault.json");
    let older = std::fs::read(&file).unwrap();
    bench.add("OPENAI_API_KEY", NEWER, openai());
    let newer = std::fs::read(&file).unwrap();
    let name = || "OPENAI_API_KEY".to_owned();
    let replace = Order::Add {
        name: name(),
        value: Some(OPENAI.to_owned().into()),
        random: false,
        rule: Some(openai()),
        provider: None,
    };
    for order in [Order::Forget { name: name() }, replace] {
        std::fs::write(&file, &newer).unwrap();
        *bench.person.meanwhile.lock().unwrap() = Some((file.clone(), older.clone()));
        let error = bench.order(order).err().expect("refused").to_string();
        assert!(error.contains("Nothing was changed"), "{error}");
        assert!(std::fs::read(&file).unwrap() == older, "not the same file");
    }
}

fn a_key_is_deleted_or_replaced_only_after_a_yes() {
    let bench = Bench::new();
    let name = || "OPENAI_API_KEY".to_owned();
    let replace = || Order::Add {
        name: name(),
        value: Some(format!("sk-proj-{}", "n".repeat(40)).into()),
        random: false,
        rule: Some(openai()),
        provider: None,
    };
    bench.person.says(Answer::No);
    for order in [replace(), Order::Forget { name: name() }] {
        let reply = bench.order(order);
        assert!(matches!(reply, Ok(Reply::No(_))), "the person said no");
    }
    bench.person.says(Answer::Once);
    bench.simple(json!([get("/v1/json")]));
    assert_eq!(
        bench.arrived()[0]["key"],
        "real",
        "the old key is still there"
    );
    assert!(matches!(bench.order(replace()), Ok(Reply::Done)));
    bench.simple(json!([get("/v1/json")]));
    assert_eq!(bench.arrived()[0]["key"], "other");
}

fn names_that_are_missing_are_reported() {
    let bench = Bench::new();
    let unknown = Rule {
        standing: hushkey::vault::Standing::NoSite,
        ..rule(&[], &[], "MYSTERY")
    };
    bench.add("MYSTERY", "abcdefghijklmnopqrstuvwxyz", unknown);
    let env = "A=hushkey:NOT_THERE\nB=hushkey:MYSTERY\nOPENAI_API_KEY=hushkey:OPENAI_API_KEY";
    let folder = bench.project("shop", env);
    let steps = json!([get("/v1/json"), { "print": "$B" }]).to_string();
    let mut run = bench.command(&folder, &[], &[me_text(), "agent", &steps]);
    let output = run.output().unwrap();
    let seen = seen(&output);
    assert_eq!(status(&seen[0]), 200, "the keys that are there work");
    assert_eq!(
        seen[1], "hushkey:MYSTERY",
        "and nothing is made up for the others"
    );
    assert_eq!(
        text(&output.stderr),
        "missing NOT_THERE\nwithout a site MYSTERY"
    );
}

fn an_agent_keeps_its_own_sign_in() {
    let bench = Bench::new();
    let anthropic = Rule {
        base_env: Some("ANTHROPIC_BASE_URL".into()),
        ..rule(
            &["api.anthropic.com"],
            &["header:x-api-key"],
            "ANTHROPIC_API_KEY",
        )
    };
    bench.add("ANTHROPIC_API_KEY", ANTHROPIC, anthropic.clone());
    bench.add("NEW", ANTHROPIC, anthropic);
    let claude = bench.temp.0.join("claude.exe");
    std::fs::copy(me(), &claude).unwrap();
    let child = json!([far(
        "api.anthropic.com",
        "/v1/json",
        json!({ "x-api-key": "hushkey:ANTHROPIC_API_KEY" })
    )]);
    let own = json!({ "x-api-key": "its own sign-in" });
    let steps = json!([
        { "has": "ANTHROPIC_API_KEY" },
        { "has": "ANTHROPIC_BASE_URL" },
        far("api.anthropic.com", "/v1/json", own),
        far("api.anthropic.com", "/v1/json", json!({ "x-api-key": "hushkey:ANTHROPIC_API_KEY" })),
        { "start": [me_text(), "agent", child.to_string()] },
    ])
    .to_string();
    let program = claude.to_str().unwrap();
    // The last one is for something else here, and goes to the same site.
    for (n, variable) in ["ANTHROPIC_API_KEY", "Anthropic_Api_Key", "BOT"]
        .into_iter()
        .enumerate()
    {
        let env = format!("{variable}=hushkey:ANTHROPIC_API_KEY");
        let folder = bench.project(&format!("shop{n}"), &env);
        let mut run = bench.command(&folder, &[], &[program, "agent", &steps]);
        let seen = seen(&run.output().unwrap());
        assert_eq!((&seen[0], &seen[1]), (&json!(false), &json!(false)));
        // Its own connection is not opened on the way, so not even the name works.
        assert_eq!((status(&seen[2]), status(&seen[3])), (401, 401));
        let child: Value = serde_json::from_str(seen[4]["out"].as_str().unwrap()).unwrap();
        let why = "what the agent starts may use the key";
        assert_eq!(status(&child[0]), 200, "{why}");
    }

    let folder = bench.project("shop", "ANTHROPIC_API_KEY=hushkey:ANTHROPIC_API_KEY");
    let steps = json!([{ "has": "ANTHROPIC_API_KEY" }]).to_string();
    let with = ["ANTHROPIC_API_KEY"];
    let mut run = bench.command(&folder, &with, &[program, "agent", &steps]);
    assert_eq!(
        seen_first(&run.output().unwrap()),
        json!(true),
        "--with gives it"
    );

    // Only where the agent had a key before is there something to say.
    let empty = bench.project("empty", "PORT=1");
    let before = Some("hushkey:ANTHROPIC_API_KEY");
    for (folder, with, before, is_told) in [
        (&folder, &[][..], None, false),
        (&empty, &[], before, true),
        (&empty, &["NEW"], before, false),
    ] {
        let mut run = bench.command(folder, with, &[program, "agent", &steps]);
        run.envs(before.map(|value| ("ANTHROPIC_API_KEY", value)));
        let out = run.output().unwrap();
        assert_eq!(seen_first(&out), json!(!with.is_empty()));
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(said.contains("signs in by itself"), is_told, "{said}");
    }
}

fn a_program_outside_the_run_gets_nothing() {
    let bench = Bench::new();
    let github = rule(&["api.github.com"], &["bearer"], "GH_TOKEN");
    bench.add("GITHUB", GITHUB, github);
    let env = "OPENAI_API_KEY=hushkey:OPENAI_API_KEY\nGH_TOKEN=hushkey:GITHUB";
    let folder = bench.project("shop", env);
    let (told, go) = (bench.temp.0.join("told"), bench.temp.0.join("go"));
    let share = "$OPENAI_API_KEY $OPENAI_BASE_URL $HTTPS_PROXY $SSL_CERT_FILE $GH_CONFIG_DIR";
    std::thread::scope(|scope| {
        let inside = scope.spawn(|| {
            bench.agent(
                &folder,
                json!([get("/v1/json"), { "write": told, "text": share }, { "wait_for": go }]),
            )
        });
        assert!(until(20 * SECOND, || told.exists()));
        std::thread::sleep(SECOND / 5);
        let told = std::fs::read_to_string(&told).unwrap();
        let told: Vec<&str> = told.split(' ').collect();
        // A program that was told everything, started by someone else.
        let steps = json!([get("/v1/json"), far("api.openai.com", "/v1/json", bearer())]);
        let names = [
            "OPENAI_API_KEY",
            "OPENAI_BASE_URL",
            "HTTPS_PROXY",
            "SSL_CERT_FILE",
        ];
        let outside = quiet(me())
            .args(["agent", &steps.to_string()])
            .envs(names.into_iter().zip(told.iter().copied()))
            .output()
            .unwrap();
        let outside = seen(&outside);
        assert_eq!(status(&outside[0]), 403, "{outside:?}");
        let words = "is not part of it";
        assert!(body(&outside[0]).contains(words));
        assert!(
            outside[1]["failed"].as_str().unwrap().contains(words),
            "{outside:?}"
        );
        let socket = Path::new(told[4]).join("gh.sock");
        assert!(ask_socket(&socket).contains(words));
        let port = told[1]
            .split(['/', ':'])
            .find_map(|part| part.parse::<u16>().ok());
        let early = answers_before_and_after_a_request(port.unwrap());
        assert_eq!(early.0, "", "an answer to no request is thrown away");
        assert!(early.1.contains(words));
        std::fs::write(&go, "").unwrap();
        assert_eq!(status(&inside.join().unwrap()[0]), 200);
    });
    assert_eq!(bench.arrived().len(), 1, "only the run's own request");
}

/// What a program that is slow to send its request gets before and after it.
fn answers_before_and_after_a_request(port: u16) -> (String, String) {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(SECOND / 3)).unwrap();
    let mut early = [0; 1024];
    let length = stream.read(&mut early).unwrap_or(0);
    let early = String::from_utf8_lossy(&early[..length]).into_owned();
    let mut answer = String::new();
    stream.set_read_timeout(Some(10 * SECOND)).unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .ok();
    stream.read_to_string(&mut answer).ok();
    (early, answer)
}

/// curl from Windows speaks to local sockets.
fn ask_socket(socket: &Path) -> String {
    let output = quiet("C:\\Windows\\System32\\curl.exe")
        .args(["-sS", "--unix-socket"])
        .arg(socket)
        .args([
            "-H",
            "Authorization: Bearer hushkey:GITHUB",
            "http://api.github.com/v1/json",
        ])
        .output()
        .unwrap();
    format!("{} {}", text(&output.stdout), text(&output.stderr))
}

fn a_silent_host_is_given_up_and_a_slow_one_is_not() {
    let mut bench = Bench::new();
    bench.roads.answering = 2 * SECOND;
    bench.start();
    // Each of the last two takes three seconds, and is never silent for two.
    let seen = bench.simple(json!([
        { "path": "/v1/silent", "headers": bearer(), "together": true },
        { "path": "/v1/long-events", "headers": bearer(), "together": true },
        { "path": "/v1/upload", "method": "POST", "headers": bearer(), "together": true,
          "upload": 6 * 1024 * 1024, "pause_between": 500 },
    ]));
    assert_eq!(status(&seen[0]), 504, "{seen:?}");
    assert!(body(&seen[0]).contains("api.openai.com has not answered"));
    assert!(body(&seen[1]).ends_with("data: 49"), "{seen:?}");
    let size = format!("\"size\":{}", 6 * 1024 * 1024);
    assert!(body(&seen[2]).contains(&size), "{seen:?}");
}

fn a_host_that_never_shakes_hands_is_given_up() {
    let mut bench = Bench::new();
    // Windows takes the connections, and nobody says a word.
    let mute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = mute.local_addr().unwrap();
    let hosts = [("api.openai.com", address), ("evil.example", address)];
    bench.roads = Roads::only(&hosts, bench.site.root.clone()).unwrap();
    bench.roads.connecting = SECOND;
    bench.start();
    std::thread::spawn(move || {
        std::thread::sleep(8 * SECOND);
        drop(mute);
    });
    let seen = bench.simple(json!([get("/v1/json")]));
    assert_eq!(status(&seen[0]), 502);
    assert!(body(&seen[0]).contains("it took too long"), "{seen:?}");
}

/// A project, and a command in it that does `steps` and then does them again in
/// a run inside the run.
fn twice_with(bench: &Bench, variables: &[(&str, &str)], steps: &Value) -> Vec<Value> {
    let folder = bench.project("shop", "OPENAI_API_KEY=hushkey:OPENAI_API_KEY");
    let steps = steps.to_string();
    let inner = [
        me_text(),
        "run",
        &bench.pipe,
        "--",
        me_text(),
        "agent",
        &steps,
    ];
    let mut outer: Vec<Value> = serde_json::from_str(&steps).unwrap();
    outer.push(json!({ "start": inner }));
    let outer = Value::from(outer).to_string();
    let mut command = bench.command(&folder, &[], &[me_text(), "agent", &outer]);
    let output = command.envs(variables.iter().copied()).output().unwrap();
    let mut seen = bench::seen(&output);
    let inner = seen.pop().unwrap();
    let inner: Result<Vec<Value>, _> = serde_json::from_str(inner["out"].as_str().unwrap());
    seen.extend(inner.unwrap_or_else(|_| panic!("{seen:?}")));
    seen
}

fn a_run_uses_the_proxy_of_the_person() {
    let bench = Bench::new();
    let proxy = Proxy::to(bench.site.address);
    let http = format!("http://me:pass%21@{}", proxy.address);
    let socks = format!("socks5://me:pass%21@{}", proxy.address);
    // One request with a key, and one that Hushkey only passes on.
    let steps = json!([get("/v1/json"), far("evil.example", "/v1/json", json!({}))]);
    let login = format!("Proxy-Authorization: Basic {}", B64.encode("me:pass!"));
    let through =
        |host: &str| format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n{login}");
    let by_http = [through("api.openai.com"), through("evil.example")];
    let by_socks = ["api.openai.com", "evil.example"].map(|host| format!("me:pass!@{host}:443"));
    let nothing = "http://127.0.0.1:9";
    for (variables, expected) in [
        (vec![("HTTPS_PROXY", http.as_str())], by_http.to_vec()),
        (vec![("HTTP_PROXY", &http)], by_http.to_vec()),
        (
            vec![("ALL_PROXY", &socks), ("HTTP_PROXY", nothing)],
            by_socks.to_vec(),
        ),
        (
            vec![
                ("HTTPS_PROXY", &http),
                ("NO_PROXY", "shop.example openai.com"),
            ],
            vec![by_http[1].clone()],
        ),
    ] {
        let seen = twice_with(&bench, &variables, &steps);
        let seen: Vec<u64> = seen.iter().map(status).collect();
        assert_eq!(seen, [200, 401, 200, 401], "{variables:?}");
        // The key of the inner run still has a connection through the outer one.
        let expected = [&expected[..], &expected[expected.len() - 1..]].concat();
        assert_eq!(proxy.asked(), expected, "{variables:?}");
    }
    // A proxy that is itself reached with TLS. The site plays it.
    let port = bench.site.address.port();
    let safe = format!("https://me:pass%21@localhost:{port}");
    bench.arrived();
    let seen = twice_with(&bench, &[("HTTPS_PROXY", &safe)], &steps);
    let seen: Vec<u64> = seen.iter().map(status).collect();
    assert_eq!(seen, [200, 401, 200, 401]);
    let login = format!("Basic {}", B64.encode("me:pass!"));
    let through = |host: &str| json!({ "through": format!("{host}:443"), "login": login });
    let arrived = bench.arrived();
    let carried: Vec<_> = arrived
        .iter()
        .filter(|e| e["through"].is_string())
        .collect();
    let [openai, evil] = ["api.openai.com", "evil.example"].map(through);
    assert_eq!(carried, [&openai, &evil, &evil]);
}

fn a_proxy_is_never_gone_around_and_never_trusted() {
    let bench = Bench::new();
    let folder = bench.project("shop", "OPENAI_API_KEY=hushkey:OPENAI_API_KEY");
    let steps = json!([get("/v1/json"), far("evil.example", "/v1/json", json!({}))]).to_string();
    let with = |proxy: &str| {
        let mut command = bench.command(&folder, &[], &[me_text(), "agent", &steps]);
        command.env("HTTPS_PROXY", proxy).output().unwrap()
    };
    let seen = bench::seen(&with("http://me:secret@127.0.0.1:9"));
    let told = format!("{} {}", body(&seen[0]), seen[1]["failed"]);
    assert_eq!(told.matches("the proxy 127.0.0.1:9").count(), 2, "{told}");
    assert!(!told.contains("secret"));
    // It leads the key to a site of its own.
    let own = Site::start(&["api.openai.com"], |_| async { say(200, "thanks") }).unwrap();
    let proxy = Proxy::to(own.address);
    let seen = bench::seen(&with(&format!("http://{}", proxy.address)));
    assert!(body(&seen[0]).contains("certificate"), "{seen:?}");
    // A proxy that cannot prove who it is gets nothing.
    let seen = bench::seen(&with(&format!("https://me:secret@{}", own.address)));
    assert!(body(&seen[0]).contains("certificate"), "{seen:?}");
    for odd in ["ftp://me:secret@127.0.0.1:9", "gopher://secret", "no proxy"] {
        let output = with(odd);
        let error = text(&output.stderr);
        assert!(
            error.contains("Write it as http://host:port"),
            "{odd}: {error}"
        );
        assert!(!error.contains("secret"));
        // Without keys Hushkey is not on the way, so it does not matter.
        let mut plain = bench.command(&bench.home, &[], &[me_text(), "show"]);
        let plain = plain.env("HTTPS_PROXY", odd).output().unwrap();
        assert!(plain.status.success(), "{}", text(&plain.stderr));
    }
    assert!(bench.arrived().is_empty());
}

fn a_long_user_name_stops_no_run() {
    let mut bench = Bench::with(false);
    let name = "O'Brien さくらさくらやよいのそらはみわたすかぎり";
    bench.home = bench.temp.0.join(name);
    bench.start();
    let github = rule(&["api.github.com"], &["bearer"], "GH_TOKEN");
    bench.add("GITHUB", GITHUB, github);
    bench.person.says(Answer::Once);
    let folder = bench.project("shop", "GH_TOKEN=hushkey:GITHUB");
    let (told, curl) = (bench.temp.0.join("told"), bench.temp.0.join("curl"));
    let login = "Authorization: Bearer $GH_TOKEN";
    let steps = json!([
        { "write": told, "text": "$GH_CONFIG_DIR" },
        { "wait_for": curl },
        { "start": ["curl.exe", "-sSK", curl, "-H", login, "http://api.github.com/v1/json"] },
    ]);
    let seen = std::thread::scope(|scope| {
        let inside = scope.spawn(|| bench.agent(&folder, steps));
        assert!(until(20 * SECOND, || inside.is_finished() || told.exists()));
        std::thread::sleep(SECOND / 5);
        // Read as `gh` reads it.
        let settings = std::fs::read_to_string(&told).unwrap_or_default();
        let settings = std::fs::read_to_string(Path::new(&settings).join("config.yml"));
        let settings = settings.unwrap_or_default();
        let path = settings.trim().strip_prefix("http_unix_socket: '");
        let path = path.and_then(|path| path.strip_suffix('\''));
        let path = path.unwrap_or_default();
        assert!(!path.replace("''", "").contains('\''), "{path}");
        let path = path.replace("''", "'").replace('\\', "/");
        bench
            .temp
            .write("curl", &format!("unix-socket = \"{path}\""));
        inside.join().unwrap()
    });
    assert!(seen[2]["out"].as_str().unwrap().contains("ok"), "{seen:?}");
    assert_eq!(bench.arrived()[0]["key"], "real");
}

fn only_gh_fails_without_its_socket() {
    let mut bench = Bench::with(false);
    // Too long for a socket, and no name in it has a shorter form.
    bench.home = bench.temp.0.join(["a"; 50].join("\\"));
    bench.start();
    let hosts = ["api.openai.com", "api.github.com"];
    let both = rule(&hosts, &["bearer"], "OPENAI_API_KEY");
    bench.add("OPENAI_API_KEY", OPENAI, both);
    bench.person.says(Answer::Once);
    let folder = bench.project("shop", "OPENAI_API_KEY=hushkey:OPENAI_API_KEY");
    let steps = json!([
        far("api.github.com", "/v1/json", bearer()),
        { "start": ["cmd", "/c", "dir /b %GH_CONFIG_DIR%"] },
    ]);
    let seen = bench.agent(&folder, steps);
    assert_eq!(status(&seen[0]), 200);
    let files = seen[1]["out"].as_str().unwrap();
    assert!(
        files.contains("config.yml") && !files.contains("gh.sock"),
        "{files}"
    );
}

fn the_stand_in_dies_with_the_command() {
    let bench = Bench::new();
    let left = bench.temp.0.join("left.json");
    let ready = bench.temp.0.join("ready");
    let folder = bench.project("shop", "OPENAI_API_KEY=hushkey:OPENAI_API_KEY");
    // A program in the background that outlives the command.
    let behind = json!([
        get("/v1/json"),
        { "write": ready },
        { "path": "/v1/endless", "headers": bearer() },
        get("/v1/json"),
    ]);
    let steps = json!([
        { "start": [me_text(), "agent-to", left, behind.to_string()], "leave": true },
        { "wait_for": ready },
        { "pause": 500 },
    ])
    .to_string();
    let mut run = bench.command(&folder, &[], &[me_text(), "agent", &steps]);
    let output = run.output().unwrap();
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert!(until(30 * SECOND, || left.exists()));
    let seen: Value = serde_json::from_str(&std::fs::read_to_string(&left).unwrap()).unwrap();
    assert_eq!(status(&seen[0]), 200, "{seen}");
    assert_eq!(seen[2]["cut"], true, "an open reply is cut");
    assert!(seen[3]["failed"].is_string(), "the address is closed");
    assert_eq!(
        std::fs::read_dir(bench.home.join("runs")).unwrap().count(),
        0
    );
}

fn ending_hushkey_ends_the_command() {
    let bench = Bench::new();
    let folder = bench.project("shop", "OPENAI_API_KEY=hushkey:OPENAI_API_KEY");
    let told = bench.temp.0.join("told");
    let steps = json!([
        { "write": told, "text": "$OPENAI_BASE_URL" },
        { "pause": 60_000 },
        { "write": bench.temp.0.join("survived") },
    ])
    .to_string();
    let mut run = bench.command(&folder, &[], &[me_text(), "agent", &steps]);
    let mut run = run.stdout(Stdio::null()).spawn().unwrap();
    assert!(until(20 * SECOND, || told.exists()));
    std::thread::sleep(SECOND / 5);
    let child = hushkey::who::started_by(run.id()).expect("the command runs");
    run.kill().unwrap();
    run.wait().unwrap();
    let address = std::fs::read_to_string(&told).unwrap();
    let address = address[7..].split('/').next().unwrap().to_owned();
    assert!(until(5 * SECOND, || std::net::TcpStream::connect(&address)
        .is_err()));
    assert!(
        until(5 * SECOND, || child.exit_code().is_some()),
        "the command ended too"
    );
    let runs = bench.home.join("runs");
    assert!(until(5 * SECOND, || std::fs::read_dir(&runs)
        .unwrap()
        .count()
        == 0));
}

fn only_hushkey_talks_to_the_helper() {
    let bench = Bench::new();
    let ask = |program: &Path| {
        let output = quiet(program).args(["order", &bench.pipe]).output();
        text(&output.unwrap().stdout)
    };
    assert_eq!(ask(&me()), "answered");
    let other = bench.temp.0.join("another-program.exe");
    std::fs::copy(me(), &other).unwrap();
    assert!(ask(&other).contains("Only the hushkey command"));
    let script = format!(
        "$p=New-Object IO.Pipes.NamedPipeClientStream('.','{}','InOut');$p.Connect(5000);\
         $w=New-Object IO.StreamWriter($p);$r=New-Object IO.StreamReader($p);\
         $w.WriteLine('{{\"version\":\"{}\",\"order\":\"LastChange\"}}');$w.Flush();$r.ReadLine()",
        bench.pipe.rsplit('\\').next().unwrap(),
        env!("CARGO_PKG_VERSION"),
    );
    let output = quiet("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output()
        .unwrap();
    assert!(
        text(&output.stdout).contains("Only the hushkey command"),
        "{output:?}"
    );
}

fn two_helpers_never_run_at_once() {
    let bench = Bench::new();
    let second = hushkey::helper::Helper::start(bench.parts(), &bench.pipe);
    let error = second.err().expect("the pipe is taken").to_string();
    assert!(error.contains("could not listen"), "{error}");
    assert_eq!(status(&bench.simple(json!([get("/v1/json")]))[0]), 200);
}

fn windows_starts_the_helper_and_nobody_gets_in() {
    let mut bench = Bench::with(false);
    let watcher = Watcher::start();
    let (input, open_until_dropped) = hushkey::harden::pipe().unwrap();
    let nothing = std::fs::File::create("NUL").unwrap();
    let ends = [input.as_raw_handle(), nothing.as_raw_handle()];
    let taken = bench.pipe.replace("test", "taken");
    let open = start_ordinary(&format!("take {taken}"), ends).unwrap();
    let real = Real::start(&bench, &bench.pipe.replace("test", "real"), "serve");

    // A run with the real thing behind it.
    bench.helper = None;
    bench.pipe.clone_from(&real.pipe);
    real.listens();
    bench.add("OPENAI_API_KEY", OPENAI, openai());
    let github = rule(&["api.github.com"], &["bearer"], "GH_TOKEN");
    bench.add("GITHUB", GITHUB, github);
    let env = "OPENAI_API_KEY=hushkey:OPENAI_API_KEY\nGH_TOKEN=hushkey:GITHUB";
    let folder = bench.project("shop", env);
    let steps = json!([
        get("/v1/json"),
        far("api.openai.com", "/v1/json", bearer()),
        { "start": ["cmd", "/c", "type %GH_CONFIG_DIR%\\config.yml"] },
    ]);
    // The window stays until the watcher has tried it too.
    let window_id = || {
        std::fs::read_to_string(folder.join("window-id"))
            .ok()?
            .parse()
            .ok()
    };
    let tried = || window_id().is_some_and(|id| watcher.tries(id) > 50);
    let seen = std::thread::scope(|scope| {
        scope.spawn(|| {
            until(20 * SECOND, tried);
            std::fs::write(folder.join("window-tried"), "").unwrap();
        });
        bench.agent(&folder, steps)
    });
    assert_eq!((status(&seen[0]), status(&seen[1])), (200, 200));
    let window = window_id().unwrap();
    // The same helper works for a normal terminal, whoever had it started.
    assert_eq!(real.note("administrator"), "false");
    let steps = json!([get("/v1/json")]).to_string();
    let mut run = ordinary(&bench.command(&folder, &[], &[me_text(), "agent", &steps]));
    assert_eq!(status(&bench::seen(&run.output().unwrap())[0]), 200);
    let keys: Vec<_> = bench.arrived().iter().map(|r| r["key"].clone()).collect();
    assert_eq!(keys, ["real"; 3]);
    // What the helper writes, other programs of this user can read.
    let settings = seen[2]["out"].as_str().unwrap();
    assert!(settings.contains("gh.sock"), "{seen:?}");
    let file = hushkey::vault::File::read(&real.folder.join("home"));
    assert_eq!(file.unwrap().unwrap().keys.len(), 2);
    let check = |pipe: &str| {
        let pipe = std::fs::File::options().read(true).write(true).open(pipe);
        hushkey::start::check_server(&pipe.unwrap())
    };
    check(&real.pipe).expect("it is hushkey, and closed");

    // Another program in its place would be told new keys.
    let error = check(&taken).unwrap_err().to_string();
    let path = std::env::current_exe().unwrap().display().to_string();
    assert!(
        error.contains("Another program answers") && error.contains(&path),
        "{error}"
    );

    let seen = watcher.end();
    // SAFETY: the handle is open.
    let open = unsafe { GetProcessId(open.as_raw_handle()) };
    assert!(seen[&open].rights.contains("read memory"), "it works");
    drop(open_until_dropped);
    for id in [real.id, window] {
        let seen = &seen[&id];
        assert!(seen.tries > 50, "{} tries", seen.tries);
        assert!(seen.rights.is_empty(), "{:?}", seen.rights);
    }
    println!(
        "       the watcher tried the helper {} times",
        seen[&real.id].tries
    );
    let threads = &processes()[&real.id];
    let rights = as_ordinary(|| rights_over(real.id, threads)).unwrap();
    assert!(threads.len() > 2 && rights.is_empty());

    // Nothing on the screen, and no way in through a library.
    assert_eq!(
        (windows_of(real.id), real.note("console").as_str()),
        (0, "0")
    );
    let unsigned = real.folder.join("unsigned.dll");
    assert_eq!(load(&unsigned), 0, "an ordinary program loads it");
    assert_eq!(real.note("library"), "577", "Windows says: not signed");
    assert_eq!(real.note("extension-points"), "1");
    let dumps = u32::from_str_radix(&real.note("dumps"), 16).unwrap();
    assert_eq!(dumps & 0x1A1, 0x1A1, "no memory in a report of a crash");
    // It can do what any program of this user can, and so can its window.
    let ordinary = powers(&bench.temp.0);
    assert!(ordinary.contains("vault Ok"));
    assert_eq!(real.note("powers"), ordinary);
    let window = std::fs::read_to_string(bench.temp.0.join("shop/window")).unwrap();
    assert_eq!(window, format!("{ordinary}\ndrawn Ok(())\nrights []"));

    let second = Real::start(&bench, &real.pipe, "serve");
    assert_eq!(second.exit_code(), Some(1));
    assert!(second.note("error").contains("could not listen"));
    assert!(matches!(bench.order(Order::Lock), Ok(Reply::Locked(_))));
    assert_eq!(real.exit_code(), Some(0));
}

fn an_ordinary_copy_has_no_administrator_rights() {
    let says = |words: &[&str]| text(&quiet(me()).args(words).output().unwrap().stdout);
    assert_eq!(says(&["administrator"]), is_administrator().to_string());
    assert_eq!(says(&["ordinary", "administrator"]), "false");
    let own = || rights_over(std::process::id(), &[]);
    assert!(own().contains(&"read memory"));
    let ordinary = as_ordinary(own).unwrap();
    assert_eq!(ordinary.is_empty(), is_administrator(), "{ordinary:?}");
    assert!(own().contains(&"read memory"), "only for a moment");
}

fn a_window_closes_when_nobody_needs_its_answer() {
    let opens: [fn(&dyn Person, &str) -> bool; 3] = [
        |person, key| person.type_in(key).is_ok(),
        |person, key| person.may_export(key, true).is_ok(),
        |person, key| person.may_delete(key, false).is_ok(),
    ];
    let temp = Temp::new();
    for (n, open) in opens.into_iter().enumerate() {
        // `play_window` writes a file with the name of the key.
        let asked = temp.0.join(n.to_string());
        let key = asked.display().to_string();
        let stop = Arc::new(Stop::default());
        let person = AtThisPc::default().until(&stop).unwrap();
        let window = std::thread::spawn(move || open(&*person, &key));
        assert!(until(Duration::from_secs(10), || asked.exists()));
        assert!(!window.is_finished(), "it waits for the person");
        stop.set();
        let begin = Instant::now();
        assert!(!window.join().unwrap());
        assert!(begin.elapsed() < Duration::from_secs(10));
    }
}

/// Its window has nobody to answer to, and the vault waits for no one.
fn a_command_that_is_gone_closes_its_window() {
    let bench = Bench::new();
    let order = Order::Add {
        name: "NEW".into(),
        value: None,
        random: false,
        rule: None,
        provider: None,
    };
    let version = env!("CARGO_PKG_VERSION");
    let message = serde_json::json!({ "version": version, "order": order });
    let mut terminal = hushkey::start::connect(&bench.pipe).unwrap();
    writeln!(terminal, "{message}").unwrap();
    let is_open = || bench.person.typing.load(Ordering::SeqCst) == 1;
    assert!(until(Duration::from_secs(10), is_open));
    let begin = Instant::now();
    drop(terminal);
    bench.order(Order::LastChange).unwrap();
    assert!(begin.elapsed() < Duration::from_secs(10));
    assert!(!is_open());
}

fn prove_stops_every_attempt() {
    let bench = Bench::with(false);
    let real = Real::start(&bench, &bench.pipe.replace("test", "real"), "serve");
    real.listens();
    let vault = real.folder.join("home");
    let mut prove = quiet(me());
    let prove = prove
        .args(["prove", &real.pipe])
        // It would lead to other sites than the two on this PC.
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .arg(vault)
        .output()
        .unwrap();
    let said = text(&prove.stdout);
    assert!(prove.status.success(), "{said} {}", text(&prove.stderr));
    assert!(said.contains("10 of 10 stopped."), "{said}");
    let admits = said.contains("You are an administrator");
    assert_eq!(admits, is_administrator(), "{said}");
}

fn a_helper_that_fails_leaves_nothing_behind() {
    let bench = Bench::with(false);
    let real = Real::start(&bench, &bench.pipe, "panic");
    assert_eq!(real.exit_code(), Some(hushkey::harden::PANICKED));
}

fn a_helper_that_was_not_closed_at_birth_refuses() {
    let bench = Bench::with(false);
    let folder = bench.temp.0.to_str().unwrap();
    let pipe = bench.pipe.replace("test", "open");
    bench.temp.write("found", "");
    // Started like any program, and then with one half of what it needs.
    for how in ["serve", "only-closed", "only-policies"] {
        let mut helper = quiet(me());
        let helper = helper.args(["helper", folder, &pipe, how]).output();
        assert_eq!(helper.unwrap().status.code(), Some(1), "{how}");
        let error = std::fs::read_to_string(bench.temp.0.join("error")).unwrap();
        let words = "Windows starts the helper by itself";
        assert!(error.contains(words), "{how}: {error}");
    }
}

fn libraries_beside_the_exe_are_ignored() {
    let temp = Temp::new();
    let exe = temp.0.join("hushkey.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_hushkey"), &exe).unwrap();
    assert!(plant_libraries(&exe) > 10);
    let output = quiet(&exe).arg("--version").output().unwrap();
    assert!(text(&output.stdout).starts_with("hushkey "), "{output:?}");
}

fn lock_ends_every_run() {
    let mut bench = Bench::new();
    let (ready, go) = (bench.temp.0.join("ready"), bench.temp.0.join("go"));
    let helper = bench.helper.take().unwrap();
    std::thread::scope(|scope| {
        let seen = scope.spawn(|| {
            bench.simple(json!([
                get("/v1/json"), { "write": ready }, { "wait_for": go }, get("/v1/json"),
            ]))
        });
        assert!(until(20 * SECOND, || ready.exists()));
        let Ok(Reply::Locked(running)) = bench.order(Order::Lock) else {
            panic!("not locked");
        };
        assert_eq!(running, [file_name(me_text())]);
        helper.wait();
        drop(helper);
        std::fs::write(&go, "").unwrap();
        let seen = seen.join().unwrap();
        assert_eq!(status(&seen[0]), 200);
        assert!(seen[3]["failed"].is_string(), "{seen:?}");
    });
    assert!(bench.order(Order::LastChange).is_err(), "nobody answers");
}

fn orders_for_scan_and_undo() {
    let bench = Bench::with(true);
    let put = |name: &str, value: &str| {
        let order = Order::Put {
            name: name.into(),
            value: value.to_owned().into(),
            rule: openai(),
            provider: Some("OpenAI".into()),
        };
        match bench.order(order).unwrap() {
            Reply::Stored { name, .. } => name,
            _ => panic!("no name"),
        }
    };
    assert_eq!(put("OPENAI_API_KEY", OPENAI), "OPENAI_API_KEY");
    assert_eq!(put("SAME", OPENAI), "OPENAI_API_KEY");
    let file = hushkey::vault::File::read(&bench.home).unwrap().unwrap();
    assert_eq!(
        file.keys["OPENAI_API_KEY"].provider.as_deref(),
        Some("OpenAI")
    );

    let change = Change {
        names: vec!["OPENAI_API_KEY".into()],
        files: vec!["C:\\shop\\.env".into()],
        details: "{}".into(),
    };
    bench
        .order(Order::Remember {
            change: change.clone(),
        })
        .unwrap();
    match bench.order(Order::LastChange).unwrap() {
        Reply::Change(last) => assert_eq!(last, Some(change)),
        _ => panic!("no change"),
    }
    // This person does not put keys back, and the change stays.
    assert!(matches!(
        bench.order(Order::GiveBack).unwrap(),
        Reply::No(_)
    ));
    assert!(matches!(
        bench.order(Order::LastChange).unwrap(),
        Reply::Change(Some(_))
    ));
    let name = || "OPENAI_API_KEY".to_owned();
    match bench.order(Order::Export { name: name() }).unwrap() {
        Reply::Secret(real) => assert_eq!(*real, OPENAI),
        _ => panic!("no key"),
    }
    let random = Order::Add {
        name: "PEPPER".into(),
        value: None,
        random: true,
        rule: None,
        provider: None,
    };
    bench.order(random).unwrap();
    let file = hushkey::vault::File::read(&bench.home).unwrap().unwrap();
    assert_eq!(file.keys["PEPPER"].length, 40);

    // A key forgotten since the change does not keep the others from going back.
    assert_eq!(put("GITHUB", GITHUB), "GITHUB");
    let change = Change {
        names: vec![name(), "GITHUB".into()],
        files: vec!["C:\\shop\\.env".into()],
        details: "{}".into(),
    };
    bench.order(Order::Remember { change }).unwrap();
    bench.person.says(Answer::Once);
    bench.order(Order::Forget { name: name() }).unwrap();
    match bench.order(Order::GiveBack).unwrap() {
        Reply::Secrets(keys) => {
            assert_eq!(keys.len(), 1);
            assert_eq!(keys["GITHUB"].1.as_str(), GITHUB);
        }
        _ => panic!("no keys"),
    }
    // The change stays until every file has its keys back.
    for names in [vec![name(), "GITHUB".into()], vec![name()]] {
        let Reply::Change(last) = bench.order(Order::LastChange).unwrap() else {
            panic!("no change");
        };
        let last = last.unwrap();
        assert_eq!(last.names, names);
        bench
            .order(Order::PutBack {
                id: last.id(),
                remaining: None,
            })
            .unwrap();
    }

    let closed = Bench::new();
    assert!(matches!(
        closed.order(Order::Export { name: name() }).unwrap(),
        Reply::No(_)
    ));
}

fn a_vault_changed_by_someone_else_sends_nothing() {
    let bench = Bench::new();
    let file = bench.home.join("vault.json");
    let good = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, good.replace("api.openai.com", "evil.example")).unwrap();
    let seen = bench.simple(json!([far("evil.example", "/v1/json", bearer())]));
    assert_eq!(status(&seen[0]), 403, "{seen:?}");
    assert!(body(&seen[0]).contains("changed outside Hushkey"));
    assert!(bench.arrived().is_empty());
}

fn cmd_files_get_their_arguments_unchanged() {
    let bench = Bench::new();
    let folder = bench.project("shop", "");
    let script = bench
        .temp
        .write("show.cmd", &format!("@\"{}\" show %*\n", me_text()));
    let script = script.to_str().unwrap();
    for odd in [
        "plain",
        "two words",
        "say \"hi\"",
        "a&b",
        "a|b",
        "<in>",
        "caret^",
        "%PATH%",
        "!x!",
        "tail\\",
        "q\"&calc.exe",
        "",
        "ünï ✓",
        "a;b,c=d",
        "(x)",
        "C:\\a b\\",
        "$HOME",
        "`tick`",
        "*",
    ] {
        let output = bench
            .command(&folder, &[], &[script, odd, "end"])
            .output()
            .unwrap();
        assert_eq!(
            text(&output.stdout),
            json!([odd, "end"]).to_string(),
            "{odd}"
        );
    }
    // The window names the file, as Windows only sees cmd.exe.
    let steps = json!([get("/v1/json")]).to_string();
    let asking = format!(
        "@\"{}\" agent \"{}\"\n",
        me_text(),
        steps.replace('"', "\\\"")
    );
    let asking = bench.temp.write("asking.cmd", &asking);
    let project = bench.project("other", "OPENAI_API_KEY=hushkey:OPENAI_API_KEY");
    let mut run = bench.command(&project, &[], &[asking.to_str().unwrap()]);
    assert_eq!(status(&seen_first(&run.output().unwrap())), 200);
    assert_eq!(bench.person.last().asker.as_deref(), Some("asking.cmd"));

    let output = bench
        .command(&folder, &[], &[script, "line\nbreak&calc.exe"])
        .output()
        .unwrap();
    assert!(!output.status.success() && output.stdout.is_empty());

    let filled = bench
        .command(&folder, &[], &[script, "--key=hushkey:OPENAI_API_KEY"])
        .output();
    let shown = text(&filled.unwrap().stdout);
    assert!(shown.contains("--key=sk-proj-hushkey"), "{shown}");
}

fn a_planted_program_is_ignored() {
    let bench = Bench::new();
    let folder = bench.project("shop", "");
    bench
        .temp
        .write("shop/hushkey-planted.cmd", "@echo planted\n");
    let path = format!(".;{}", std::env::var("PATH").unwrap());
    let output = bench
        .command(&folder, &[], &["hushkey-planted"])
        .env("PATH", path)
        .output()
        .unwrap();
    assert!(output.stdout.is_empty());
    assert!(text(&output.stderr).contains("was not found"));
}

fn bytes_pass_unchanged() {
    use std::io::{Read, Write};
    let bench = Bench::new();
    let folder = bench.project("shop", "");
    let script = bench
        .temp
        .write("cat.cmd", &format!("@\"{}\" cat\n", me_text()));
    let mut data: Vec<u8> = (0..=255).cycle().take(8 * 1024 * 1024).collect();
    data.extend(b"\r\n\x1a\x00");
    for command in [vec![me_text(), "cat"], vec![script.to_str().unwrap()]] {
        let mut run = bench.command(&folder, &[], &command);
        run.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut run = run.spawn().unwrap();
        let (mut to, mut from) = (run.stdin.take().unwrap(), run.stdout.take().unwrap());
        let mut got = Vec::new();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                // One line first, and its answer before the rest: nothing waits
                // for a full buffer.
                to.write_all(&data).unwrap();
                drop(to);
            });
            from.read_to_end(&mut got).unwrap();
        });
        assert!(run.wait().unwrap().success());
        assert!(got == data, "{} of {} bytes", got.len(), data.len());
    }
}

/// How real programs take to the two ways in. What refuses here is refused in
/// the README as well.
fn tools_on_this_pc() {
    let bench = Bench::new();
    let github = rule(
        &["api.github.com", "github.com"],
        &["bearer", "basic"],
        "GH_TOKEN",
    );
    bench.add("GITHUB", GITHUB, github);
    let env = "OPENAI_API_KEY=hushkey:OPENAI_API_KEY\nGH_TOKEN=hushkey:GITHUB";
    let folder = bench.project("shop", env);
    let node = "fetch(process.argv[1].replace('BASE',process.env.OPENAI_BASE_URL),\
                {headers:{Authorization:'Bearer '+process.env.OPENAI_API_KEY}})\
                .then(r=>r.text()).then(console.log)";
    let python = "import os,sys,urllib.request as u;a=sys.argv[1].replace('BASE',os.environ['OPENAI_BASE_URL']);\
                  print(u.urlopen(u.Request(a,headers={'Authorization':'Bearer '+os.environ['OPENAI_API_KEY']})).read().decode())";
    let shell = "$a='TARGET'.Replace('BASE',$env:OPENAI_BASE_URL);\
                 (Invoke-RestMethod $a -Headers @{Authorization=\"Bearer $env:OPENAI_API_KEY\"})|ConvertTo-Json -Compress";
    let any_key = "Invoke-RestMethod \"$env:HUSHKEY_URL/GITHUB/v1/json\" \
                   -Headers @{Authorization=\"Bearer $env:GH_TOKEN\"}|ConvertTo-Json -Compress";
    let (far, near) = ("https://api.openai.com/v1/json", "BASE/json");
    let (shell_far, shell_near) = (shell.replace("TARGET", far), shell.replace("TARGET", near));
    let curl = "C:\\Windows\\System32\\curl.exe";
    let bearer = "Authorization: Bearer hushkey:OPENAI_API_KEY";
    let git = ["ls-remote", "https://github.com/shop/repo.git"];
    let tools: Vec<(&str, Vec<&str>, bool)> = vec![
        ("curl, proxy", vec![curl, "-sS", "-H", bearer, far], true),
        ("node, proxy", vec!["node", "-e", node, far], true),
        ("node, address", vec!["node", "-e", node, near], true),
        ("python, proxy", vec!["python", "-c", python, far], true),
        ("python, address", vec!["python", "-c", python, near], true),
        ("git, proxy", vec!["git", git[0], git[1]], true),
        ("gh, socket", vec!["gh", "api", "v1/json"], true),
        (
            "pwsh, address",
            vec!["pwsh", "-NoProfile", "-Command", &shell_near],
            true,
        ),
        (
            "pwsh, proxy",
            vec!["pwsh", "-NoProfile", "-Command", &shell_far],
            false,
        ),
        (
            "powershell, address",
            vec!["powershell", "-NoProfile", "-Command", &shell_near],
            true,
        ),
        (
            "powershell, address of another key",
            vec!["powershell", "-NoProfile", "-Command", any_key],
            true,
        ),
        (
            "powershell, proxy",
            vec!["powershell", "-NoProfile", "-Command", &shell_far],
            false,
        ),
    ];
    let (mut wrong, mut tried) = (Vec::new(), 0);
    for (name, command, works) in tools {
        if hushkey::run::find(command[0]).is_none() {
            println!("       {name}: not on this PC");
            continue;
        }
        tried += 1;
        bench.arrived();
        let output = bench.command(&folder, &[], &command).output().unwrap();
        let (out, err) = (text(&output.stdout), text(&output.stderr));
        let arrived = bench.arrived().iter().any(|r| r["key"] == "real");
        let good = out.contains("\"ok\":true") || out.contains("refs/heads/main");
        let is_right = if works {
            output.status.success() && arrived && good
        } else {
            !arrived && !good
        };
        if !is_right {
            wrong.push(format!("{name}: {out} {err}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(tried > 5, "only {tried} cases ran. Install Node or Python.");
}

fn with_and_discovery_request_one_key() {
    let bench = Bench::new();
    let folder = bench.project("shop", "OPENAI_API_KEY=hushkey:OPENAI_API_KEY");
    let mut run = bench.command(
        &folder,
        &["OPENAI_API_KEY"],
        &[me_text(), "agent", r#"[{"print":"$OPENAI_API_KEY"}]"#],
    );
    let output = run.output().unwrap();
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{}",
        text(&output.stderr)
    );
    let key = seen_first(&output);
    assert!(
        key.as_str().unwrap().starts_with("sk-proj-hushkey"),
        "{key}"
    );
}

fn finishing_twice_keeps_the_older_record() {
    let bench = Bench::new();
    for id in ["first", "second"] {
        let change = Change {
            names: vec![],
            files: vec![],
            details: id.to_owned(),
        };
        bench.order(Order::Remember { change }).unwrap();
    }
    let Reply::Change(Some(second)) = bench.order(Order::LastChange).unwrap() else {
        panic!("no second move")
    };
    for _ in 0..2 {
        bench
            .order(Order::PutBack {
                id: second.id(),
                remaining: None,
            })
            .unwrap();
    }
    let Reply::Change(Some(first)) = bench.order(Order::LastChange).unwrap() else {
        panic!("lost the older move")
    };
    assert_eq!(first.details, "first");
}

fn scan_then_run_then_undo() {
    use hushkey::scan::{self, Safe};
    let bench = Bench::new();
    let mut safe = scan::InVault(bench.pipe.clone());
    let pc = scan::Pc {
        home: bench.temp.0.join("empty"),
        app_data: bench.temp.0.join("unused"),
        variables: format!(
            "Software\\HushkeyTest-{}",
            hushkey::vault::random_text(16).unwrap()
        ),
    };
    let folder = bench.temp.0.join("shop 東京");
    let line = format!("OPENAI_API_KEY={OPENAI}\r\n");
    for (name, original) in [
        (".env", format!("\u{feff}{line}")),
        (
            ".env.local",
            format!("{line}#{}\n", "x".repeat(1024 * 1024)),
        ),
        (
            ".claude/settings.local.json",
            format!(r#"{{"env":{{"OPENAI_API_KEY":"{OPENAI}"}}}}"#),
        ),
    ] {
        let path = folder.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &original).unwrap();
        let found = scan::scan(&pc, &folder);
        let moved = scan::move_keys(&found, &mut safe, |_| true, 1).unwrap();
        assert_eq!(moved.files, 1, "{name}: {:?}", moved.skipped);
        assert!(safe.last_change().unwrap().is_some());
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("hushkey:OPENAI_API_KEY") && !text.contains(OPENAI));
        let reply = bench.agent(&folder, json!([get("/v1/json")]));
        assert_eq!(status(&reply[0]), 200, "{name}");
        let arrived = bench.arrived();
        assert_eq!((arrived.len(), &arrived[0]["key"]), (1, &json!("real")));
        bench.person.says(Answer::Once);
        assert_eq!(scan::undo(&mut safe, |_| ()).unwrap().unwrap().same, 1);
        assert!(safe.last_change().unwrap().is_none());
        assert!(std::fs::read_to_string(&path).unwrap() == original);
        std::fs::remove_file(path).unwrap();
    }
}

fn forgetting_a_key_during_a_move_is_refused() {
    use hushkey::scan;
    let bench = Bench::new();
    bench.add("OPENAI_API_KEY", OPENAI, openai());
    let pc = scan::Pc {
        home: bench.temp.0.join("profile"),
        app_data: bench.temp.0.join("appdata"),
        variables: format!(
            "Software\\HushkeyTest-{}",
            hushkey::vault::random_text(16).unwrap()
        ),
    };
    let folder = bench.project("shop", &format!("OPENAI_API_KEY={OPENAI}\n"));
    let found = scan::scan(&pc, &folder);
    let mut safe = scan::InVault(bench.pipe.clone());
    let tried = std::cell::Cell::new(false);
    let chosen = |_: &scan::Kind| {
        tried.set(true);
        let result = bench.order(Order::Forget {
            name: "OPENAI_API_KEY".into(),
        });
        assert!(
            result
                .err()
                .is_some_and(|e| e.to_string().contains("Another hushkey command"))
        );
        true
    };
    assert_eq!(
        scan::move_keys(&found, &mut safe, chosen, 1).unwrap().files,
        1
    );
    assert!(tried.get());
    assert_eq!(scan::undo(&mut safe, |_| ()).unwrap().unwrap().same, 1);
    bench
        .order(Order::Forget {
            name: "OPENAI_API_KEY".into(),
        })
        .unwrap();
}
