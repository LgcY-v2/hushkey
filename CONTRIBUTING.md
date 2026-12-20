# Contributing

## Teach Hushkey a new service

Most keys work after one block in [`providers.toml`](providers.toml), without a line of Rust.

```toml
[[provider]]
name = "Example"
starts = ["exk_"]
vars = ["EXAMPLE_API_KEY"]
hosts = ["api.example.com"]
places = ["bearer"]
keys = "https://example.com/settings/keys"
source = "https://example.com/docs/authentication"
```

Put your service in the place of the example. The top of the file explains every line. Two things matter most:

- `hosts` is where the real key may go. Name only hosts that the provider's own page or client uses.
- `source` is the page that shows it. `cargo test providers` refuses a block without one, and whoever reviews it opens the page.

## Change the program

```powershell
cargo fmt
cargo clippy --all-targets -- -D warnings
cargo test
cargo run -- prove
```

The tests use made-up keys and sites on your own PC. They try Node, Python, curl, git, `gh`, and PowerShell, and skip those that you do not have. With curl, PowerShell, and git alone too few cases run and the test fails, so install Node or Python. They take a few minutes and show no window. `prove` also tries to open your own vault without you. [ARCHITECTURE.md](ARCHITECTURE.md) says how the parts fit and what each file does.

A change to what is protected needs a check in `tests/core.rs` or `src/prove.rs` that fails without it.

## Found a way to get a key?

Please keep it out of the issues. [Report it privately](https://github.com/LgcY-v2/hushkey/security/advisories/new), or [ask for a private contact](https://github.com/LgcY-v2/hushkey/issues/new?template=contact.md) if that page is not there. What counts is in [SECURITY.md](SECURITY.md).
