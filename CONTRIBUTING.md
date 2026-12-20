# Contributing

## Teach Hushkey a new service

Most keys work after one block in [`providers.toml`](providers.toml). No Rust needed.

```toml
[[provider]]
name = "Exa"
starts = []
vars = ["EXA_API_KEY"]
hosts = ["api.exa.ai"]
places = ["header:x-api-key"]
keys = "https://dashboard.exa.ai/api-keys"
source = "https://docs.exa.ai"
```

The top of the file explains every line. Two things matter most:

- `hosts` is where the real key may go. Name only hosts that the provider's own page or client uses.
- `source` is the page that shows it. A block without one cannot be checked, so it cannot be merged.

Then run `cargo test providers`.

## Change the program

```powershell
cargo fmt
cargo clippy --all-targets -- -D warnings
cargo test
cargo run -- prove
```

The tests use made-up keys and sites on your own PC. [DESIGN.md](DESIGN.md) says how the parts fit and what each file does.

A change to what is protected needs a check in `tests/core.rs` or `src/prove.rs` that fails without it.

## Found a way to get a key?

Please do not open an issue. [Report it privately](https://github.com/LgcY-v2/hushkey/security/advisories/new). What counts is in [SECURITY.md](SECURITY.md).
