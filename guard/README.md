# Hushkey for HOL Guard

The extension asks for review before `scan`, `add`, `run`, `undo`, `forget`, `lock`, `export`, `hello`, or `recover`.
The same rule covers `exec`, `set`, `delete`, missing verbs, and commands that a later version brings.

`list`, `log`, `prove`, `help`, `-h`, and `--help` skip this rule.
**Guard can still ask for review.** Its [unknown command policy](https://github.com/hashgraph-online/hol-guard/blob/0692cbcef7a1693f5478f45642681326daceaa49/docs/guard/extension-contributions.md#L231-L234) applies separately.
Approving a command in Guard does not approve a key in Hushkey.

The rule matches direct calls to `hushkey` and `hushkey.exe`. Wrappers have their own rules.
The read-only paths are prefixes. Hushkey refuses any of them with more words behind it than it knows.
A child program's `--help` does not exempt `hushkey run`.

## Check the contribution

Copy these four files to the same paths in a clean [Guard checkout](https://github.com/hashgraph-online/hol-guard/tree/0692cbcef7a1693f5478f45642681326daceaa49).

- [Command source](contributions/command-sources/command.hushkey.json)
- [Fixture](tests/fixtures/command-source-hushkey.v1.json)
- [External trust binding](contracts/extensions/trust/command.hushkey.v1.json)
- [Generated descriptor](contributions/extensions/command.hushkey.json)

From the checkout root, activate a Python environment with `hol-guard 3.62.0`.
Use the compiler from the checkout for both steps in the [contribution guide](https://github.com/hashgraph-online/hol-guard/blob/0692cbcef7a1693f5478f45642681326daceaa49/docs/guard/extensions/contributing.md).

```powershell
$source = 'contributions/command-sources/command.hushkey.json'
$fixture = 'tests/fixtures/command-source-hushkey.v1.json'
cargo +stable build --locked --manifest-path rust/Cargo.toml -p guard-command --bin guard-command-source
$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'rust/target' }
$compiler = (Resolve-Path "$target/debug/guard-command-source.exe").Path
python scripts/refresh_extension_artifacts.py --check-trust
python scripts/prepare_extension_contribution.py --check --compiler $compiler --source $source --fixture $fixture
hol-guard extensions handoff --repo . --source $source --fixture $fixture --compiler $compiler --json
```

## Installed Guard check

On Windows, the unmodified Guard 3.62.0 catalog returned `NO_MATCH` for both commands after the local runtime finished starting.

```powershell
hol-guard command explain 'hushkey list'
hol-guard command explain 'hushkey forget sample'
```

With this contribution in a local copy of [Guard main at 0692cbc](https://github.com/hashgraph-online/hol-guard/commit/0692cbcef7a1693f5478f45642681326daceaa49), all 41 native fixture cases matched.
The Hushkey rule skipped `list` and requested review for `forget sample`.
The external trust check and preparation succeeded. The handoff returned the following result.

```json
{"contributionId":"command.hushkey","readyForPullRequest":true,"targetCommandsExecuted":0}
```

These checks cover the source and the released catalog separately. No agent was connected.
