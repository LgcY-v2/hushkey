<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/vault-hero-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/vault-hero-light.png">
  <img alt="win-dpapi-agent-vault: zero-dependency Windows DPAPI secret vault for AI coding agents and MCP servers" src="docs/assets/vault-hero-dark.png" width="100%">
</picture>

<br>

**Zero-dependency Windows DPAPI secret vault that keeps plaintext API keys out of `.env` files, repositories, and AI agent context windows.**

<p>
  <a href="https://github.com/LgcY-v2/win-dpapi-agent-vault/blob/main/pyproject.toml"><img src="https://img.shields.io/badge/Python-3.10%2B-0f172a?style=flat-square&logo=python&logoColor=34d399" alt="Python 3.10+"></a>
  <a href="https://github.com/LgcY-v2/win-dpapi-agent-vault/blob/main/dpapi_vault.py"><img src="https://img.shields.io/badge/Win32_DPAPI-crypt32.dll-0f172a?style=flat-square&labelColor=064e3b" alt="Win32 DPAPI"></a>
  <a href="https://github.com/LgcY-v2/win-dpapi-agent-vault/blob/main/dpapi_vault.py"><img src="https://img.shields.io/badge/Dependencies-0_(stdlib_only)-0f172a?style=flat-square&labelColor=1e293b" alt="Zero Dependencies"></a>
  <a href="https://github.com/LgcY-v2/win-dpapi-agent-vault/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-0f172a?style=flat-square&labelColor=1e293b" alt="MIT License"></a>
</p>

<p>
  <a href="#30-second-quick-start">Quick Start</a> &middot;
  <a href="#threat-model-comparison">Threat Model</a> &middot;
  <a href="#architecture">Architecture</a> &middot;
  <a href="#python-api">Python API</a> &middot;
  <a href="#cryptographic-guarantees">Cryptographic Guarantees</a> &middot;
  <a href="#verification">Tests</a>
</p>

</div>

`win-dpapi-agent-vault` is a single-file Python standard library vault backed directly by Win32 Data Protection API (`CryptProtectData` and `CryptUnprotectData` in `crypt32.dll`). Secrets seal to your current Windows user profile with application entropy, lockfile-serialized updates, and fsynced atomic disk writes. AI coding agents, shell tools, and UI dashboards only ever see masked metadata (`configured: true`, `hint: "****abcd"`), while plaintext resolves strictly in-process or directly into a child process environment through `dpapi-vault exec`.

## Threat Model Comparison

| Exposure surface | Plaintext `.env` / shell export | `win-dpapi-agent-vault` |
| --- | --- | --- |
| On-disk storage | Raw ASCII keys readable by any tool or backup | Opaque base64 DPAPI ciphertext in `vault.dpapi.json` bound to your Windows user SID |
| Agent file reads and `grep` | Full secret pulled straight into LLM context | Agents see opaque ciphertext or run `dpapi-vault list` for `****abcd` hints only |
| Terminal history and chat logs | `set KEY=...` or `echo` leaks into history and transcripts | `dpapi-vault set` reads via `getpass` (no echo) or `--stdin`; `exec` injects into child RAM and masks the key in output that an agent captures |
| Accidental `git add .` | Live credentials pushed to remote repositories | Ciphertext cannot decrypt on another machine or Windows user account |
| Headless agent / MCP execution | Keychain wrappers can trigger modal OS prompts | `CRYPTPROTECT_UI_FORBIDDEN` (`0x1`) guarantees zero modal dialogs or focus steal |
| Mid-write crash, corruption, or concurrent writers | Truncated config file or silent overwrite | Lockfile-serialized read-modify-write, `os.fsync` + atomic `os.replace`, and fail-closed JSON/schema checks (never wipes a corrupt vault) |
| Runtime supply chain | External keyring or crypto wheels | 0 third-party packages; single-file auditable Python 3.10+ stdlib (`ctypes`) |

> **What it does not stop:** DPAPI ties the vault to your Windows account, so any program running as you, an agent with a shell included, can ask `dpapi-vault exec` or `AgentVault().resolve()` for a key. `exec` replaces a key of 8 characters or more with `[hidden by dpapi-vault]` when its output is captured, which stops accidental leaks into a transcript. A command that encodes the key first, writes it to a file or sends it somewhere still gets through. Use `dpapi-vault list` for agents you do not trust.

## Architecture

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/vault-arch-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/vault-arch-light.png">
  <img alt="Trust boundary architecture showing untrusted AI agent surface, Win32 CryptProtectData boundary, and in-memory child process injection" src="docs/assets/vault-arch-dark.png" width="100%">
</picture>
</div>

## 30-Second Quick Start

Requires Windows 10 or Windows 11 and Python 3.10+.

Install the `dpapi-vault` CLI entry point directly from GitHub, or copy `dpapi_vault.py` straight into your project:

```bash
pip install git+https://github.com/LgcY-v2/win-dpapi-agent-vault.git
```

Seal a secret, inspect masked status safely, and inject into a child command without exposing plaintext to your parent shell or coding agent:

```bash
# 1. Seal a secret interactively (hidden input, never stored in shell history)
dpapi-vault set typefully_api_key --label "Typefully API" --provider typefully

# 2. Inspect configured keys (safe for Claude, Codex, Gemini, or MCP tools to run)
dpapi-vault list

# 3. Run any worker or MCP server with plaintext injected strictly into its child env
dpapi-vault exec --env TYPEFULLY_API_KEY=typefully_api_key -- python my_worker.py

# 4. Remove a secret when rotated or no longer needed
dpapi-vault delete typefully_api_key
```

Running directly from a local checkout works identically with `python dpapi_vault.py <action>`. Pass `--stdin` to `set` for piped provisioning, or override the default store path (`~/.dpapi-agent-vault/vault.dpapi.json`) with `--path <file>` or the `DPAPI_VAULT_PATH` environment variable.

## Python API

```python
from dpapi_vault import AgentVault

vault = AgentVault()  # optional: AgentVault(path="...", entropy=b"my-app-v1")

# Seal a secret into vault.dpapi.json
meta = vault.set("openai_api_key", "sk-live-...", label="OpenAI", provider="openai")
# -> {"key_id": "openai_api_key", "configured": True, "hint": "****...", ...}

# Safe to return to an agent, log line, or HTTP status endpoint (never decrypts)
status = vault.list_masked()

# Check existence without reading ciphertext
if vault.has("openai_api_key"):
    # Resolve strictly inside backend memory; never serialize or log this value
    token = vault.resolve("openai_api_key")
```

## Cryptographic Guarantees

Every boundary in `dpapi_vault.py` maps directly to Win32 and Python standard library primitives:

| Guarantee | Mechanism in `dpapi_vault.py` |
| --- | --- |
| OS-managed user key binding | `CryptProtectData` and `CryptUnprotectData` in `crypt32.dll` seal secrets under the current Windows user's DPAPI master key, so copying `vault.dpapi.json` to another user account or machine yields undecryptable bytes. |
| Application entropy separation | Every seal and unseal call passes `DEFAULT_ENTROPY = b"win-dpapi-agent-vault-v1"` (customizable per `AgentVault` instance), isolating vault blobs from generic DPAPI payloads. |
| Headless focus safety | Both Win32 calls pass `CRYPTPROTECT_UI_FORBIDDEN = 0x1`, preventing interactive Windows credential prompts during background agent runs. |
| Deterministic Win32 heap cleanup | `kernel32.LocalFree` runs inside `finally` blocks for both returned buffers (`out_blob.pbData`) and optional description pointers (`desc`). |
| Atomic, fail-closed persistence | Writes serialize via a sibling `.lock` file (`msvcrt.locking`), flush and `os.fsync` a sibling `.vault-*.tmp` file via `tempfile.mkstemp`, and commit with `os.replace`. Corrupt or unreadable vault files raise `VaultError` instead of being silently overwritten. |
| Reliable Win32 error reporting | `crypt32.dll` and `kernel32.dll` load with `WinDLL(..., use_last_error=True)` and read `ctypes.get_last_error()` so failed DPAPI calls report the true Win32 error code. |
| Input validation and masking | Key IDs must match 1 to 64 lowercase characters from `[a-z0-9_.-]` (blocking path traversal such as `../bad key!`). Secrets are capped at 4,096 characters. Masked hints show only the final 4 characters (`****abcd`) at length 10 or above, and `****` otherwise. |

`exec` looks a bare program name up in the folders on `PATH` and does not add the working directory, then starts `.cmd` files such as `npx` and `npm` with every argument quoted for `cmd.exe`.

## Verification

Run the built-in `unittest` suite on Windows:

```bash
python -m unittest test_dpapi_vault.py -v
```

The 12 tests cover the encrypted round trip, corrupt vaults, 16 parallel writes, output masking, and `.cmd` launches with hostile arguments.

## Ecosystem

- **[LgcY Agent Harness Skill Pack](https://github.com/LgcY-v2/lgcy-agent-harness-pack)**: Five measured production files for Claude, Codex, and Gemini on Windows 11 (shell latency, 8x pixel-crop UI QA, token ROI, and DPAPI automation).
- **[Live Drop Portal](https://lgcy-v2.github.io/lgcy-agent-harness-pack/)**: One-click ZIP download and interactive overview of the full harness pack.
- **Built by LgcY**: [x.com/raiychuu](https://x.com/raiychuu) &middot; [lgcy.dev](https://lgcy.dev)

## License

MIT. See [LICENSE](LICENSE).
