# win-dpapi-agent-vault

Stop putting API keys in `.env` files where coding agents can read, grep, or dump them into transcripts.

`win-dpapi-agent-vault` is a single-file, zero-dependency Python stdlib vault backed by Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`). Secrets encrypt to your current Windows user profile with `CRYPTPROTECT_UI_FORBIDDEN` and atomic file writes. Agents and UI layers only ever see masked metadata (`configured: true`, `hint: "****abcd"`), while plaintext resolves strictly in-process or directly into a child process environment via `dpapi-vault exec`.

## Why

- **Zero dependencies**: pure Python 3.10+ stdlib (`ctypes` -> `crypt32.dll`).
- **Zero plaintext on disk**: `vault.dpapi.json` stores only opaque DPAPI ciphertext blobs.
- **Zero context-window leaks**: `list_masked()` and `dpapi-vault list` never touch plaintext.
- **Atomic writes**: temp file + `os.replace` prevents corrupted vault files on crash.

## Quick start

```bash
# Seal a secret interactively (never echoed to terminal or shell history)
python dpapi_vault.py set typefully_api_key --provider typefully

# Check what is configured (masked hints only, safe for agents to run)
python dpapi_vault.py list

# Run a tool with the secret injected straight into its environment
python dpapi_vault.py exec --env TYPEFULLY_API_KEY=typefully_api_key -- python my_worker.py
```

## Python API

```python
from dpapi_vault import AgentVault

vault = AgentVault()
vault.set("openai_api_key", "sk-...", provider="openai")

# Safe to return to an agent or HTTP UI:
print(vault.list_masked())

# Backend-only resolution:
token = vault.resolve("openai_api_key")
```

## Run tests

```bash
python -m unittest test_dpapi_vault.py -v
```

## License

MIT
