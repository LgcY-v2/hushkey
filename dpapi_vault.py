"""Zero-dependency Windows DPAPI secret vault for AI coding agents and MCP servers.

Secrets are encrypted to the current Windows user account via Win32 CryptProtectData
and stored as opaque base64 blobs in vault.dpapi.json. Agents and UI layers only ever
see masked metadata (configured status + last-4 hint); plaintext is resolved strictly
in-process or injected directly into a child process environment via `exec`.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import getpass
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

UTC = timezone.utc
KEY_RE_ALLOWED = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_-.")
DEFAULT_ENTROPY = b"win-dpapi-agent-vault-v1"
CRYPTPROTECT_UI_FORBIDDEN = 0x1


class VaultError(ValueError):
    """Raised on invalid key IDs or failed Win32 DPAPI calls."""


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]


def default_store_path() -> Path:
    env_path = os.environ.get("DPAPI_VAULT_PATH", "").strip()
    if env_path:
        return Path(env_path).expanduser().resolve()
    return Path.home() / ".dpapi-agent-vault" / "vault.dpapi.json"


def _now() -> str:
    return datetime.now(UTC).isoformat()


def validate_key_id(key_id: str) -> str:
    clean = str(key_id or "").strip().lower()
    if not clean or len(clean) > 64 or any(ch not in KEY_RE_ALLOWED for ch in clean):
        raise VaultError("key_id must use 1-64 lowercase letters, digits, '_', '-', or '.'")
    return clean


def dpapi_available() -> bool:
    return os.name == "nt"


def dpapi_protect(plaintext: bytes, entropy: bytes = DEFAULT_ENTROPY) -> bytes:
    if not dpapi_available():
        raise VaultError("Windows DPAPI requires a Windows host")
    if not plaintext:
        raise VaultError("secret value cannot be empty")
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        wintypes.LPCWSTR,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    in_buf = (ctypes.c_byte * len(plaintext)).from_buffer_copy(plaintext)
    in_blob = _DATA_BLOB(len(plaintext), in_buf)
    ent_buf = (ctypes.c_byte * len(entropy)).from_buffer_copy(entropy)
    ent_blob = _DATA_BLOB(len(entropy), ent_buf)
    out_blob = _DATA_BLOB()

    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "win-dpapi-agent-vault",
        ctypes.byref(ent_blob),
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise VaultError(f"CryptProtectData failed (win32 error {ctypes.GetLastError()})")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


def dpapi_unprotect(ciphertext: bytes, entropy: bytes = DEFAULT_ENTROPY) -> bytes:
    if not dpapi_available():
        raise VaultError("Windows DPAPI requires a Windows host")
    if not ciphertext:
        raise VaultError("ciphertext is empty")
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    in_buf = (ctypes.c_byte * len(ciphertext)).from_buffer_copy(ciphertext)
    in_blob = _DATA_BLOB(len(ciphertext), in_buf)
    ent_buf = (ctypes.c_byte * len(entropy)).from_buffer_copy(entropy)
    ent_blob = _DATA_BLOB(len(entropy), ent_buf)
    out_blob = _DATA_BLOB()
    desc = wintypes.LPWSTR()

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        ctypes.byref(desc),
        ctypes.byref(ent_blob),
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise VaultError(f"CryptUnprotectData failed (win32 error {ctypes.GetLastError()})")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if desc:
            kernel32.LocalFree(desc)
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


def _hint_for(value: str) -> str:
    clean = value.strip()
    return ("****" + clean[-4:]) if len(clean) >= 10 else "****"


class AgentVault:
    """DPAPI-backed encrypted key store with masked inspection and in-process resolution."""

    def __init__(self, path: Path | str | None = None, entropy: bytes = DEFAULT_ENTROPY):
        self.path = Path(path).expanduser().resolve() if path else default_store_path()
        self.entropy = entropy

    def _read(self) -> dict:
        if not self.path.is_file():
            return {"schema": 1, "backend": "windows-dpapi", "secrets": {}}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("secrets"), dict):
                return data
        except (OSError, ValueError):
            pass
        return {"schema": 1, "backend": "windows-dpapi", "secrets": {}}

    def _write(self, store: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".vault-", suffix=".tmp", dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(store, handle, indent=2, sort_keys=True)
            os.replace(tmp, self.path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def set(self, key_id: str, value: str, *, label: str = "", provider: str = "") -> dict:
        clean_id = validate_key_id(key_id)
        secret = str(value or "").strip()
        if not secret:
            raise VaultError("secret value cannot be empty")
        if len(secret) > 4096:
            raise VaultError("secret exceeds 4096 characters")
        sealed = dpapi_protect(secret.encode("utf-8"), self.entropy)
        store = self._read()
        now = _now()
        entry = {
            "blob_b64": base64.b64encode(sealed).decode("ascii"),
            "hint": _hint_for(secret),
            "label": (label or clean_id).strip()[:80],
            "provider": (provider or "custom").strip()[:40],
            "updated_at": now,
        }
        store["secrets"][clean_id] = entry
        self._write(store)
        return {
            "key_id": clean_id,
            "configured": True,
            "hint": entry["hint"],
            "label": entry["label"],
            "provider": entry["provider"],
            "updated_at": now,
        }

    def delete(self, key_id: str) -> dict:
        clean_id = validate_key_id(key_id)
        store = self._read()
        existed = clean_id in store["secrets"]
        store["secrets"].pop(clean_id, None)
        self._write(store)
        return {"key_id": clean_id, "deleted": existed, "configured": False}

    def has(self, key_id: str) -> bool:
        clean_id = validate_key_id(key_id)
        return clean_id in self._read().get("secrets", {})

    def resolve(self, key_id: str) -> str | None:
        """Decrypt strictly in-process. Never serialize or print the return value."""
        clean_id = validate_key_id(key_id)
        rec = self._read().get("secrets", {}).get(clean_id)
        if not rec or not rec.get("blob_b64"):
            return None
        raw = base64.b64decode(rec["blob_b64"].encode("ascii"))
        return dpapi_unprotect(raw, self.entropy).decode("utf-8")

    def list_masked(self) -> dict:
        """Return safe masked metadata only; plaintext is never read or returned."""
        saved = self._read().get("secrets", {})
        items = []
        for kid, rec in sorted(saved.items()):
            items.append({
                "key_id": kid,
                "configured": True,
                "hint": rec.get("hint", "****"),
                "label": rec.get("label", kid),
                "provider": rec.get("provider", "custom"),
                "updated_at": rec.get("updated_at"),
            })
        return {
            "backend": "windows-dpapi" if dpapi_available() else "unavailable",
            "path": str(self.path),
            "configured_count": len(items),
            "items": items,
        }


def _cmd_exec(vault: AgentVault, mappings: list[str], command: list[str]) -> int:
    if not command:
        raise VaultError("provide a command after '--'")
    env = os.environ.copy()
    for pair in mappings:
        if "=" not in pair:
            raise VaultError(f"invalid --env mapping '{pair}', expected ENV_VAR=key_id")
        var_name, key_id = pair.split("=", 1)
        val = vault.resolve(key_id)
        if val is None:
            raise VaultError(f"secret '{key_id}' is not configured in vault")
        env[var_name.strip()] = val
    proc = subprocess.run(command, env=env)
    return int(proc.returncode)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dpapi-vault", description="Windows DPAPI secret vault for AI agents")
    parser.add_argument("--path", default=None, help="custom vault.dpapi.json path")
    sub = parser.add_subparsers(dest="action", required=True)

    p_set = sub.add_parser("set", help="seal a secret interactively or from stdin")
    p_set.add_argument("key_id")
    p_set.add_argument("--label", default="")
    p_set.add_argument("--provider", default="")
    p_set.add_argument("--stdin", action="store_true", help="read secret from stdin")

    sub.add_parser("list", help="list configured keys with masked hints only")

    p_del = sub.add_parser("delete", help="remove a sealed secret")
    p_del.add_argument("key_id")

    p_exec = sub.add_parser("exec", help="inject sealed secrets into a child process env")
    p_exec.add_argument("--env", action="append", default=[], help="ENV_VAR=key_id mapping (repeatable)")
    p_exec.add_argument("command", nargs=argparse.REMAINDER)

    args = parser.parse_args(argv)
    vault = AgentVault(args.path)

    if args.action == "list":
        print(json.dumps(vault.list_masked(), indent=2))
        return 0
    if args.action == "set":
        val = sys.stdin.read().strip() if args.stdin else getpass.getpass(f"Secret for {args.key_id}: ")
        print(json.dumps(vault.set(args.key_id, val, label=args.label, provider=args.provider), indent=2))
        return 0
    if args.action == "delete":
        print(json.dumps(vault.delete(args.key_id), indent=2))
        return 0
    if args.action == "exec":
        cmd = list(args.command)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        return _cmd_exec(vault, args.env, cmd)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
