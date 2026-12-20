"""Zero-dependency Windows DPAPI secret vault for AI coding agents and MCP servers.

Secrets are encrypted to the current Windows user account via Win32 CryptProtectData
and stored as opaque base64 blobs in vault.dpapi.json. Agents and UI layers only ever
see masked metadata (configured status + last-4 hint); plaintext is resolved strictly
in-process or injected directly into a child process environment via `exec`.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import getpass
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import time
from typing import BinaryIO

UTC = timezone.utc
KEY_RE_ALLOWED = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_-.")
DEFAULT_ENTROPY = b"win-dpapi-agent-vault-v1"
CRYPTPROTECT_UI_FORBIDDEN = 0x1
LOCK_TIMEOUT_SECONDS = 5.0
MAX_SECRET_LENGTH = 4096
MIN_MASKED_LENGTH = 8
MASK = b"[hidden by dpapi-vault]"

_WIN32_DLLS: tuple[ctypes.WinDLL, ctypes.WinDLL] | None = None


class VaultError(ValueError):
    """Raised on invalid key IDs, corrupt vault stores, or failed Win32 DPAPI calls."""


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


def _win32_crypto_dlls() -> tuple[ctypes.WinDLL, ctypes.WinDLL]:
    global _WIN32_DLLS
    if _WIN32_DLLS is not None:
        return _WIN32_DLLS
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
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
    _WIN32_DLLS = (crypt32, kernel32)
    return _WIN32_DLLS


def _bytes_blob(data: bytes) -> tuple[_DATA_BLOB, ctypes.Array]:
    buf = (ctypes.c_byte * len(data)).from_buffer_copy(data)
    return _DATA_BLOB(len(data), buf), buf


def dpapi_protect(plaintext: bytes, entropy: bytes = DEFAULT_ENTROPY) -> bytes:
    if not dpapi_available():
        raise VaultError("Windows DPAPI requires a Windows host")
    if not plaintext:
        raise VaultError("secret value cannot be empty")
    crypt32, kernel32 = _win32_crypto_dlls()
    in_blob, _in_buf = _bytes_blob(plaintext)
    ent_blob, _ent_buf = _bytes_blob(entropy) if entropy else (None, None)
    out_blob = _DATA_BLOB()

    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "win-dpapi-agent-vault",
        ctypes.byref(ent_blob) if ent_blob is not None else None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise VaultError(f"CryptProtectData failed (win32 error {ctypes.get_last_error()})")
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
    crypt32, kernel32 = _win32_crypto_dlls()
    in_blob, _in_buf = _bytes_blob(ciphertext)
    ent_blob, _ent_buf = _bytes_blob(entropy) if entropy else (None, None)
    out_blob = _DATA_BLOB()
    desc = wintypes.LPWSTR()

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        ctypes.byref(desc),
        ctypes.byref(ent_blob) if ent_blob is not None else None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise VaultError(f"CryptUnprotectData failed (win32 error {ctypes.get_last_error()})")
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


def _acquire_fd_lock(fd: int) -> None:
    if os.name == "nt":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _release_fd_lock(fd: int) -> None:
    if os.name == "nt":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_UN)


@contextlib.contextmanager
def _store_lock(lock_path: Path, timeout: float = LOCK_TIMEOUT_SECONDS):
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR)
    locked = False
    try:
        deadline = time.monotonic() + timeout
        while True:
            try:
                _acquire_fd_lock(fd)
                locked = True
                break
            except OSError as exc:
                if time.monotonic() >= deadline:
                    raise VaultError(f"timed out waiting for vault lock '{lock_path}'") from exc
                time.sleep(0.01)
        yield
    finally:
        if locked:
            try:
                _release_fd_lock(fd)
            except OSError:
                pass
        os.close(fd)


class AgentVault:
    """DPAPI-backed encrypted key store with masked inspection and in-process resolution."""

    def __init__(self, path: Path | str | None = None, entropy: bytes = DEFAULT_ENTROPY):
        self.path = Path(path).expanduser().resolve() if path else default_store_path()
        self.entropy = entropy
        self._lock_path = self.path.with_name(self.path.name + ".lock")

    def _read(self) -> dict:
        if not self.path.exists():
            return {"schema": 1, "backend": "windows-dpapi", "secrets": {}}
        if not self.path.is_file():
            raise VaultError(f"vault path '{self.path}' is not a regular file")
        try:
            raw_text = self.path.read_text(encoding="utf-8")
        except OSError as exc:
            raise VaultError(f"failed to read vault '{self.path}': {exc}") from exc
        try:
            data = json.loads(raw_text)
        except ValueError as exc:
            raise VaultError(f"vault file '{self.path}' contains invalid JSON: {exc}") from exc
        if not isinstance(data, dict) or not isinstance(data.get("secrets"), dict):
            raise VaultError(f"vault file '{self.path}' has an invalid schema")
        return data

    def _write(self, store: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".vault-", suffix=".tmp", dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(store, handle, indent=2, sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.path)
        except BaseException:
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
        if len(secret) > MAX_SECRET_LENGTH:
            raise VaultError(f"secret exceeds {MAX_SECRET_LENGTH} characters")
        sealed = dpapi_protect(secret.encode("utf-8"), self.entropy)
        now = _now()
        entry = {
            "blob_b64": base64.b64encode(sealed).decode("ascii"),
            "hint": _hint_for(secret),
            "label": (label or clean_id).strip()[:80],
            "provider": (provider or "custom").strip()[:40],
            "updated_at": now,
        }
        with _store_lock(self._lock_path):
            store = self._read()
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
        with _store_lock(self._lock_path):
            store = self._read()
            existed = clean_id in store["secrets"]
            if existed:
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
        try:
            raw = base64.b64decode(rec["blob_b64"].encode("ascii"), validate=True)
        except ValueError as exc:
            raise VaultError(f"secret '{clean_id}' has corrupted base64 payload") from exc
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


def _find_program(name: str, env: dict[str, str]) -> str:
    """Resolve a command the way a shell does, so `npx` finds `npx.cmd`.

    A bare name is looked up on PATH only. Searching the working directory too
    would let a cloned repository plant its own `npx.cmd` and receive the secret.
    """
    if os.name != "nt":
        return name
    extensions = [ext for ext in env.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(os.pathsep) if ext]
    has_extension = name.lower().endswith(tuple(ext.lower() for ext in extensions))
    candidates = [name] if has_extension else [name + ext for ext in extensions]
    if os.path.dirname(name):
        folders = [""]
    else:
        folders = [folder for folder in env.get("PATH", "").split(os.pathsep) if os.path.isabs(folder)]
    for folder in folders:
        for candidate in candidates:
            path = os.path.abspath(os.path.join(folder, candidate))
            if os.path.isfile(path):
                return path
    raise VaultError(f"command not found: '{name}'")


def _quote_batch_arg(arg: str) -> str:
    """Quote one argument for a .cmd or .bat file so cmd.exe cannot run any part of it."""
    if any(ch in arg for ch in "\r\n\0"):
        raise VaultError("arguments for a .cmd or .bat command cannot contain line breaks")
    quoted = []
    backslashes = 0
    for ch in arg:
        if ch == '"':
            quoted.append("\\" * backslashes + '"')
        elif ch == "%":
            # %cd:~,% expands to nothing, which keeps cmd.exe from expanding %NAME%.
            quoted.append("%%cd:~,")
        quoted.append(ch)
        backslashes = backslashes + 1 if ch == "\\" else 0
    return '"' + "".join(quoted) + "\\" * backslashes + '"'


def _launch_line(command: list[str], env: dict[str, str]) -> list[str] | str:
    program = _find_program(command[0], env)
    if os.name != "nt" or not program.lower().endswith((".cmd", ".bat")):
        return [program, *command[1:]]
    cmd_exe = os.path.join(os.environ["SystemRoot"], "System32", "cmd.exe")
    line = " ".join(_quote_batch_arg(part) for part in [program, *command[1:]])
    return f'"{cmd_exe}" /d /e:ON /v:OFF /c "{line}"'


def _relay_masked(source: BinaryIO, target: BinaryIO, secrets: list[bytes]) -> None:
    """Copy a stream as it arrives, replacing each secret even when it spans two reads."""
    pattern = re.compile(b"|".join(re.escape(secret) for secret in secrets))
    pending = b""
    # A reader that closed early raises OSError, EINVAL on Windows. Closing the source then tells
    # the child, as a direct pipe would.
    with source, contextlib.suppress(OSError):
        while chunk := os.read(source.fileno(), 65536):
            pending += chunk
            partial = (size for secret in secrets for size in range(1, len(secret)) if pending.endswith(secret[:size]))
            ready = len(pending) - max(partial, default=0)
            for match in pattern.finditer(pending):
                if match.end() > ready:
                    ready = min(ready, match.start())
                    break
            target.write(pattern.sub(MASK, pending[:ready]))
            target.flush()
            pending = pending[ready:]
        target.write(pattern.sub(MASK, pending))
        target.flush()


def _run_masked(launch: list[str] | str, env: dict[str, str], secrets: list[bytes]) -> int:
    """Run the child. Output that something captures is masked, and a person's own terminal stays untouched."""
    captured = {
        name: stream.buffer
        for name, stream in (("stdout", sys.stdout), ("stderr", sys.stderr))
        if secrets and hasattr(stream, "buffer") and not stream.isatty()
    }
    proc = subprocess.Popen(launch, env=env, **{name: subprocess.PIPE for name in captured})
    relays = [
        threading.Thread(target=_relay_masked, args=(getattr(proc, name), target, secrets))
        for name, target in captured.items()
    ]
    for relay in relays:
        relay.start()
    for relay in relays:
        relay.join()
    return proc.wait()


def _cmd_exec(vault: AgentVault, mappings: list[str], command: list[str]) -> int:
    if not command:
        raise VaultError("provide a command after '--'")
    env = os.environ.copy()
    launch = _launch_line(command, env)
    secrets = []
    for pair in mappings:
        if "=" not in pair:
            raise VaultError(f"invalid --env mapping '{pair}', expected ENV_VAR=key_id")
        var_name, key_id = pair.split("=", 1)
        clean_var = var_name.strip()
        if not clean_var:
            raise VaultError(f"invalid --env mapping '{pair}', environment variable name cannot be empty")
        val = vault.resolve(key_id)
        if val is None:
            raise VaultError(f"secret '{key_id}' is not configured in vault")
        env[clean_var] = val
        if len(val) >= MIN_MASKED_LENGTH:
            secrets.append(val.encode("utf-8"))
    try:
        return _run_masked(launch, env, sorted(secrets, key=len, reverse=True))
    except FileNotFoundError as exc:
        raise VaultError(f"command not found: '{command[0]}'") from exc


def _build_parser() -> argparse.ArgumentParser:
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
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    vault = AgentVault(args.path)
    try:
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
    except VaultError as exc:
        print(f"dpapi-vault: error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("dpapi-vault: aborted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
