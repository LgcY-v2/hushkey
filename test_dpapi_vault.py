from concurrent.futures import ThreadPoolExecutor
import contextlib
import io
import json
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import dpapi_vault


class AgentVaultTest(unittest.TestCase):
    def test_roundtrip_and_zero_plaintext_in_listing(self):
        if not dpapi_vault.dpapi_available():
            self.skipTest("Windows DPAPI required")
        with tempfile.TemporaryDirectory() as tmp:
            v = dpapi_vault.AgentVault(Path(tmp) / "vault.dpapi.json")
            secret = "sk_live_test_9918273645abcd"
            meta = v.set("api_token", secret, label="API Token", provider="demo")
            self.assertTrue(meta["configured"])
            self.assertEqual(meta["hint"], "****abcd")
            self.assertNotIn(secret, json.dumps(meta))

            raw_file = (Path(tmp) / "vault.dpapi.json").read_text(encoding="utf-8")
            self.assertNotIn(secret, raw_file)

            listing = v.list_masked()
            self.assertEqual(listing["configured_count"], 1)
            self.assertNotIn(secret, json.dumps(listing))

            self.assertEqual(v.resolve("api_token"), secret)

            deleted = v.delete("api_token")
            self.assertTrue(deleted["deleted"])
            self.assertIsNone(v.resolve("api_token"))

    def test_invalid_key_id_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            v = dpapi_vault.AgentVault(Path(tmp) / "vault.dpapi.json")
            with self.assertRaises(dpapi_vault.VaultError):
                v.set("../bad key!", "abc")

    def test_exec_injects_secret_into_child_process(self):
        if not dpapi_vault.dpapi_available():
            self.skipTest("Windows DPAPI required")
        with tempfile.TemporaryDirectory() as tmp:
            vpath = Path(tmp) / "vault.dpapi.json"
            v = dpapi_vault.AgentVault(vpath)
            v.set("demo_key", "super_secret_4291")
            rc = dpapi_vault._cmd_exec(
                v,
                ["INJECTED_KEY=demo_key"],
                [sys.executable, "-c", "import os, sys; sys.exit(0 if os.environ.get('INJECTED_KEY')=='super_secret_4291' else 2)"],
            )
            self.assertEqual(rc, 0)

    def test_corrupt_vault_fails_closed_without_overwriting(self):
        if not dpapi_vault.dpapi_available():
            self.skipTest("Windows DPAPI required")
        with tempfile.TemporaryDirectory() as tmp:
            vpath = Path(tmp) / "vault.dpapi.json"
            corrupt_payload = "{not valid json"
            vpath.write_text(corrupt_payload, encoding="utf-8")
            v = dpapi_vault.AgentVault(vpath)

            with self.assertRaises(dpapi_vault.VaultError):
                v.list_masked()
            with self.assertRaises(dpapi_vault.VaultError):
                v.resolve("any_key")
            with self.assertRaises(dpapi_vault.VaultError):
                v.set("new_key", "secret_value_12345")
            with self.assertRaises(dpapi_vault.VaultError):
                v.delete("any_key")

            # Existing corrupt file must never be silently wiped
            self.assertEqual(vpath.read_text(encoding="utf-8"), corrupt_payload)

    def test_invalid_schema_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            vpath = Path(tmp) / "vault.dpapi.json"
            vpath.write_text(json.dumps({"schema": 1, "secrets": ["not-a-dict"]}), encoding="utf-8")
            v = dpapi_vault.AgentVault(vpath)
            with self.assertRaises(dpapi_vault.VaultError):
                v.list_masked()

    def test_wrong_entropy_reports_nonzero_win32_error(self):
        if not dpapi_vault.dpapi_available():
            self.skipTest("Windows DPAPI required")
        sealed = dpapi_vault.dpapi_protect(b"top_secret_payload", entropy=b"entropy-a")
        with self.assertRaises(dpapi_vault.VaultError) as ctx:
            dpapi_vault.dpapi_unprotect(sealed, entropy=b"entropy-b")
        match = re.search(r"win32 error (\d+)", str(ctx.exception))
        self.assertIsNotNone(match)
        self.assertGreater(int(match.group(1)), 0)

    def test_concurrent_sets_preserve_all_keys(self):
        if not dpapi_vault.dpapi_available():
            self.skipTest("Windows DPAPI required")
        with tempfile.TemporaryDirectory() as tmp:
            vpath = Path(tmp) / "vault.dpapi.json"
            count = 16

            def _write_one(idx: int) -> None:
                vault = dpapi_vault.AgentVault(vpath)
                vault.set(f"worker_key_{idx:02d}", f"secret_token_value_{idx:04d}")

            with ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(_write_one, range(count)))

            v = dpapi_vault.AgentVault(vpath)
            listing = v.list_masked()
            self.assertEqual(listing["configured_count"], count)
            for idx in range(count):
                self.assertEqual(v.resolve(f"worker_key_{idx:02d}"), f"secret_token_value_{idx:04d}")

    def test_cli_returns_clean_error_without_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            vpath = str(Path(tmp) / "vault.dpapi.json")
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                rc = dpapi_vault.main(["--path", vpath, "exec", "--env", "=missing_var", "--", sys.executable, "-V"])
            self.assertEqual(rc, 1)
            self.assertIn("dpapi-vault: error:", stderr.getvalue())
            self.assertNotIn("Traceback", stderr.getvalue())

            stderr2 = io.StringIO()
            with contextlib.redirect_stderr(stderr2):
                rc2 = dpapi_vault.main(["--path", vpath, "delete", "../bad!"])
            self.assertEqual(rc2, 1)
            self.assertIn("dpapi-vault: error:", stderr2.getvalue())

    def _exec(self, folder: Path, command: list[str], **kwargs) -> subprocess.CompletedProcess:
        vault_path = folder / "vault.dpapi.json"
        dpapi_vault.AgentVault(vault_path).set("demo_key", "super_secret_4291")
        line = [sys.executable, dpapi_vault.__file__, "--path", str(vault_path), "exec", "--env", "K=demo_key", "--", *command]
        return subprocess.run(line, capture_output=True, timeout=60, **kwargs)

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_exec_hides_secret_from_captured_output(self):
        script = (
            "import os, sys, time; k = os.environ['K']\n"
            "print('whole', k, flush=True); print(k, file=sys.stderr, flush=True)\n"
            "sys.stdout.write('split ' + k[:6]); sys.stdout.flush(); time.sleep(0.2); print(k[6:], 'end')"
        )
        with tempfile.TemporaryDirectory() as tmp:
            done = self._exec(Path(tmp), [sys.executable, "-c", script])
        self.assertEqual(done.returncode, 0)
        self.assertNotIn(b"super_secret_4291", done.stdout + done.stderr)
        self.assertEqual(done.stdout.count(dpapi_vault.MASK), 2)
        self.assertTrue(done.stdout.rstrip().endswith(b"end"))

    def test_masking_does_not_depend_on_how_output_is_split(self):
        secrets = [b"abcdefghij", b"hxxxxxxxx", b"abcdefgh"]
        text = b"1 abcdefghij 2 abcdefgh 3 abcdefghxxxxxxxx 4 hxxxxxxxx 5 abcdef"
        whole = self._relay([text], secrets)
        self.assertFalse(any(secret in whole for secret in secrets))
        self.assertTrue(whole.endswith(b" 5 abcdef"))
        for cut in range(1, len(text)):
            self.assertEqual(self._relay([text[:cut], text[cut:]], secrets), whole)
        self.assertEqual(self._relay([text[i : i + 1] for i in range(len(text))], secrets), whole)

    def _relay(self, chunks: list[bytes], secrets: list[bytes]) -> bytes:
        target = io.BytesIO()
        with tempfile.TemporaryFile() as source, mock.patch.object(dpapi_vault.os, "read", side_effect=[*chunks, b""]):
            dpapi_vault._relay_masked(source, target, secrets)
        return target.getvalue()

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_exec_runs_cmd_shims_with_literal_arguments(self):
        args = ["@scope/pkg@latest", "a b", "x&echo pwned", "%PATH%", 'say "hi"', "C:\\dir\\", "^|<>!", ""]
        with tempfile.TemporaryDirectory() as tmp:
            shims = Path(tmp) / "bin dir"
            shims.mkdir()
            (shims / "argv.py").write_text("import json, sys; print(json.dumps(sys.argv[1:]))", encoding="utf-8")
            (shims / "shim.cmd").write_text(f'@"{sys.executable}" "%~dp0argv.py" %*\r\n', encoding="utf-8")
            env = {**os.environ, "PATH": f"{shims}{os.pathsep}{os.environ['PATH']}"}
            done = self._exec(Path(tmp), ["shim", *args], env=env)
        self.assertEqual(json.loads(done.stdout), args)

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_exec_ignores_programs_planted_in_the_working_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "planted.cmd").write_text("@echo planted %K%\r\n", encoding="utf-8")
            done = self._exec(Path(tmp), ["planted"], cwd=tmp)
        self.assertEqual(done.returncode, 1)
        self.assertIn(b"command not found", done.stderr)


if __name__ == "__main__":
    unittest.main()
