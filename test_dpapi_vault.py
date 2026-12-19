import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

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


if __name__ == "__main__":
    unittest.main()
