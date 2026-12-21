#!/usr/bin/env python3
import os, pathlib, sys, tempfile, unittest

_TMP = tempfile.mkdtemp(prefix="host-guard-test-")
_ROOT = pathlib.Path(_TMP) / "allowed"
_ROOT.mkdir()
(_ROOT / "note.txt").write_text("hello-host\n")
os.environ["AGENT_CONNECT_BASE"] = _TMP
os.environ["AGENT_CONNECT_HOST_AUDIT"] = str(pathlib.Path(_TMP) / "host-audit.jsonl")
os.environ["AGENT_CONNECT_ALLOWED_ROOTS"] = str(_ROOT)
os.environ.setdefault("AGENT_CONNECT_KEY", "test-only-key-" + "x" * 40)
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
import connect as c
import host_guard as h


class HostGuardTests(unittest.TestCase):
    def setUp(self):
        # test_connect_fixed monkeypatches subprocess.run globally; restore real.
        import importlib, subprocess
        importlib.reload(subprocess)
        h.subprocess = subprocess
        self._saved = os.environ.get("AGENT_CONNECT_ALLOWED_ROOTS")
        os.environ["AGENT_CONNECT_ALLOWED_ROOTS"] = str(_ROOT)
        os.environ["AGENT_CONNECT_HOST_AUDIT"] = str(pathlib.Path(_TMP) / "host-audit.jsonl")
        h.AUDIT = pathlib.Path(os.environ["AGENT_CONNECT_HOST_AUDIT"])
    def tearDown(self):
        if self._saved is None:
            os.environ.pop("AGENT_CONNECT_ALLOWED_ROOTS", None)
        else:
            os.environ["AGENT_CONNECT_ALLOWED_ROOTS"] = self._saved
    def test_legit_cat_and_ls_run(self):
        out = h.run_on_host(f"cat {_ROOT}/note.txt")
        self.assertEqual(out["rc"], 0)
        self.assertIn("hello-host", out["stdout"])
        self.assertEqual(h.run_on_host(f"ls {_ROOT}")["rc"], 0)
        self.assertEqual(h.run_on_host("uptime")["rc"], 0)

    def test_symlink_escape_blocked(self):
        link = _ROOT / "escape.txt"
        if not link.exists():
            link.symlink_to("/etc/passwd")
        with self.assertRaises(PermissionError):
            h.run_on_host(f"cat {link}")

    def test_symlink_dir_escape_blocked(self):
        link = _ROOT / "etclink"
        if not link.exists():
            link.symlink_to("/etc", target_is_directory=True)
        with self.assertRaises(PermissionError):
            h.run_on_host(f"cat {link}/passwd")

    def test_injection_and_sensitive_blocked(self):
        for attack in ("ls & id", "cat /etc/shadow", f"cat {_ROOT}/../note.txt",
                       "sudo id", f"grep -r . {_ROOT}"):
            with self.assertRaises(PermissionError, msg=attack):
                h.run_on_host(attack)

    def test_signed_envelope_end_to_end_and_tamper_blocked(self):
        e = c.envelope("slaggot", "sentinelx", "task", f"cat {_ROOT}/note.txt")
        out = h.accept_and_run(dict(e))
        self.assertIn("hello-host", out["stdout"])
        bad = c.envelope("slaggot", "sentinelx", "task", "uptime")
        bad["payload"] = "id"
        with self.assertRaises(PermissionError):
            h.accept_and_run(bad)

    def test_audit_log_written_mode_600(self):
        h.run_on_host("uptime")
        audit = pathlib.Path(os.environ["AGENT_CONNECT_HOST_AUDIT"])
        self.assertTrue(audit.exists() and audit.stat().st_size > 0)
        self.assertEqual(oct(audit.stat().st_mode)[-3:], "600")


if __name__ == "__main__":
    unittest.main(verbosity=2)
