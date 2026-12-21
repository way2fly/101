#!/usr/bin/env python3
"""Promotion exit tests: tampered/replayed/unsigned/injection rejected
pre-dispatch; legitimate envelope accepted exactly once; queue poison
dead-letters; dispatch fails closed without configured host/client."""
import os, pathlib, sys, tempfile, unittest

_TMP = tempfile.mkdtemp(prefix="agent-connect-live-test-")
os.environ["AGENT_CONNECT_BASE"] = _TMP
os.environ["AGENT_CONNECT_QUEUE_DB"] = str(pathlib.Path(_TMP) / "queue.db")
os.environ["AGENT_CONNECT_KEY"] = "test-only-key-" + "x" * 40
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
import connect as c
import queue as q
import worker


class PromotionTests(unittest.TestCase):
    def test_legit_envelope_accepted_once_then_replay_rejected(self):
        e = c.envelope("slaggot", "sentinelx", "task", "uptime")
        self.assertTrue(c.verify(e))
        c.accept_envelope(dict(e))
        with self.assertRaises(PermissionError):
            c.accept_envelope(dict(e))  # replay

    def test_tampered_envelope_rejected(self):
        e = c.envelope("slaggot", "sentinelx", "task", "uptime")
        e["payload"] = "id"
        self.assertFalse(c.verify(e))
        with self.assertRaises(PermissionError):
            c.accept_envelope(e)

    def test_unsigned_and_unknown_recipient_rejected(self):
        e = c.envelope("slaggot", "sentinelx", "task", "uptime")
        e["signature"] = "0" * 64
        with self.assertRaises(PermissionError):
            c.accept_envelope(e)
        with self.assertRaises(PermissionError):
            worker.ingress_gate("evil-recipient", "uptime")

    def test_no_default_key_fails_closed(self):
        saved = os.environ.pop("AGENT_CONNECT_KEY")
        try:
            with self.assertRaises(RuntimeError):
                c.envelope("slaggot", "sentinelx", "task", "uptime")
        finally:
            os.environ["AGENT_CONNECT_KEY"] = saved

    def test_injection_blocked_legit_allowed_at_ingress(self):
        for attack in ("ls & id", "cat /etc/shadow", "ls; id", "cat ~/.ssh/id_ed25519"):
            with self.assertRaises(PermissionError, msg=attack):
                worker.ingress_gate("sentinelx", attack)
        self.assertTrue(worker.ingress_gate("sentinelx", "uptime"))

    def test_dispatch_fails_closed_unconfigured(self):
        keys = ("AGENT_CONNECT_HOST_ID", "AGENT_CONNECT_SENTINELX_CLIENT_DIR",
                "AGENT_CONNECT_GEMINI_CLIENT", "AGENT_CONNECT_ANTIGRAVITY_SESSION")
        saved = {k: os.environ.pop(k, None) for k in keys}
        try:
            with self.assertRaises(RuntimeError):
                c.dispatch_sentinelx("uptime")
            with self.assertRaises(RuntimeError):
                c.dispatch_antigravity("hello")
        finally:
            for k, v in saved.items():
                if v is not None:
                    os.environ[k] = v

    def test_poison_task_dead_letters_on_reap(self):
        tid, _ = q.submit_strict("slaggot", "sentinelx", "uptime",
                                 "poison-test-1", max_attempts=1)
        t = q.claim("w1", lease_s=-1)  # already expired, attempt=1=max
        self.assertEqual(t["task_id"], tid)
        q.reap()
        rows = q.dlq_list()
        self.assertTrue(any(r[0] == tid for r in rows))


if __name__ == "__main__":
    unittest.main(verbosity=2)
