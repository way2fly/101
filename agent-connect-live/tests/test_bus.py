#!/usr/bin/env python3
import os, pathlib, sys, tempfile, unittest, uuid

_TMP = tempfile.mkdtemp(prefix="bus-test-")
os.environ["AGENT_CONNECT_BASE"] = _TMP
os.environ["AGENT_CONNECT_QUEUE_DB"] = str(pathlib.Path(_TMP) / "queue.db")
os.environ["AGENT_CONNECT_EVENTS"] = str(pathlib.Path(_TMP) / "events.jsonl")
os.environ.setdefault("AGENT_CONNECT_KEY", "test-only-key-" + "x" * 40)
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
import bus
import connect as c
import queue as q


def key():
    return "bus-" + uuid.uuid4().hex


class BusTests(unittest.TestCase):
    def setUp(self):
        # isolate queue+events per test
        tmp = tempfile.mkdtemp(prefix="bus-case-")
        q.DB = pathlib.Path(tmp) / "queue.db"
        bus.EVENTS = pathlib.Path(tmp) / "events.jsonl"
        os.environ["AGENT_CONNECT_BASE"] = tmp
        c.BASE = pathlib.Path(tmp)
        c.NONCES = c.BASE / "nonces.json"
        c.AUDIT = c.BASE / "audit.jsonl"
        c.RESULTS = c.BASE / "results.jsonl"

    def test_submit_dedupe_and_conflict(self):
        k = key()
        tid1, created1 = bus.submit("slaggot", "sentinelx", "uptime", k)
        tid2, created2 = bus.submit("slaggot", "sentinelx", "uptime", k)
        self.assertTrue(created1); self.assertFalse(created2)
        self.assertEqual(tid1, tid2)
        with self.assertRaises(q.IdempotencyConflict):
            bus.submit("slaggot", "sentinelx", "id", k)

    def test_unknown_recipient_rejected_at_submit(self):
        with self.assertRaises(PermissionError):
            bus.submit("slaggot", "evil", "uptime", key())

    def test_tampered_external_envelope_rejected(self):
        e = c.envelope("slaggot", "sentinelx", "task", "uptime")
        e["payload"] = "id"
        with self.assertRaises(PermissionError):
            bus.submit_envelope(e)

    def test_end_to_end_counts_and_event_chain(self):
        tid, result = bus.submit_and_run(
            "slaggot", "sentinelx", "uptime", key(),
            dispatch=lambda r, p: "fake-output")
        self.assertEqual(result, (tid, "task.completed"))
        self.assertEqual(bus.counts().get("completed"), 1)
        self.assertTrue(bus.verify_event_chain())
        kinds = [__import__("json").loads(l)["kind"]
                 for l in bus.EVENTS.read_text().splitlines()]
        self.assertEqual(kinds, ["task.created", "task.claimed", "task.completed"])

    def test_injection_fails_at_worker_gate_not_dispatch(self):
        called = []
        tid, result = bus.submit_and_run(
            "slaggot", "sentinelx", "ls & id", key(),
            dispatch=lambda r, p: called.append(p) or "x")
        self.assertEqual(result[1], "task.failed")
        self.assertEqual(called, [])

    def test_legacy_router_retired(self):
        with self.assertRaises(ImportError):
            __import__("router")


if __name__ == "__main__":
    unittest.main(verbosity=2)
