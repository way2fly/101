#!/usr/bin/env python3
"""Unified execution path (2026-12-21) — ONE way in, ONE queue, ONE event stream.

Replaces the three divergent paths from the bundle:
  1. direct connect.run_task()          -> bus.submit_and_run()
  2. queue.submit() + worker.work_once()-> bus.submit() + bus.work_once()
  3. legacy router.py v0.1 unsigned     -> retired, see router.py stub

Every task: signed envelope -> accept_envelope (verify/fresh/replay/routable)
-> queue.submit_strict (one idempotency scheme, loud conflict) -> worker
ingress gate -> dispatch -> complete/fail. Every state change appends to a
hash-chained event stream, so counts/presence read from one record.
"""
import hashlib
import json
import os
import pathlib
import threading
import time

import connect as c
import queue as q

EVENTS = pathlib.Path(os.environ.get("AGENT_CONNECT_EVENTS")
                      or pathlib.Path(__file__).parent / "events.jsonl")
_lock = threading.Lock()


def _last_hash():
    if not EVENTS.exists() or not EVENTS.stat().st_size:
        return ""
    last = EVENTS.read_text().strip().splitlines()[-1]
    return json.loads(last).get("hash", "")


def _event(kind, task_id, detail=""):
    with _lock:
        EVENTS.parent.mkdir(parents=True, exist_ok=True)
        rec = {"ts": time.time(), "kind": kind, "task_id": task_id,
               "detail": str(detail)[:300], "prev": _last_hash()}
        rec["hash"] = hashlib.sha256(
            json.dumps(rec, sort_keys=True).encode()).hexdigest()
        fd = os.open(EVENTS, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, (json.dumps(rec, sort_keys=True) + "\n").encode())
        finally:
            os.close(fd)
        return rec


def verify_event_chain(path=None):
    path = pathlib.Path(path or EVENTS)
    if not path.exists():
        return True
    prev = ""
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        h = rec.pop("hash", None)
        if rec.get("prev") != prev:
            return False
        if hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest() != h:
            return False
        prev = h
    return True


def submit(sender, recipient, payload, idempotency_key):
    """The only ingress. Returns (task_id, created_bool)."""
    if recipient not in c.RECIPIENTS:
        raise PermissionError(f"unknown recipient {recipient!r}")
    e = c.envelope(sender, recipient, "task", payload,
                   idempotency_key=idempotency_key)
    c.accept_envelope(dict(e))  # verify + fresh + non-replayed + routable
    tid, created = q.submit_strict(sender, recipient, payload, idempotency_key)
    _event("task.created" if created else "task.deduped", tid, recipient)
    return tid, created


def submit_envelope(e):
    """Ingress for externally-produced signed envelopes."""
    c.accept_envelope(dict(e))
    idem = e.get("idempotency_key") or e["message_id"]
    tid, created = q.submit_strict(e["sender"], e["recipient"],
                                   e["payload"], idem)
    _event("task.created" if created else "task.deduped", tid, e["recipient"])
    return tid, created


def work_once(worker="bus-worker", dispatch=None):
    """Claim one task, ingress-gate, dispatch, record. dispatch(recipient,
    payload) is injectable for tests; default routes to connect dispatchers."""
    import worker as w
    q.reap()
    t = q.claim(worker)
    if not t:
        return None
    _event("task.claimed", t["task_id"], worker)
    stop = threading.Event()

    def hb():
        while not stop.wait(20):
            q.heartbeat(t["task_id"], t["lease_epoch"])

    threading.Thread(target=hb, daemon=True).start()
    try:
        w.ingress_gate(t["recipient"], t["payload"])
        if dispatch is not None:
            out = dispatch(t["recipient"], t["payload"])
        elif t["recipient"] == "antigravity":
            out = c.dispatch_antigravity(t["payload"])
        else:
            out = c.dispatch_sentinelx(t["payload"])
        ok = q.complete(t["task_id"], t["lease_epoch"], str(out)[-2000:])
        status = "task.completed" if ok else "task.stale_lease"
    except Exception as ex:
        q.fail(t["task_id"], t["lease_epoch"], str(ex)[:400])
        status = "task.failed"
    finally:
        stop.set()
    _event(status, t["task_id"], t["recipient"])
    return t["task_id"], status


def submit_and_run(sender, recipient, payload, idempotency_key, dispatch=None):
    tid, _ = submit(sender, recipient, payload, idempotency_key)
    result = work_once(dispatch=dispatch)
    return tid, result


def counts():
    return q.counts()
