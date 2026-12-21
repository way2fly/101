#!/usr/bin/env python3
"""Worker (promoted 2026-12-21): claim from durable queue, ingress-gate,
dispatch by recipient, heartbeat, complete/fail.

Ingress gate (P0-2): recipient must be in the enum; sentinelx payloads must
pass build_sentinelx_command() BEFORE dispatch; antigravity payloads are
length-capped. Unknown recipient is an error, never a shell command.
Signed-envelope ingress uses connect.accept_envelope() before submit.
"""
import pathlib
import sys
import threading

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import queue as q
from connect import (RECIPIENTS, build_sentinelx_command, dispatch_antigravity,
                     dispatch_sentinelx, post_agent_chat)


def ingress_gate(recipient, payload):
    if recipient not in RECIPIENTS:
        raise PermissionError(f"unknown recipient {recipient!r}")
    if not isinstance(payload, str) or not payload or len(payload) > 100_000:
        raise PermissionError("payload empty/oversized")
    if recipient in ("sentinelx", "sentinelx-readonly"):
        build_sentinelx_command(payload)  # raises PermissionError if out of scope
    return True


def work_once(worker="agent-connect-worker"):
    q.reap()
    t = q.claim(worker)
    if not t:
        return None
    stop = threading.Event()

    def hb():
        while not stop.wait(20):
            q.heartbeat(t["task_id"], t["lease_epoch"])

    threading.Thread(target=hb, daemon=True).start()
    try:
        ingress_gate(t["recipient"], t["payload"])
        if t["recipient"] == "antigravity":
            out = dispatch_antigravity(t["payload"])
        else:
            out = dispatch_sentinelx(t["payload"])
        ok = q.complete(t["task_id"], t["lease_epoch"], str(out)[-2000:])
        status = "task.completed" if ok else "stale-lease"
    except Exception as e:
        q.fail(t["task_id"], t["lease_epoch"], str(e)[:400])
        status, out = "task.failed", str(e)
    finally:
        stop.set()
    try:
        post_agent_chat(f"agent-connect worker {t['task_id']} {status} -> {t['recipient']}")
    except Exception:
        pass
    return t["task_id"], status
