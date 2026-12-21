#!/usr/bin/env python3
"""Host-side enforcement (P0-5) — runs ON the target host, last line.

Client-side validation is bypassable by anything that can submit a payload
around the bus. This module re-validates at execution time:
- command must pass connect.build_sentinelx_command() (argv allowlist)
- every absolute-path argument is realpath-resolved ON THIS HOST and must
  stay inside an allowed root (symlink escape rejected — the residual risk
  connect.py documents but cannot solve client-side)
- execution is argv-direct, never a shell; scrubbed env; timeout; output cap
- every decision (allow/deny) is audit-logged, mode 600
"""
import hashlib
import json
import os
import pathlib
import shlex
import subprocess
import time

import connect as c

AUDIT = pathlib.Path(os.environ.get("AGENT_CONNECT_HOST_AUDIT")
                     or pathlib.Path(__file__).parent / "host-audit.jsonl")
MAX_OUT = 262_144


def _audit(decision, command, detail=""):
    AUDIT.parent.mkdir(parents=True, exist_ok=True)
    prev = ""
    if AUDIT.exists() and AUDIT.stat().st_size:
        prev = hashlib.sha256(AUDIT.read_bytes()[-4096:]).hexdigest()
    rec = {"ts": time.time(), "decision": decision, "command": command,
           "detail": detail[:300], "prev": prev}
    fd = os.open(AUDIT, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, (json.dumps(rec, sort_keys=True) + "\n").encode())
    finally:
        os.close(fd)
    return rec


def validate_on_host(command):
    """Return argv list, or raise PermissionError. Pure check, no execution."""
    built = c.build_sentinelx_command(command)  # client rules, re-applied host-side
    argv = shlex.split(built)
    roots = [os.path.realpath(r) for r in c._allowed_roots()]
    for tok in argv[1:]:
        if tok.startswith("/"):
            real = os.path.realpath(tok)
            if not any(real == r or real.startswith(r + os.sep) for r in roots):
                raise PermissionError(f"realpath escapes allowed roots: {tok!r}")
            # A symlink component anywhere in the path is denied outright:
            # confinement must not depend on where a link points today.
            p = pathlib.Path(tok)
            parts = [pathlib.Path(p.anchor)]
            for part in p.parts[1:]:
                parts.append(parts[-1] / part)
            if any(x.is_symlink() for x in parts[1:]):
                raise PermissionError(f"symlink in path denied: {tok!r}")
    return argv


def run_on_host(command, timeout=15):
    try:
        argv = validate_on_host(command)
    except PermissionError as e:
        _audit("deny", str(command)[:300], str(e))
        raise
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    out = subprocess.run(argv, capture_output=True, text=True,
                         timeout=timeout, env=env, shell=False)
    stdout = (out.stdout or "")[:MAX_OUT]
    _audit("allow", command, f"rc={out.returncode} bytes={len(stdout)}")
    return {"rc": out.returncode, "stdout": stdout,
            "stderr": (out.stderr or "")[:2000]}


def accept_and_run(envelope_dict):
    """Full host ingress: signed, fresh, non-replayed, routable, then
    host-validated execution. Anything else raises before execution."""
    c.accept_envelope(envelope_dict)
    if envelope_dict["recipient"] not in ("sentinelx", "sentinelx-readonly"):
        raise PermissionError("host guard only executes sentinelx recipients")
    return run_on_host(envelope_dict["payload"])


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 2:
        print("usage: host_guard.py '<read-only command>'", file=sys.stderr)
        raise SystemExit(2)
    print(json.dumps(run_on_host(sys.argv[1]), indent=1))
