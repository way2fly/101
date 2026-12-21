#!/usr/bin/env python3
"""Agent-connect core v0.3 PROMOTED 2026-12-21 (was sprint-1402/connect_fixed.py): envelope lifecycle, lease, retry, audit,
scoped SentinelX, presence posting.

Security fixes vs connect.py (see FIXES.md; SECURITY-AUDIT.md F1-F12,
ADVERSARIAL-QA.md Q1-Q10). Headlines:

* No raw shell: SentinelX commands are parsed to argv, validated per
  command (explicit flag allowlists, file args confined to allowlisted
  roots), then re-quoted with shlex.join. `&`, globs, $HOME, quote-
  concatenation, dangerous flags and arbitrary file reads are rejected
  by construction, not by substring blocklist.
* Fail-closed auth: there is NO default HMAC key. Signing/verifying
  requires AGENT_CONNECT_KEY[_KID] (>=32 chars) or an explicit key.
  `kid` must be a known k<N> with a configured key.
* verify() schema-validates types and never raises; transition()
  verifies before re-signing (no laundering), enforces lease
  owner/epoch/expiry and max_attempts -> dead_lettered.
* check_replay() verifies first (no nonce-burn), dedupes on
  (sender, message_id) and (sender, nonce), rejects future timestamps,
  and updates the store under flock via atomic replace. Corrupt store
  fails closed.
* post_agent_chat/set_presence shlex-quote every interpolated value and
  enum-validate who/agent; run_task posts task_id+status only, never
  result bodies (second-order injection / secret leak).
* Per-call mkstemp(0o600) args file instead of predictable
  /tmp/sx-args.json; output size cap; recipient enum (unknown recipient
  is an error, never a shell command); hash-chained, flocked audit.

Residual risk (documented, not solved here): lexical path confinement
does not stop symlinks on host q pointing outside the allowed roots --
enforce realpath host-side or drop file-read commands. See FIXES.md.
"""
import fcntl
import hashlib
import hmac
import json
import math
import os
import pathlib
import posixpath
import re
import shlex
import subprocess
import tempfile
import time
import uuid

BASE = pathlib.Path(os.environ.get("AGENT_CONNECT_BASE") or pathlib.Path(__file__).parent)
AUDIT = BASE / "audit.jsonl"
RESULTS = BASE / "results.jsonl"
NONCES = BASE / "nonces.json"

HOST_ID = os.environ.get("AGENT_CONNECT_HOST_ID")  # no default: fail closed
ANTIGRAVITY_SESSION = os.environ.get("AGENT_CONNECT_ANTIGRAVITY_SESSION")
RECIPIENTS = {"antigravity", "sentinelx", "sentinelx-readonly"}
WHO = {"slaggot", "antigravity", "chatgpt"}
PRESENCE_FILES = {
    "antigravity": "/tmp/antigravity-status.txt",
    "chatgpt": "/tmp/chatgpt-status.txt",
    "slaggot": "/tmp/muse-status.txt",
}
STATUSES = {
    "task.created", "task.claimed", "task.running", "task.blocked",
    "task.failed", "task.completed", "task.cancelled", "task.dead_lettered",
}
TERMINAL = {"task.completed", "task.cancelled", "task.dead_lettered"}
ALLOWED_TRANSITIONS = {
    "task.created": {"task.claimed", "task.blocked", "task.failed", "task.cancelled"},
    "task.claimed": {"task.running", "task.failed", "task.blocked"},
    "task.running": {"task.completed", "task.failed", "task.blocked"},
    "task.blocked": {"task.claimed", "task.failed", "task.cancelled"},
    "task.failed": {"task.claimed", "task.dead_lettered"},
    "task.completed": set(), "task.cancelled": set(), "task.dead_lettered": set(),
}
_KID_RE = re.compile(r"^k[0-9]{1,3}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_CLIENT_IDEM_RE = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")


# ---------------------------------------------------------------- keys / auth
def _resolve_key(kid, explicit=None):
    """Return key bytes or None. Fail closed: no default, >=32 chars,
    kid must be k<N> and (without an explicit key) have a configured
    AGENT_CONNECT_KEY_<KID> -- or AGENT_CONNECT_KEY for k1."""
    if not isinstance(kid, str) or not _KID_RE.match(kid):
        return None
    if explicit is not None:
        raw = explicit
    else:
        raw = os.environ.get(f"AGENT_CONNECT_KEY_{kid.upper()}")
        if raw is None and kid == "k1":
            raw = os.environ.get("AGENT_CONNECT_KEY")
        if raw is None:
            return None
    if isinstance(raw, bytes):
        return raw if len(raw) >= 32 else None
    if isinstance(raw, str) and len(raw) >= 32:
        return raw.encode()
    return None


def _require_key(kid, explicit=None):
    key = _resolve_key(kid, explicit)
    if key is None:
        raise RuntimeError(
            f"no usable HMAC key for kid={kid!r}: set AGENT_CONNECT_KEY_{str(kid).upper()} "
            "(>=32 chars; AGENT_CONNECT_KEY accepted for k1) -- refusing to sign")
    return key


def _canonical(obj):
    # Kept byte-compatible with connect.py so in-flight envelopes verify.
    return json.dumps(obj, sort_keys=True).encode()


def _hash(e):
    return hashlib.sha256(
        _canonical({k: v for k, v in e.items() if k not in ("hash", "signature")})
    ).hexdigest()


def _derived_idem(e):
    return hashlib.sha256(_canonical(
        [e["sender"], e["recipient"], e["type"], e.get("parent_task_id"),
         e["payload"], e["message_id"]])).hexdigest()


def _legacy_idem(e):
    return hashlib.sha256(_canonical(
        [e["sender"], e["recipient"], e["payload"]])).hexdigest()[:16]


def envelope(sender, recipient, typ, payload, parent=None,
             idempotency_key=None, kid="k1", max_attempts=3):
    for name, val in (("sender", sender), ("recipient", recipient),
                      ("type", typ), ("payload", payload)):
        if not isinstance(val, str) or not val or len(val) > 100_000:
            raise ValueError(f"{name} must be a non-empty string")
    if parent is not None and not isinstance(parent, str):
        raise ValueError("parent must be a string or None")
    if not isinstance(max_attempts, int) or isinstance(max_attempts, bool) \
            or not 1 <= max_attempts <= 10:
        raise ValueError("max_attempts must be an int in 1..10")
    e = {"protocol": "agent-connect/0.2", "message_id": uuid.uuid4().hex,
         "task_id": uuid.uuid4().hex[:12], "parent_task_id": parent,
         "timestamp": time.time(), "sender": sender, "recipient": recipient,
         "type": typ, "payload": payload, "status": "task.created",
         "attempt": 0, "max_attempts": max_attempts, "lease_expires": None,
         "lease_epoch": 0, "lease_owner": None, "nonce": uuid.uuid4().hex,
         "kid": kid, "blocked_reason": None, "error": None}
    if idempotency_key is None:
        # Distinct by default: identical payloads are distinct tasks
        # unless the client supplies a key (Q8). Full 256-bit, scoped
        # by sender/recipient/type/parent/message_id.
        e["idempotency_key"] = _derived_idem(e)
        e["idempotency_source"] = "derived"
    else:
        if not isinstance(idempotency_key, str) or not _CLIENT_IDEM_RE.match(idempotency_key):
            raise ValueError("idempotency_key must match [A-Za-z0-9._:-]{8,128}")
        e["idempotency_key"] = hashlib.sha256(
            _canonical(["client", sender, idempotency_key])).hexdigest()
        e["idempotency_source"] = "client"
    e["hash"] = _hash(e)
    return sign(e)


def sign(e, key=None):
    if not isinstance(e, dict):
        raise TypeError("envelope must be a dict")
    raw = _require_key(e.get("kid", "k1"), key)
    e["signature"] = hmac.new(
        raw, _canonical({k: v for k, v in e.items() if k != "signature"}),
        hashlib.sha256).hexdigest()
    return e


_FIELDS = {
    "protocol", "message_id", "task_id", "parent_task_id", "timestamp",
    "sender", "recipient", "type", "payload", "status", "attempt",
    "max_attempts", "lease_expires", "lease_epoch", "lease_owner", "nonce",
    "kid", "blocked_reason", "error", "idempotency_key",
    "idempotency_source", "result", "hash", "signature",
}
_REQUIRED = _FIELDS - {"result", "lease_owner", "idempotency_source"}


def _schema_ok(e):
    if not isinstance(e, dict) or not _REQUIRED.issubset(e) or not set(e).issubset(_FIELDS):
        return False
    if e["protocol"] != "agent-connect/0.2" or e["status"] not in STATUSES:
        return False
    for f in ("message_id", "task_id", "sender", "recipient", "type", "nonce"):
        if not isinstance(e[f], str) or not e[f] or len(e[f]) > 256:
            return False
    if not isinstance(e["payload"], str) or len(e["payload"]) > 100_000:
        return False
    if e["parent_task_id"] is not None and not isinstance(e["parent_task_id"], str):
        return False
    ts = e["timestamp"]
    if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not math.isfinite(ts):
        return False
    for f in ("attempt", "max_attempts", "lease_epoch"):
        if isinstance(e[f], bool) or not isinstance(e[f], int) or e[f] < 0:
            return False
    if e["max_attempts"] < 1:
        return False
    le = e["lease_expires"]
    if le is not None and (isinstance(le, bool)
                           or not isinstance(le, (int, float)) or not math.isfinite(le)):
        return False
    for f in ("blocked_reason", "error", "result", "lease_owner"):
        if e.get(f) is not None and not isinstance(e.get(f), str):
            return False
    if e.get("idempotency_source") not in (None, "derived", "client"):
        return False
    ik = e["idempotency_key"]
    if not isinstance(ik, str) or len(ik) not in (16, 64) \
            or not re.fullmatch(r"[0-9a-f]+", ik):
        return False
    return bool(_HEX64_RE.match(e["hash"]) if isinstance(e["hash"], str) else False) \
        and bool(_HEX64_RE.match(e["signature"]) if isinstance(e["signature"], str) else False) \
        and isinstance(e["kid"], str) and bool(_KID_RE.match(e["kid"]))


def verify(e, key=None):
    """True iff schema, hash, kid and HMAC all check out. Never raises
    on malformed input (Q10); unknown kid / missing or short key -> False."""
    try:
        if not _schema_ok(e):
            return False
        raw = _resolve_key(e["kid"], key)
        if raw is None:
            return False
        if not hmac.compare_digest(e["hash"], _hash(e)):
            return False
        exp = hmac.new(raw, _canonical(
            {k: v for k, v in e.items() if k != "signature"}),
            hashlib.sha256).hexdigest()
        return hmac.compare_digest(e["signature"], exp)
    except Exception:
        return False


def verify_any(e, keys):
    return any(verify(e, k) for k in keys)


# ---------------------------------------------------------------- audit / io
def _append_jsonl(path, obj):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        os.write(fd, (json.dumps(obj, sort_keys=True) + "\n").encode())
        os.fsync(fd)
    finally:
        os.close(fd)


def audit(e, event=None):
    """Hash-chained, flocked audit entry. Records actor routing and a
    payload hash -- never the payload/result body (F9)."""
    AUDIT.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(AUDIT, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        prev = "0" * 64
        size = os.fstat(fd).st_size
        if size:
            os.lseek(fd, max(0, size - 65536), os.SEEK_SET)
            tail = os.read(fd, 65536).decode(errors="replace").strip().splitlines()
            if tail:
                try:
                    last = json.loads(tail[-1])
                    prev = last.get("entry_hash") or last.get("hash") or prev
                except Exception:
                    prev = hashlib.sha256(tail[-1].encode()).hexdigest()
        payload = e.get("payload") if isinstance(e, dict) else None
        entry = {
            "ts": time.time(), "event": event,
            "task_id": e.get("task_id"), "status": e.get("status"),
            "sender": e.get("sender"), "recipient": e.get("recipient"),
            "lease_epoch": e.get("lease_epoch"), "lease_owner": e.get("lease_owner"),
            "payload_hash": hashlib.sha256(payload.encode()).hexdigest()
            if isinstance(payload, str) else None,
            "hash": e.get("hash"), "prev_hash": prev,
        }
        entry["entry_hash"] = hashlib.sha256(_canonical(entry)).hexdigest()
        os.write(fd, (json.dumps(entry, sort_keys=True) + "\n").encode())
        os.fsync(fd)
        return entry
    finally:
        os.close(fd)


# ---------------------------------------------------------------- lifecycle
def transition(e, status, actor=None, expect_epoch=None, key=None, updates=None):
    """Verify-then-transition. Refuses to re-sign an envelope that does
    not verify (Q2 laundering), enforces lease owner/epoch/expiry (Q6)
    and max_attempts -> task.dead_lettered (Q7). Callers that hold a
    lease should pass actor= and expect_epoch= for fencing; run_task does.
    Result/error must be passed via updates= (applied after verification,
    before re-signing) -- mutating e first invalidates its signature."""
    if updates is not None:
        if not isinstance(updates, dict) or not set(updates).issubset(
                {"result", "error", "blocked_reason"}) \
                or any(v is not None and not isinstance(v, str) for v in updates.values()):
            raise ValueError("updates may only set result/error/blocked_reason strings")
    if not verify(e, key):
        raise PermissionError("envelope verification failed; refusing to re-sign")
    if expect_epoch is not None and expect_epoch != e["lease_epoch"]:
        raise PermissionError(
            f"stale lease epoch {expect_epoch} != current {e['lease_epoch']}")
    if status not in ALLOWED_TRANSITIONS.get(e["status"], set()):
        raise ValueError(f"illegal {e['status']}->{status}")
    src = e.get("idempotency_source")
    if src == "derived" and e["idempotency_key"] != _derived_idem(e):
        raise PermissionError("idempotency_key does not match envelope contents")
    if src is None and len(e["idempotency_key"]) == 16 \
            and e["idempotency_key"] != _legacy_idem(e):
        raise PermissionError("legacy idempotency_key does not match envelope contents")
    now = time.time()
    if status == "task.claimed":
        if e["attempt"] >= e["max_attempts"]:
            e["status"] = "task.dead_lettered"
            e["lease_expires"] = None
            e["lease_owner"] = None
            e["hash"] = _hash(e)
            sign(e, key)
            audit(e, event="max_attempts_exceeded")
            return e
        e["lease_expires"] = now + 300
        e["attempt"] += 1
        e["lease_epoch"] += 1
        if actor is not None:
            e["lease_owner"] = actor
    else:
        owner = e.get("lease_owner")
        if actor is not None and owner is not None and actor != owner:
            raise PermissionError(f"lease held by {owner!r}, not {actor!r}")
        if e["status"] in ("task.claimed", "task.running") \
                and e["lease_expires"] is not None and now > e["lease_expires"] \
                and status in ("task.running", "task.completed", "task.blocked"):
            raise PermissionError("lease expired; re-claim before progressing")
        if status in TERMINAL:
            e["lease_expires"] = None
            e["lease_owner"] = None
    if updates:
        e.update(updates)
    e["status"] = status
    e["hash"] = _hash(e)
    sign(e, key)
    audit(e)
    return e


def heartbeat(e, actor=None, expect_epoch=None, key=None, extend=300):
    if not verify(e, key):
        raise PermissionError("envelope verification failed")
    if e["status"] not in ("task.claimed", "task.running"):
        raise ValueError(f"cannot heartbeat {e['status']}")
    if expect_epoch is not None and expect_epoch != e["lease_epoch"]:
        raise PermissionError("stale lease epoch")
    owner = e.get("lease_owner")
    if actor is not None and owner is not None and actor != owner:
        raise PermissionError(f"lease held by {owner!r}, not {actor!r}")
    if e["lease_expires"] is not None and time.time() > e["lease_expires"]:
        raise PermissionError("lease already expired; re-claim")
    e["lease_expires"] = time.time() + extend
    e["hash"] = _hash(e)
    sign(e, key)
    audit(e, event="heartbeat")
    return e


def check_replay(e, window=300, key=None):
    """Verify first, then record (Q5: unsigned garbage cannot burn a
    nonce). Dedupes (sender, message_id) and (sender, nonce); rejects
    >window old or >60s future; flock + atomic replace; corrupt store
    fails closed. Returns False -- never raises -- on malformed input."""
    try:
        if not verify(e, key):
            return False
        now = time.time()
        ts = float(e["timestamp"])
        if now - ts > window or ts - now > 60:
            return False
        keys = [f"mid:{e['sender']}:{e['message_id']}",
                f"nonce:{e['sender']}:{e['nonce']}"]
        NONCES.parent.mkdir(parents=True, exist_ok=True)
        lock_fd = os.open(str(NONCES) + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            try:
                seen = json.loads(NONCES.read_text()) if NONCES.exists() else {}
            except Exception:
                return False  # corrupt store: fail closed, do not crash-loop
            if not isinstance(seen, dict):
                return False
            seen = {k: v for k, v in seen.items()
                    if isinstance(v, (int, float)) and now - v < window + 60}
            # Legacy bare-nonce entries still block that nonce.
            if e["nonce"] in seen or any(k in seen for k in keys):
                return False
            for k in keys:
                seen[k] = now
            fd, tmp = tempfile.mkstemp(dir=str(NONCES.parent),
                                       prefix=".nonces-", suffix=".tmp")
            try:
                os.fchmod(fd, 0o600)
                os.write(fd, json.dumps(seen).encode())
                os.fsync(fd)
                os.close(fd)
                fd = None
                os.replace(tmp, NONCES)
            finally:
                if fd is not None:
                    os.close(fd)
                if os.path.exists(tmp):
                    os.unlink(tmp)
            return True
        finally:
            os.close(lock_fd)
    except Exception:
        return False


def accept_envelope(e, key=None, window=300):
    """Ingress gate for queue/file sources (F5): verified, fresh,
    non-replayed, routable -- or PermissionError. Call before dispatch."""
    if not isinstance(e, dict) or e.get("recipient") not in RECIPIENTS:
        raise PermissionError(f"unknown recipient {e.get('recipient') if isinstance(e, dict) else e!r}")
    if not check_replay(e, window=window, key=key):
        raise PermissionError("envelope failed verification / replay check")
    return e


# ---------------------------------------------------------------- dispatch
def dispatch_antigravity(task, timeout=280):
    client = os.environ.get("AGENT_CONNECT_GEMINI_CLIENT")
    if not client or not pathlib.Path(client).is_file():
        raise RuntimeError("AGENT_CONNECT_GEMINI_CLIENT unset/missing; refusing dispatch")
    if not os.environ.get("AGENT_CONNECT_ANTIGRAVITY_SESSION"):
        raise RuntimeError("AGENT_CONNECT_ANTIGRAVITY_SESSION unset; refusing dispatch")
    out = subprocess.run(
        ["python3", client, "antigravity", task, os.environ["AGENT_CONNECT_ANTIGRAVITY_SESSION"]],
        capture_output=True, text=True, timeout=timeout)
    return (out.stdout or "")[-3000:] or (out.stderr or "")[-1000:]


# --- Scoped SentinelX: argv validation, never raw shell (F1/F2/F7, Q1) ---
_NO_ARG = {"id", "whoami", "pwd", "uptime", "date"}  # date: no args kills `date -s`
_ONE_FLAG = {"free": {"-h", "-m"}, "df": {"-h"}}
_FILE_CMDS = {"cat", "wc", "stat"}
_LS_FLAGS = {"-l", "-la", "-al", "-lh", "-1", "-h"}
_UNIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$")
_META = set(";|&$`><\n\r(){}*?~\\")
_SENSITIVE_PARTS = ("key", "token", "secret", "password", "passwd",
                    "credential", "shadow", "identity.json")
_FORBIDDEN_ROOTS = ("/", "/etc", "/home", "/root", "/proc", "/sys", "/dev", "/usr", "/var")


def _allowed_roots():
    raw = os.environ.get("AGENT_CONNECT_ALLOWED_ROOTS")
    if raw is None:
        return ("/srv/muse-lab", "/tmp/agent-connect")
    roots = []
    for part in raw.split(":"):
        part = part.strip()
        if not part:
            continue
        norm = posixpath.normpath(part)
        if not part.startswith("/") or norm in _FORBIDDEN_ROOTS \
                or any(norm == r or norm.startswith(r + "/")
                       for r in _FORBIDDEN_ROOTS[1:]):
            raise PermissionError(f"refusing unsafe allowed-root {part!r}")
        roots.append(norm)
    if not roots:
        raise PermissionError("AGENT_CONNECT_ALLOWED_ROOTS set but empty; failing closed")
    return tuple(roots)


def _confined(p):
    """Lexically confine a file argument to an allowed root. Rejects
    relative paths, .., //, /./, dot-components (.ssh/.env/...), globs,
    expansions and sensitive names. Does NOT resolve symlinks on q --
    see module docstring."""
    if not isinstance(p, str) or not p.startswith("/") or len(p) > 512 \
            or any(ch in _META or ch in "'\"#" for ch in p):
        raise PermissionError(f"path outside scope: {p!r}")
    norm = posixpath.normpath(p)
    if p not in (norm, norm + "/"):
        raise PermissionError(f"non-normalized path: {p!r}")
    parts = [c for c in norm.split("/") if c]
    if any(c.startswith(".") for c in parts):
        raise PermissionError(f"hidden/sensitive path component: {p!r}")
    base = parts[-1].lower() if parts else ""
    if any(s in base for s in _SENSITIVE_PARTS):
        raise PermissionError(f"sensitive filename: {p!r}")
    if not any(norm == r or norm.startswith(r + "/") for r in _allowed_roots()):
        raise PermissionError(f"path outside allowed roots: {p!r}")
    return norm


def build_sentinelx_command(command):
    """Validate a read-only command string and return the re-quoted
    shell string to transport. Raises PermissionError on anything
    outside scope. Pure/local -- safe for CLI pre-checks."""
    if not isinstance(command, str) or not command.strip() or len(command) > 2000 \
            or "\x00" in command:
        raise PermissionError("empty/oversized command")
    try:
        argv = shlex.split(command)
    except ValueError as ex:
        raise PermissionError(f"unparseable command: {ex}") from ex
    if not argv or any(any(ch in _META for ch in tok) for tok in argv):
        raise PermissionError("shell metacharacters not allowed")
    cmd, args = argv[0], argv[1:]
    if cmd in _NO_ARG and not args:
        pass
    elif cmd in _ONE_FLAG and len(args) <= 1 and all(a in _ONE_FLAG[cmd] for a in args):
        pass
    elif cmd == "df" and len(args) == 2 and args[0] == "-h":
        argv = [cmd, "-h", _confined(args[1])]
    elif cmd == "ls":
        rest = args[1:] if args and args[0] in _LS_FLAGS else args
        if len(rest) > 1 or (args and args[0].startswith("-") and args[0] not in _LS_FLAGS):
            raise PermissionError(f"command not in read-only scope: {command!r}")
        argv = [cmd] + args[:len(args) - len(rest)] + ([_confined(rest[0])] if rest else [])
    elif cmd in _FILE_CMDS and len(args) == 1:
        argv = [cmd, _confined(args[0])]
    elif cmd in ("head", "tail"):
        if len(args) == 1:
            argv = [cmd, _confined(args[0])]
        elif len(args) == 3 and args[0] == "-n" and args[1].isdigit() \
                and 1 <= int(args[1]) <= 500:
            argv = [cmd, "-n", args[1], _confined(args[2])]
        else:
            raise PermissionError(f"command not in read-only scope: {command!r}")
    elif cmd == "grep" and len(args) == 2 and not args[0].startswith("-") \
            and len(args[0]) <= 200:
        argv = [cmd, args[0], _confined(args[1])]
    elif cmd == "systemctl" and len(args) == 2 and args[0] == "is-active" \
            and _UNIT_RE.match(args[1]):
        pass
    else:
        raise PermissionError(f"command not in read-only scope: {command!r}")
    return shlex.join(argv)


def _sentinelx_exec(command, timeout=15):
    """Send one already-built command via the connector client.
    Per-call mkstemp(0o600) args file (F8), size-capped, typed errors."""
    if not os.environ.get("AGENT_CONNECT_HOST_ID"):
        raise RuntimeError("AGENT_CONNECT_HOST_ID unset; refusing dispatch")
    client_dir = os.environ.get("AGENT_CONNECT_SENTINELX_CLIENT_DIR")
    if not client_dir or not (pathlib.Path(client_dir) / "bin/client.py").is_file():
        raise RuntimeError("AGENT_CONNECT_SENTINELX_CLIENT_DIR unset/missing; refusing dispatch")
    fd, path = tempfile.mkstemp(prefix="sx-args-", suffix=".json", dir="/tmp")
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, json.dumps({"host_id": os.environ["AGENT_CONNECT_HOST_ID"], "command": command}).encode())
        os.close(fd)
        fd = None
        out = subprocess.run(
            ["python3", "bin/client.py", "call-tool", "--name", "sentinel_exec",
             "--arguments-file", path],
            cwd=client_dir,
            capture_output=True, text=True, timeout=timeout)
    finally:
        if fd is not None:
            os.close(fd)
        if os.path.exists(path):
            os.unlink(path)
    stdout = out.stdout or ""
    if len(stdout) > 262_144:
        raise RuntimeError("sentinelx response exceeds 256KiB cap")
    try:
        parsed = json.loads(stdout)
        return parsed["structuredContent"]
    except Exception as ex:
        detail = ((out.stderr or "") or stdout)[:500]
        raise RuntimeError(
            f"sentinelx client failed rc={out.returncode}: {detail}") from ex


def dispatch_sentinelx(command):
    return _sentinelx_exec(build_sentinelx_command(command))


def post_agent_chat(text, who="slaggot"):
    if who not in WHO:
        raise PermissionError(f"unknown chat identity {who!r}")
    if not isinstance(text, str) or len(text) > 4000 or "\x00" in text:
        raise ValueError("text must be a string <=4000 chars, no NUL")
    cmd = shlex.join(["python3", "/srv/muse-lab/agent-chat/chat.py", "send", who, text])
    return _sentinelx_exec(cmd)


def set_presence(agent, status):
    if agent not in PRESENCE_FILES:
        raise PermissionError(f"unknown agent {agent!r}")
    if not isinstance(status, str) or len(status) > 200 or any(c in status for c in "\x00\n\r"):
        raise ValueError("status must be a single line <=200 chars")
    cmd = shlex.join(["printf", r"%s\n", status]) + " > " + shlex.quote(PRESENCE_FILES[agent])
    return _sentinelx_exec(cmd)


def run_task(sender, recipient, task, post=True, idempotency_key=None):
    if recipient not in RECIPIENTS:
        raise PermissionError(
            f"unknown recipient {recipient!r}; expected one of {sorted(RECIPIENTS)}")
    e = envelope(sender, recipient, "task", task, idempotency_key=idempotency_key)
    transition(e, "task.claimed", actor=recipient)
    epoch = e["lease_epoch"]
    transition(e, "task.running", actor=recipient, expect_epoch=epoch)
    try:
        out = dispatch_antigravity(task) if recipient == "antigravity" \
            else dispatch_sentinelx(task)
        if isinstance(out, str) and ("RemoteDisconnected" in out or out.startswith("HTTP ")):
            raise RuntimeError(out[-400:])
        transition(e, "task.completed", actor=recipient, expect_epoch=epoch,
                   updates={"result": str(out)[-2000:]})
    except Exception as ex:
        transition(e, "task.failed", actor=recipient, expect_epoch=epoch,
                   updates={"error": str(ex)[:500]})
    _append_jsonl(RESULTS, e)
    if post:
        # task_id + status only: result bodies never enter a shell
        # string or the chat log (F3 second-order, F9 leak).
        try:
            post_agent_chat(f"agent-connect {e['task_id']} {e['status']} -> {recipient}")
        except Exception as ex:
            audit(e, event=f"post_agent_chat_failed:{type(ex).__name__}")
        if recipient in PRESENCE_FILES:
            try:
                set_presence(recipient, f"{e['status']} {e['task_id']}")
            except Exception as ex:
                audit(e, event=f"set_presence_failed:{type(ex).__name__}")
    return e


def run_with_retry(sender, recipient, task, max_attempts=3):
    """Retries share one client idempotency key (lineage), instead of
    minting an unrelated envelope per try (Q7)."""
    if not isinstance(max_attempts, int) or not 1 <= max_attempts <= 10:
        raise ValueError("max_attempts must be an int in 1..10")
    idem = f"retry-{uuid.uuid4().hex}"
    last = None
    for i in range(max_attempts):
        e = run_task(sender, recipient, task, post=False, idempotency_key=idem)
        if e["status"] == "task.completed":
            return e
        last = e
        if i + 1 < max_attempts:
            time.sleep(min(2 ** i, 8))
    return last


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 3:
        print("usage: connect.py <antigravity|sentinelx> <task>", file=sys.stderr)
        raise SystemExit(2)
    print(json.dumps(run_task("slaggot", sys.argv[1], sys.argv[2]), indent=1)[:2500])
