# agent-connect-live — PROMOTED 2026-12-21

`connect.py` here IS the former `sprint-1402/connect_fixed.py`, now the live
module imported by `worker.py`. The vulnerable v0.2 `connect.py` is not in
this tree (it remains only in the source bundle archive).

## Promotion changes beyond the staged fix
- Hardcoded host/session IDs removed. Dispatch fails closed unless
  `AGENT_CONNECT_HOST_ID`, `AGENT_CONNECT_SENTINELX_CLIENT_DIR`,
  `AGENT_CONNECT_GEMINI_CLIENT`, and `AGENT_CONNECT_ANTIGRAVITY_SESSION`
  are configured (read at call time).
- No default HMAC key: `AGENT_CONNECT_KEY` (>=32 chars) required to sign.
- `worker.py` ingress gate: recipient enum + `build_sentinelx_command()`
  validation before dispatch; unknown recipient is an error.
- `queue.py` reap(): poison tasks at max_attempts dead-letter instead of
  resurrecting forever (chaos FAIL fix). Queue DB path env-configurable.

## Proof
```
python3 -m unittest discover -s tests -v
# Ran 30 tests — OK
# 23 staged regression tests (attack corpus, quoting, laundering, replay)
# + 7 promotion exit tests (tampered/replayed/unsigned/injection rejected,
#   legit accepted once, no-key fail-closed, unconfigured dispatch
#   fail-closed, poison dead-letter)
```
Combined-suite run is green in one process (the bundle's suite was not).

## Still open (not claimed done)
Host-side enforcement, symlink confinement on the target host, unifying the
three execution paths, CI/daemon deployment on the external machine, and
configuring real keys/clients there. This promotion is proven in this
workspace; external deployment needs the env vars above + a real key.

## Host-side enforcement (added 2026-12-21)
`host_guard.py` re-validates on the target host at execution time: argv
allowlist re-applied, realpath confinement, symlink components denied,
argv-direct execution (no shell), scrubbed env, timeout/output cap,
mode-600 audit of allow/deny. `accept_and_run()` = signed-envelope ingress
+ host-validated execution. `install-host.sh` is dry-run by default;
`.env.example` lists required config (never commit a filled `.env`).
Suite: 36 tests, combined run green.

## Unified execution path (added 2026-12-21)
`bus.py` is the one way in: signed envelope -> accept gate -> strict-idempotent
queue -> worker ingress gate -> dispatch -> hash-chained event stream.
Direct `run_task`, raw queue submit, and legacy unsigned `router.py` are
superseded; `router.py` now raises ImportError on purpose. `bus.counts()`
reads truthful state from the one queue. Suite: 42 tests, combined green.
