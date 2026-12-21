#!/usr/bin/env bash
# Dry-run by default. --apply installs to $1 (default /opt/agent-connect-live)
# as the current user, no sudo, no service enablement.
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd)"
DST="${1:-/opt/agent-connect-live}"
APPLY=0; [ "${2:-}" = "--apply" ] && APPLY=1
echo "source: $SRC"; echo "dest:   $DST"; echo "apply:  $APPLY"
for f in connect.py queue.py worker.py host_guard.py bus.py router.py; do
  test -f "$SRC/$f" || { echo "MISSING $f"; exit 1; }
done
python3 -m py_compile "$SRC"/connect.py "$SRC"/queue.py "$SRC"/worker.py "$SRC"/host_guard.py "$SRC"/bus.py "$SRC"/router.py
echo "compile: OK"
if [ "$APPLY" -eq 0 ]; then
  echo "dry-run only; re-run with --apply to install"
  exit 0
fi
mkdir -p "$DST/tests"
cp "$SRC"/connect.py "$SRC"/queue.py "$SRC"/worker.py "$SRC"/host_guard.py "$SRC"/bus.py "$SRC"/router.py "$SRC"/README.md "$DST/"
cp "$SRC"/tests/test_*.py "$DST/tests/"
[ -f "$DST/.env" ] || { cp "$SRC/.env.example" "$DST/.env"; chmod 600 "$DST/.env"; echo "created $DST/.env (600) — fill it in"; }
cd "$DST" && python3 -m unittest discover -s tests 2>&1 | tail -3
echo "installed. Next: fill $DST/.env, then route host execution through host_guard.py"
