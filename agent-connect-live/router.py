#!/usr/bin/env python3
"""RETIRED 2026-12-21. Legacy v0.1 unsigned router path.

Use bus.submit() / bus.submit_envelope() / bus.work_once() — the one
signed, gated, queued, event-logged path. Importing this module is an
error on purpose so no code silently routes around the gate.
"""
raise ImportError("router.py retired: use bus.py (unified signed path)")
