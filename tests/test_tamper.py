"""Tests: a clean ledger verifies; every class of tampering is detected."""

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from ledgergate import AuditLedger, generate_keypair, verify_entries


@pytest.fixture
def ledger(tmp_path):
    key = generate_keypair()
    lg = AuditLedger(str(tmp_path / "a.jsonl"), key)
    lg.append("agent://x", "read_file", "allow", "ok", {"path": "/a"})
    lg.append("agent://x", "send_email", "allow", "ok", {"to": "b", "body": "hi"})
    lg.append("agent://x", "delete_database", "deny", "blocked", {"name": "prod"})
    return lg, key


def test_clean_ledger_verifies(ledger):
    lg, key = ledger
    assert verify_entries(lg.read_all(), key.public_key()).ok


def test_edit_is_detected(ledger):
    lg, key = ledger
    rows = lg.read_all()
    rows[2]["decision"] = "allow"  # edit a field, leave hash/sig stale
    res = verify_entries(rows, key.public_key())
    assert not res.ok and res.bad_seq == 2


def test_delete_is_detected(ledger):
    lg, key = ledger
    rows = lg.read_all()
    del rows[1]  # remove the middle entry -> breaks seq + chain
    res = verify_entries(rows, key.public_key())
    assert not res.ok


def test_reorder_is_detected(ledger):
    lg, key = ledger
    rows = lg.read_all()
    rows[1], rows[2] = rows[2], rows[1]  # swap order
    res = verify_entries(rows, key.public_key())
    assert not res.ok


def test_wrong_key_rejects(ledger):
    lg, _ = ledger
    other = generate_keypair()  # a different key must not validate the sigs
    res = verify_entries(lg.read_all(), other.public_key())
    assert not res.ok and res.bad_seq == 0


def test_concurrent_appends_preserve_one_valid_chain(tmp_path):
    key = generate_keypair()
    lg = AuditLedger(str(tmp_path / "concurrent.jsonl"), key)

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda i: lg.append("agent://x", f"tool-{i}", "allow"), range(100)))

    entries = lg.read_all()
    assert len(entries) == 100
    assert verify_entries(entries, key.public_key()).ok


def test_separate_ledger_instances_share_an_atomic_chain(tmp_path):
    key = generate_keypair()
    path = str(tmp_path / "shared.jsonl")

    def append_from_independent_instance(i):
        AuditLedger(path, key).append(
            "agent://x",
            f"tool-{i}",
            "allow",
            trace_id="cross-server-task",
            server_id=f"server-{i % 4}",
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(append_from_independent_instance, range(80)))

    entries = AuditLedger(path, key).read_all()
    assert len(entries) == 80
    assert verify_entries(entries, key.public_key()).ok
