# =============================================================================
# DomainRecon - Tests du lab v2 : fixtures, transports mockes, replay offline
# =============================================================================
# Aucune socket n'est ouverte : les transports de rejeu servent uniquement les
# FixtureRecord deposes par les tests.
# =============================================================================

from __future__ import annotations

import pytest

from domainrecon.engine import lab as lab_module
from domainrecon.engine.lab import (
    FixtureRecord,
    FixtureStore,
    MockedTransport,
    RecordingTransport,
    fixture_fingerprint,
    lab_mode,
    replay_scan,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_record(
    module_id: str,
    finding_id: str,
    received: bytes = b"",
    rtt_ms: float = 0.0,
    sent: bytes = b"",
) -> FixtureRecord:
    return FixtureRecord(
        module_id=module_id,
        finding_id=finding_id,
        sent=sent,
        received=received,
        rtt_ms=rtt_ms,
        timestamp_ns=0,
    )


# ---------------------------------------------------------------------------
# 1. Roundtrip en memoire
# ---------------------------------------------------------------------------


def test_fixture_store_roundtrip_memory():
    store = FixtureStore()
    record_a = _make_record("net_transport", "0001", received=b"\x01")
    record_b = _make_record("tls_lab", "0001", received=b"\x02")

    store.put(record_a)
    store.put(record_b)

    assert store.get("net_transport", "0001") is record_a
    assert store.get("tls_lab", "0001") is record_b
    assert len(store) == 2


# ---------------------------------------------------------------------------
# 2. Persistance disque
# ---------------------------------------------------------------------------


def test_fixture_store_persists_to_disk(tmp_path):
    store = FixtureStore(root=tmp_path)
    record_a = _make_record("net_transport", "0001", received=b"\x10\x20", rtt_ms=1.5)
    record_b = _make_record("tls_lab", "0002", received=b"\x30", rtt_ms=2.0)
    store.put(record_a)
    store.put(record_b)

    store.save()

    fresh = FixtureStore(root=tmp_path)
    loaded = fresh.load()
    assert loaded == 2

    reloaded_a = fresh.get("net_transport", "0001")
    reloaded_b = fresh.get("tls_lab", "0002")
    assert reloaded_a is not None and reloaded_b is not None
    assert reloaded_a.received == b"\x10\x20"
    assert reloaded_a.rtt_ms == 1.5
    assert reloaded_b.received == b"\x30"
    assert reloaded_b.rtt_ms == 2.0


# ---------------------------------------------------------------------------
# 3. Transport mocke : rejeu dans l'ordre
# ---------------------------------------------------------------------------


def test_mocked_transport_replays_in_order():
    store = FixtureStore()
    store.put(_make_record("net_transport", "0001", received=b"A", rtt_ms=0.1))
    store.put(_make_record("net_transport", "0002", received=b"B", rtt_ms=0.2))
    store.put(_make_record("net_transport", "0003", received=b"C", rtt_ms=0.3))

    transport = MockedTransport(store)

    assert transport.send("net_transport") == (b"A", 0.1)
    assert transport.send("net_transport") == (b"B", 0.2)
    assert transport.send("net_transport") == (b"C", 0.3)


# ---------------------------------------------------------------------------
# 4. Transport mocke strict : LookupError sans fixture
# ---------------------------------------------------------------------------


def test_mocked_transport_strict_raises_on_miss():
    store = FixtureStore()
    transport = MockedTransport(store, strict=True)
    with pytest.raises(LookupError):
        transport.send("net_transport")


# ---------------------------------------------------------------------------
# 5. Transport mocke non strict : paire vide
# ---------------------------------------------------------------------------


def test_mocked_transport_non_strict_returns_empty():
    store = FixtureStore()
    transport = MockedTransport(store, strict=False)
    received, rtt_ms = transport.send("net_transport")
    assert received == b""
    assert rtt_ms == 0.0


# ---------------------------------------------------------------------------
# 6. RecordingTransport : finding_ids sequentiels
# ---------------------------------------------------------------------------


def test_recording_transport_builds_finding_ids():
    store = FixtureStore()
    recorder = RecordingTransport(store)
    for _ in range(5):
        recorder.send("net_transport", payload=b"ping")

    records = store.by_module("net_transport")
    assert [r.finding_id for r in records] == [
        "0001",
        "0002",
        "0003",
        "0004",
        "0005",
    ]


# ---------------------------------------------------------------------------
# 7. Replay scan : offline, 2 modules, 2 findings
# ---------------------------------------------------------------------------


def test_replay_scan_offline_no_network():
    store = FixtureStore()
    store.put(_make_record("net_transport", "0001", received=b"net"))
    store.put(_make_record("tls_lab", "0001", received=b"tls"))

    result = replay_scan(store)

    assert result["total"] == 2
    assert len(result["findings"]) == 2
    module_ids = {f.module_id for f in result["findings"]}
    assert module_ids == {"net_transport", "tls_lab"}


# ---------------------------------------------------------------------------
# 8. Empreinte deterministe
# ---------------------------------------------------------------------------


def test_fixture_fingerprint_deterministic():
    records_a = [
        _make_record("net_transport", "0001", received=b"abc", rtt_ms=0.5),
        _make_record("tls_lab", "0001", received=b"xyz", rtt_ms=1.0),
    ]
    records_b = [
        _make_record("net_transport", "0001", received=b"abc", rtt_ms=0.5),
        _make_record("tls_lab", "0001", received=b"xyz", rtt_ms=1.0),
    ]
    fp_a = fixture_fingerprint(records_a)
    fp_b = fixture_fingerprint(records_b)
    assert fp_a == fp_b

    # Flip d'un octet : l'empreinte change.
    records_mutated = [
        _make_record("net_transport", "0001", received=b"abd", rtt_ms=0.5),
        _make_record("tls_lab", "0001", received=b"xyz", rtt_ms=1.0),
    ]
    fp_c = fixture_fingerprint(records_mutated)
    assert fp_c != fp_a


# ---------------------------------------------------------------------------
# 9. Context lab_mode : bascule du mode global
# ---------------------------------------------------------------------------


def test_lab_mode_context_toggles_global():
    store = FixtureStore()
    assert lab_module.CURRENT_MODE == "live"
    with lab_mode(store, "replay"):
        assert lab_module.CURRENT_MODE == "replay"
    assert lab_module.CURRENT_MODE == "live"
