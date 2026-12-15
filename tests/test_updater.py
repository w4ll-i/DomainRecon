"""Tests unitaires du kit updater (manifest, downloader, applier).

Aucun appel réseau : httpx est contourné via l'injection de client prévue
par les fonctions testées (paramètre `client=`), ce qui est à la fois le
hook officiel de test et la méthode la plus déterministe.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, AsyncIterator, Optional

import httpx
import pytest

from domainrecon.updater import (
    UpdateManifest,
    compare_versions,
    download_update,
    fetch_manifest,
    is_update_available,
    plan_apply,
    rollback,
    verify_file_sha256,
    write_windows_swap_script,
)


# ---------------------------------------------------------------------------
# Fabriques utilitaires
# ---------------------------------------------------------------------------


def _make_manifest(
    *,
    version: str = "1.2.0",
    min_from_version: str = "1.0.0",
    sha256: str = "0" * 64,
    size_bytes: int = 0,
    download_url: str = "https://example.invalid/app.bin",
) -> UpdateManifest:
    """Construit un UpdateManifest minimal pour les tests."""
    return UpdateManifest(
        version=version,
        channel="stable",
        released_at=1_700_000_000,
        min_from_version=min_from_version,
        download_url=download_url,
        sha256=sha256,
        size_bytes=size_bytes,
    )


class _FakeStream:
    """Faux contexte asynchrone qui débite des octets fixes par chunks."""

    def __init__(self, data: bytes, total: Optional[int] = None) -> None:
        self._data = data
        self.total = total

    async def __aenter__(self) -> "_FakeStream":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None

    async def aiter_bytes(self, chunk_size: int) -> AsyncIterator[bytes]:
        for i in range(0, len(self._data), chunk_size):
            yield self._data[i : i + chunk_size]


def _opener_for(data: bytes, total: Optional[int] = None):
    """Retourne un opener compatible avec download_update."""

    def _opener(url: str, chunk_size: int) -> _FakeStream:
        return _FakeStream(data, total)

    return _opener


# ---------------------------------------------------------------------------
# 1. Comparaison de versions
# ---------------------------------------------------------------------------


def test_compare_versions_ordering() -> None:
    """Ordre semver canonique et pre-release derrière la version propre."""
    assert compare_versions("1.0.0", "1.0.1") == -1
    assert compare_versions("1.0.1", "1.1.0") == -1
    assert compare_versions("1.1.0", "2.0.0") == -1
    assert compare_versions("1.0.0", "1.0.0") == 0
    assert compare_versions("2.0.0", "1.9.9") == 1
    # Un pre-release est plus petit que la version finale correspondante.
    assert compare_versions("1.1.0-beta", "1.1.0") == -1


# ---------------------------------------------------------------------------
# 2 à 4. is_update_available
# ---------------------------------------------------------------------------


def test_is_update_available_basic() -> None:
    """Version distante strictement plus récente et min_from couvert."""
    manifest = _make_manifest(version="1.2.0", min_from_version="1.0.0")
    assert is_update_available("1.1.0", manifest) is True


def test_is_update_available_blocked_by_min_from() -> None:
    """Poste en retard sur le palier minimal requis : refus."""
    manifest = _make_manifest(version="1.2.0", min_from_version="1.1.0")
    assert is_update_available("1.0.0", manifest) is False


def test_is_update_available_already_up_to_date() -> None:
    """Version courante identique à la distante : pas de mise à jour."""
    manifest = _make_manifest(version="1.2.0", min_from_version="1.0.0")
    assert is_update_available("1.2.0", manifest) is False


# ---------------------------------------------------------------------------
# 5 et 6. fetch_manifest (async)
# ---------------------------------------------------------------------------


def test_fetch_manifest_bad_json_returns_none() -> None:
    """Corps non JSON : fetch_manifest retourne None sans lever."""

    async def _fake_fetcher(url: str, timeout: float) -> bytes:
        return b"{not valid json"

    result = asyncio.run(
        fetch_manifest(url="https://example.invalid/manifest.json", client=_fake_fetcher)
    )
    assert result is None


def test_fetch_manifest_network_error_returns_none() -> None:
    """Erreur réseau simulée via httpx.ConnectError : retour None."""

    async def _boom(url: str, timeout: float) -> bytes:
        raise httpx.ConnectError("boom")

    result = asyncio.run(
        fetch_manifest(url="https://example.invalid/manifest.json", client=_boom)
    )
    assert result is None


# ---------------------------------------------------------------------------
# 7. verify_file_sha256
# ---------------------------------------------------------------------------


def test_verify_file_sha256_match(tmp_path: Path) -> None:
    """Match exact, puis mismatch après un bit flippé."""
    blob = b"domainrecon-update-blob-0123456789"
    expected = hashlib.sha256(blob).hexdigest()
    target = tmp_path / "payload.bin"
    target.write_bytes(blob)

    assert verify_file_sha256(target, expected) is True

    # Flip d'un octet : le hash ne doit plus coller.
    corrupted = bytearray(blob)
    corrupted[0] ^= 0x01
    target.write_bytes(bytes(corrupted))
    assert verify_file_sha256(target, expected) is False


# ---------------------------------------------------------------------------
# 8 et 9. download_update (async)
# ---------------------------------------------------------------------------


def test_download_update_sha_mismatch(tmp_path: Path) -> None:
    """Le flux livre des octets qui ne correspondent pas au sha du manifest."""
    good = b"GOOD-payload-expected-by-manifest"
    wrong = b"WRONG-payload-same-length-shaped!"
    assert len(good) == len(wrong)  # garantit que seule la somme diffère

    good_sha = hashlib.sha256(good).hexdigest()
    manifest = _make_manifest(sha256=good_sha, size_bytes=len(good))

    dest = tmp_path / "download" / "domainrecon.bin"

    result = asyncio.run(
        download_update(manifest, dest, client=_opener_for(wrong, total=len(wrong)))
    )

    assert result["status"] == "sha_mismatch"
    assert result["sha256"] == hashlib.sha256(wrong).hexdigest()
    # Pas de cible finale, pas de .part laissé derrière.
    assert not dest.exists()
    part = dest.with_suffix(dest.suffix + ".part")
    assert not part.exists()


def test_download_update_ok(tmp_path: Path) -> None:
    """Flux conforme au manifest : fichier final écrit et status ok."""
    payload = b"DOMAINRECON-OK-PAYLOAD-" + b"\x00\x01\x02\x03" * 32
    manifest = _make_manifest(
        sha256=hashlib.sha256(payload).hexdigest(),
        size_bytes=len(payload),
    )
    dest = tmp_path / "out" / "domainrecon.bin"

    result = asyncio.run(
        download_update(manifest, dest, client=_opener_for(payload, total=len(payload)))
    )

    assert result["status"] == "ok"
    assert result["sha256"] == manifest.sha256
    assert result["size"] == manifest.size_bytes
    assert dest.exists()
    assert dest.read_bytes() == payload


# ---------------------------------------------------------------------------
# 10 à 12. applier
# ---------------------------------------------------------------------------


def test_plan_apply_windows_shape(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Sur plateforme Windows simulée, la stratégie est windows_batch."""
    monkeypatch.setattr(sys, "platform", "win32")

    current = tmp_path / "domainrecon.exe"
    current.write_bytes(b"old")
    new = tmp_path / "domainrecon.new.exe"
    new.write_bytes(b"new")

    plan = plan_apply(current, new)
    assert plan["swap_strategy"] == "windows_batch"
    assert "current" in plan and plan["current"]
    assert "new" in plan and plan["new"]
    assert "backup" in plan and plan["backup"]
    assert plan["backup"].endswith(".bak")


def test_write_windows_swap_script_runs_dry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Le script .cmd est écrit dans %TEMP% et contient les ordres clefs."""
    monkeypatch.setenv("TEMP", str(tmp_path))

    plan = {
        "current": str(tmp_path / "domainrecon.exe"),
        "new": str(tmp_path / "domainrecon.new.exe"),
        "backup": str(tmp_path / "domainrecon.exe.bak"),
        "swap_strategy": "windows_batch",
    }
    script_path = write_windows_swap_script(plan)
    script = Path(script_path)

    assert script.exists()
    assert script.parent == tmp_path  # bien ancré dans le TEMP maquillé
    content = script.read_text(encoding="ascii")
    assert "move" in content
    assert "timeout" in content


def test_rollback_restores_backup(tmp_path: Path) -> None:
    """Le rollback remet le binaire sauvegardé à la place du courant."""
    current = tmp_path / "domainrecon.exe"
    backup = current.with_name(current.name + ".bak")

    # Le fichier courant est corrompu, la sauvegarde contient le binaire fiable.
    current.write_bytes(b"CORRUPTED-NEW-BINARY")
    backup.write_bytes(b"ORIGINAL-TRUSTED-BINARY")

    plan = {
        "current": str(current),
        "new": str(tmp_path / "unused.new.exe"),
        "backup": str(backup),
        "swap_strategy": "atomic",
    }
    result = rollback(plan)

    assert result["status"] == "ok"
    assert current.exists()
    assert current.read_bytes() == b"ORIGINAL-TRUSTED-BINARY"
    assert not backup.exists()  # os.replace a consommé la sauvegarde
