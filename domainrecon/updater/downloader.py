"""Téléchargement streamé avec vérification SHA256 et rename atomique."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any, AsyncIterator, Awaitable, Callable, Optional, Protocol

import httpx

from .manifest import UpdateManifest

ProgressCb = Callable[[int, int], None]


class _StreamOpener(Protocol):
    """Interface d'un client injectable pour les tests."""

    def __call__(
        self, url: str
    ) -> "AsyncStreamContext": ...


class AsyncStreamContext(Protocol):
    async def __aenter__(self) -> "AsyncStreamResponse": ...
    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None: ...


class AsyncStreamResponse(Protocol):
    total: Optional[int]

    def aiter_bytes(self, chunk_size: int) -> AsyncIterator[bytes]: ...


class _HttpxStream:
    """Adaptateur httpx -> interface simple attendue ici."""

    def __init__(self, url: str, chunk_size: int) -> None:
        self._url = url
        self._chunk = chunk_size
        self._client: Optional[httpx.AsyncClient] = None
        self._resp_cm: Any = None
        self._resp: Optional[httpx.Response] = None

    async def __aenter__(self) -> "_HttpxStream":
        self._client = httpx.AsyncClient(follow_redirects=True, timeout=None)
        self._resp_cm = self._client.stream("GET", self._url)
        self._resp = await self._resp_cm.__aenter__()
        self._resp.raise_for_status()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            if self._resp_cm is not None:
                await self._resp_cm.__aexit__(exc_type, exc, tb)
        finally:
            if self._client is not None:
                await self._client.aclose()

    @property
    def total(self) -> Optional[int]:
        if self._resp is None:
            return None
        cl = self._resp.headers.get("content-length")
        try:
            return int(cl) if cl is not None else None
        except ValueError:
            return None

    def aiter_bytes(self, chunk_size: int) -> AsyncIterator[bytes]:
        assert self._resp is not None
        return self._resp.aiter_bytes(chunk_size=chunk_size)


def _default_opener(url: str, chunk_size: int) -> _HttpxStream:
    return _HttpxStream(url, chunk_size)


async def download_update(
    manifest: UpdateManifest,
    dest_path: str | os.PathLike[str],
    progress_cb: Optional[ProgressCb] = None,
    client: Optional[Callable[[str, int], Any]] = None,
    chunk_size: int = 65536,
) -> dict[str, Any]:
    """Télécharge le binaire décrit par le manifest.

    Écrit vers dest_path.part en streaming, hash en vol, puis renomme vers
    dest_path uniquement si sha256 ET taille correspondent au manifest.
    Fail-closed : la cible finale n'existe que si tout est valide.
    """
    dest = Path(dest_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_suffix(dest.suffix + ".part")

    hasher = hashlib.sha256()
    written = 0
    expected_total = int(manifest.size_bytes)

    opener = client if client is not None else _default_opener

    # Nettoyage d'un ancien résidu éventuel.
    try:
        if part.exists():
            part.unlink()
    except OSError:
        pass

    try:
        stream_cm = opener(manifest.download_url, chunk_size)
        async with stream_cm as resp:
            total_header = getattr(resp, "total", None)
            total = int(total_header) if total_header is not None else expected_total

            with open(part, "wb") as fh:
                async for chunk in resp.aiter_bytes(chunk_size):
                    if not chunk:
                        continue
                    fh.write(chunk)
                    hasher.update(chunk)
                    written += len(chunk)
                    if progress_cb is not None:
                        try:
                            progress_cb(written, total)
                        except Exception:
                            # Un callback foireux ne casse pas le download.
                            pass
    except Exception as exc:
        _unlink_quiet(part)
        return {
            "status": "error",
            "sha256": hasher.hexdigest(),
            "size": written,
            "path": str(dest),
            "error": repr(exc),
        }

    digest = hasher.hexdigest()
    expected = manifest.sha256.lower()

    if written != expected_total or digest != expected:
        _unlink_quiet(part)
        return {
            "status": "sha_mismatch",
            "sha256": digest,
            "size": written,
            "path": str(dest),
            "error": (
                f"expected sha={expected} size={expected_total}, "
                f"got sha={digest} size={written}"
            ),
        }

    # Rename atomique vers la cible finale.
    try:
        os.replace(part, dest)
    except OSError as exc:
        _unlink_quiet(part)
        return {
            "status": "error",
            "sha256": digest,
            "size": written,
            "path": str(dest),
            "error": repr(exc),
        }

    return {
        "status": "ok",
        "sha256": digest,
        "size": written,
        "path": str(dest),
        "error": None,
    }


def verify_file_sha256(path: str | os.PathLike[str], expected_hex: str) -> bool:
    """Relit un fichier et compare son SHA256 à expected_hex (insensible à la casse)."""
    try:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                h.update(block)
        return h.hexdigest().lower() == expected_hex.strip().lower()
    except OSError:
        return False


def _unlink_quiet(path: Path) -> None:
    try:
        if path.exists():
            path.unlink()
    except OSError:
        pass
