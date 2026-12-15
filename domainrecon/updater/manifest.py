"""Manifest de mise à jour : fetch distant, parsing, comparaison semver."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import httpx

from . import signing as _signing

DEFAULT_MANIFEST_URL: str = os.environ.get(
    "DOMAINRECON_UPDATE_MANIFEST_URL",
    "https://github.com/w4ll-i/DomainRecon/releases/latest/download/manifest.json",
)

# Flag introspectable par les tests : passe a True a chaque fetch_manifest
# ayant tente une verification de signature (succes ou echec).
_SIGNATURE_CHECK_PERFORMED: bool = False


def manifest_url_for(channel: str) -> str:
    """URL du manifeste d'un canal.

    DOMAINRECON_UPDATE_MANIFEST_URL_<CANAL> prime, puis DOMAINRECON_UPDATE_MANIFEST_URL,
    puis l'adresse par défaut.
    """
    specific = (os.environ.get(f"DOMAINRECON_UPDATE_MANIFEST_URL_{channel.strip().upper()}") or "").strip()
    general = (os.environ.get("DOMAINRECON_UPDATE_MANIFEST_URL") or "").strip()
    return specific or general or DEFAULT_MANIFEST_URL


def _timestamp(value: Any) -> int:
    """Date de publication en secondes Unix : nombre, ou date ISO 8601 (« Z » compris)."""
    if isinstance(value, str) and not value.strip().isdigit():
        return int(datetime.fromisoformat(value.strip().replace("Z", "+00:00")).timestamp())
    return int(value)


@dataclass(frozen=True)
class UpdateManifest:
    """Enveloppe immuable décrivant une version distante."""

    version: str
    channel: str
    released_at: int
    min_from_version: str
    download_url: str
    sha256: str
    size_bytes: int
    signature: str | None = None
    changelog_url: str | None = None
    mandatory: bool = False
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_mapping(cls, data: dict[str, Any]) -> UpdateManifest:
        """Construit depuis un dict JSON brut. Lève ValueError si invalide."""
        required = (
            "version",
            "channel",
            "released_at",
            "min_from_version",
            "download_url",
            "sha256",
            "size_bytes",
        )
        for key in required:
            if key not in data:
                raise ValueError(f"missing field: {key}")

        known = set(required) | {"signature", "changelog_url", "mandatory"}
        extra = {k: v for k, v in data.items() if k not in known}

        return cls(
            version=str(data["version"]).strip(),
            channel=str(data["channel"]).strip(),
            released_at=_timestamp(data["released_at"]),
            min_from_version=str(data["min_from_version"] or "0.0.0").strip(),
            download_url=str(data["download_url"]).strip(),
            sha256=str(data["sha256"]).strip().lower(),
            size_bytes=int(data["size_bytes"]),
            signature=(str(data["signature"]) if data.get("signature") else None),
            changelog_url=(str(data["changelog_url"]) if data.get("changelog_url") else None),
            mandatory=bool(data.get("mandatory", False)),
            extra=extra,
        )


# Fetcher injectable pour les tests. Prend (url, timeout) -> bytes JSON.
AsyncFetcher = Callable[[str, float], Awaitable[bytes]]


async def _https_only(request: httpx.Request) -> None:
    if request.url.scheme != "https":
        raise httpx.UnsupportedProtocol(f"HTTPS exigé : {request.url}", request=request)


def https_client(timeout: float | None) -> httpx.AsyncClient:
    """Client qui suit les redirections, mais refuse toute étape hors HTTPS."""
    return httpx.AsyncClient(timeout=timeout, follow_redirects=True, event_hooks={"request": [_https_only]})


async def _default_fetcher(url: str, timeout: float) -> bytes:
    async with https_client(timeout) as c:
        r = await c.get(url)
        r.raise_for_status()
        return r.content


def _verify_if_required(data: dict[str, Any]) -> bool:
    """Verifie la signature si elle est exigee, ou si elle est presente et qu'une cle est connue.

    Retourne True si verification OK ou sans objet, False sinon.
    Met a jour _SIGNATURE_CHECK_PERFORMED.
    """
    global _SIGNATURE_CHECK_PERFORMED
    sig = data.get("signature")
    pubkey = _signing._resolve_default_public_key()
    if not _signing._require_signature_from_env() and not (sig and pubkey):
        return True

    _SIGNATURE_CHECK_PERFORMED = True
    if not sig or not isinstance(sig, str):
        return False
    if pubkey is None:
        return False

    return _signing.verify_manifest_signature(data, sig, pubkey)


async def fetch_manifest(
    url: str | None = None,
    timeout: float = 10.0,
    client: AsyncFetcher | None = None,
) -> UpdateManifest | None:
    """Récupère le manifest distant. Retourne None sur toute erreur réseau/parse.

    Si DOMAINRECON_UPDATE_REQUIRE_SIG est actif (ou REQUIRE_SIGNATURE=True),
    verifie la signature Ed25519 et renvoie None en cas d'echec.
    """
    global _SIGNATURE_CHECK_PERFORMED
    _SIGNATURE_CHECK_PERFORMED = False

    target = url or DEFAULT_MANIFEST_URL
    fetcher: AsyncFetcher = client if client is not None else _default_fetcher

    try:
        raw = await fetcher(target, timeout)
    except Exception:
        return None

    try:
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            return None

        if not _verify_if_required(data):
            return None

        return UpdateManifest.from_mapping(data)
    except Exception:
        return None


_SEMVER_RE = re.compile(
    r"^(?P<maj>\d+)\.(?P<min>\d+)\.(?P<pat>\d+)"
    r"(?:-(?P<pre>[0-9A-Za-z\.\-]+))?"
    r"(?:\+(?P<build>[0-9A-Za-z\.\-]+))?$"
)


def _parse(version: str) -> tuple[int, int, int, tuple[Any, ...]]:
    """Découpe une version SemVer en (maj, min, pat, pre_tokens)."""
    m = _SEMVER_RE.match(version.strip())
    if not m:
        # Format non reconnu : zéro + token brut, finira ordonné derrière le propre.
        return (0, 0, 0, ("__raw__", version))

    maj = int(m.group("maj"))
    minr = int(m.group("min"))
    pat = int(m.group("pat"))
    pre = m.group("pre")

    if pre is None:
        # Pas de pre-release : plus grand que n'importe quel pre.
        pre_tokens: tuple[Any, ...] = ()
    else:
        tokens: list[Any] = []
        for part in pre.split("."):
            if part.isdigit():
                tokens.append((0, int(part)))
            else:
                tokens.append((1, part))
        pre_tokens = tuple(tokens)

    return (maj, minr, pat, pre_tokens)


def _pre_cmp(a: tuple[Any, ...], b: tuple[Any, ...]) -> int:
    """Compare les tokens pre-release selon SemVer. () > tout pre non vide."""
    if a == b:
        return 0
    if not a and b:
        return 1
    if a and not b:
        return -1
    for x, y in zip(a, b, strict=False):
        if x == y:
            continue
        return -1 if x < y else 1
    if len(a) < len(b):
        return -1
    if len(a) > len(b):
        return 1
    return 0


def compare_versions(current: str, remote: str) -> int:
    """Retourne -1 si current < remote, 0 si égal, 1 si current > remote."""
    ca, cb, cc, cp = _parse(current)
    ra, rb, rc, rp = _parse(remote)

    core_a = (ca, cb, cc)
    core_b = (ra, rb, rc)
    if core_a < core_b:
        return -1
    if core_a > core_b:
        return 1
    return _pre_cmp(cp, rp)


def is_update_available(current: str, manifest: UpdateManifest) -> bool:
    """Vrai si remote > current ET min_from_version <= current."""
    if compare_versions(current, manifest.version) >= 0:
        return False
    # Le poste doit être au moins au niveau min_from_version pour recevoir l'update.
    if compare_versions(current, manifest.min_from_version) < 0:
        return False
    return True
