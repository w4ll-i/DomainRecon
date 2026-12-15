"""Tests du module de signature Ed25519 des manifests de mise a jour."""

from __future__ import annotations

import asyncio
import base64
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from domainrecon.updater import manifest as manifest_mod
from domainrecon.updater import signing


def _fresh_keypair() -> tuple[Ed25519PrivateKey, bytes, bytes]:
    """Genere une paire Ed25519 et retourne (privkey, pem_bytes, pub_raw32)."""
    priv = Ed25519PrivateKey.generate()
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv, pem, pub_raw


def _sample_manifest() -> dict:
    return {
        "version": "2.1.0",
        "channel": "stable",
        "released_at": 1_730_000_000,
        "min_from_version": "2.0.0",
        "download_url": "https://domainrecon.app/dl/2.1.0.zip",
        "sha256": "a" * 64,
        "size_bytes": 1024,
    }


def test_sign_then_verify_roundtrip():
    priv, pem, pub_raw = _fresh_keypair()
    data = _sample_manifest()
    sig_b64 = signing.sign_manifest(data, pem)

    pub = signing.load_public_key_base64(base64.b64encode(pub_raw).decode())
    assert signing.verify_manifest_signature(data, sig_b64, pub) is True


def test_verify_rejects_tampered_payload():
    priv, pem, pub_raw = _fresh_keypair()
    data = _sample_manifest()
    sig_b64 = signing.sign_manifest(data, pem)

    tampered = dict(data)
    tampered["size_bytes"] = 2048  # un octet logique change

    pub = signing.load_public_key_base64(base64.b64encode(pub_raw).decode())
    assert signing.verify_manifest_signature(tampered, sig_b64, pub) is False


def test_verify_rejects_wrong_key():
    priv_a, pem_a, _ = _fresh_keypair()
    _, _, pub_raw_b = _fresh_keypair()
    data = _sample_manifest()
    sig_b64 = signing.sign_manifest(data, pem_a)

    pub_b = signing.load_public_key_base64(base64.b64encode(pub_raw_b).decode())
    assert signing.verify_manifest_signature(data, sig_b64, pub_b) is False


def test_load_public_key_base64_from_32_bytes():
    _, _, pub_raw = _fresh_keypair()
    assert len(pub_raw) == 32
    b64 = base64.b64encode(pub_raw).decode()
    key = signing.load_public_key_base64(b64)
    assert key is not None

    # Rejet si taille incorrecte.
    with pytest.raises(ValueError):
        signing.load_public_key_base64(base64.b64encode(b"short").decode())


def test_require_signature_env_toggle(monkeypatch):
    monkeypatch.setenv("DOMAINRECON_UPDATE_REQUIRE_SIG", "1")
    # Pas de cle publique configuree : la verification doit echouer meme si
    # un manifest arrive avec une signature. Ici on envoie carrement sans.
    data = _sample_manifest()
    raw = json.dumps(data).encode("utf-8")

    async def _stub_fetcher(url: str, timeout: float) -> bytes:
        return raw

    result = asyncio.run(manifest_mod.fetch_manifest(url="https://x", client=_stub_fetcher))
    assert result is None
    assert manifest_mod._SIGNATURE_CHECK_PERFORMED is True


def test_require_signature_off_by_default(monkeypatch):
    monkeypatch.delenv("DOMAINRECON_UPDATE_REQUIRE_SIG", raising=False)
    monkeypatch.setattr(signing, "REQUIRE_SIGNATURE", False, raising=False)

    data = _sample_manifest()
    raw = json.dumps(data).encode("utf-8")

    async def _stub_fetcher(url: str, timeout: float) -> bytes:
        return raw

    result = asyncio.run(manifest_mod.fetch_manifest(url="https://x", client=_stub_fetcher))
    assert result is not None
    assert result.version == "2.1.0"
    assert manifest_mod._SIGNATURE_CHECK_PERFORMED is False


def test_signature_presente_verifiee_des_qu_une_cle_est_connue(monkeypatch):
    """Sans être exigée, une signature fausse fait rejeter le manifeste ; la bonne passe."""
    monkeypatch.delenv("DOMAINRECON_UPDATE_REQUIRE_SIG", raising=False)
    monkeypatch.delenv("DOMAINRECON_UPDATE_PUBKEY_PEM", raising=False)
    _, pem, pub_raw = _fresh_keypair()
    _, autre_pem, _ = _fresh_keypair()
    monkeypatch.setattr(signing, "DEFAULT_PUBLIC_KEY_B64", base64.b64encode(pub_raw).decode())
    for cle, accepte in ((pem, True), (autre_pem, False)):
        data = _sample_manifest()
        data["signature"] = signing.sign_manifest(data, cle)

        async def _stub(url: str, timeout: float, raw: bytes = json.dumps(data).encode()) -> bytes:
            return raw

        lu = asyncio.run(manifest_mod.fetch_manifest(url="https://x", client=_stub))
        assert (lu is not None) is accepte
