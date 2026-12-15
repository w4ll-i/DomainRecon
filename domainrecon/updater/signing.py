"""Signature Ed25519 des manifests de mise a jour.

Verification cote client, signature cote outillage de release.
Fail closed : toute exception pendant la verification renvoie False.
"""
from __future__ import annotations

import base64
import json
import os
import pathlib
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

# Placeholder : sera renseigne par le pipeline de release.
DEFAULT_PUBLIC_KEY_B64: str = ""

# Opt-in : passer a True (ou DOMAINRECON_UPDATE_REQUIRE_SIG=1) pour refuser
# tout manifest non signe ou dont la signature n'est pas valide.
REQUIRE_SIGNATURE: bool = False


def _require_signature_from_env() -> bool:
    """Lit la variable d'environnement et combine avec le flag module."""
    raw = os.environ.get("DOMAINRECON_UPDATE_REQUIRE_SIG", "").strip().lower()
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    return REQUIRE_SIGNATURE


def _canonical_bytes(manifest_dict: dict[str, Any]) -> bytes:
    """Serialisation canonique du manifest sans le champ signature."""
    stripped = {k: v for k, v in manifest_dict.items() if k != "signature"}
    return json.dumps(
        stripped, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def load_public_key_pem(path: str | pathlib.Path) -> Ed25519PublicKey:
    """Charge une cle publique Ed25519 depuis un fichier PEM."""
    data = pathlib.Path(path).read_bytes()
    key = serialization.load_pem_public_key(data)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("public key is not an Ed25519 key")
    return key


def load_public_key_base64(b64: str) -> Ed25519PublicKey:
    """Charge une cle publique Ed25519 depuis 32 octets encodes en base64."""
    raw = base64.b64decode(b64.strip(), validate=False)
    if len(raw) != 32:
        raise ValueError(
            f"ed25519 public key must be 32 bytes, got {len(raw)}"
        )
    return Ed25519PublicKey.from_public_bytes(raw)


def _resolve_default_public_key() -> Ed25519PublicKey | None:
    """Resout la cle publique a utiliser (env PEM > DEFAULT_PUBLIC_KEY_B64)."""
    pem_path = os.environ.get("DOMAINRECON_UPDATE_PUBKEY_PEM", "").strip()
    if pem_path:
        try:
            return load_public_key_pem(pem_path)
        except Exception:
            return None
    if DEFAULT_PUBLIC_KEY_B64:
        try:
            return load_public_key_base64(DEFAULT_PUBLIC_KEY_B64)
        except Exception:
            return None
    return None


def verify_manifest_signature(
    manifest_dict: dict[str, Any],
    signature_b64: str,
    public_key: Ed25519PublicKey,
) -> bool:
    """Verifie la signature Ed25519 du manifest. Fail closed sur toute erreur."""
    try:
        if not signature_b64:
            return False
        signature = base64.b64decode(signature_b64, validate=False)
        canonical = _canonical_bytes(manifest_dict)
        public_key.verify(signature, canonical)
        return True
    except InvalidSignature:
        return False
    except Exception:
        return False


def sign_manifest(manifest_dict: dict[str, Any], private_key_pem_bytes: bytes) -> str:
    """Signe un manifest avec une cle privee Ed25519 PEM. Retourne la signature base64.

    Utilise uniquement par l'outillage de release, jamais par l'application en marche.
    """
    key = serialization.load_pem_private_key(private_key_pem_bytes, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("private key is not an Ed25519 key")
    canonical = _canonical_bytes(manifest_dict)
    signature = key.sign(canonical)
    return base64.b64encode(signature).decode("ascii")
