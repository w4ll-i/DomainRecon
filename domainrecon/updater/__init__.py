"""Updater kit: manifest fetch, download streaming, swap-in-place."""

from __future__ import annotations

from .applier import (
    apply_update,
    plan_apply,
    rollback,
    write_windows_swap_script,
)
from .downloader import download_update, verify_file_sha256
from .manifest import (
    DEFAULT_MANIFEST_URL,
    UpdateManifest,
    compare_versions,
    fetch_manifest,
    is_update_available,
)

__all__ = [
    "DEFAULT_MANIFEST_URL",
    "UpdateManifest",
    "compare_versions",
    "fetch_manifest",
    "is_update_available",
    "download_update",
    "verify_file_sha256",
    "apply_update",
    "plan_apply",
    "rollback",
    "write_windows_swap_script",
]
