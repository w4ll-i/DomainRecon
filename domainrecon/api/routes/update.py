# =============================================================================
# DomainRecon - API : mise a jour en ligne (verifie, applique, retour arriere)
# =============================================================================
# GET  /api/update/check              ?channel=stable|beta
#     -> {available, current, remote, manifest, channel}
#     Ne leve jamais : toute erreur devient {available:false, error:"..."}.
# POST /api/update/apply              {"channel": "...", "yes": bool}
#     -> {status, plan}
#     Requiert le jeton d'API (middleware global) et une requete locale.
# POST /api/update/rollback           {}
#     -> {status, plan}
#     Memes exigences que /apply.
#
# Les modules du dossier `updater/` sont importes en differe : la decouverte
# des routes au demarrage ne charge que ce fichier.
# =============================================================================

from __future__ import annotations

import json
import logging
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from ...i18n import msg
from ..errors import ApiError
from ..schemas import LangQuery
from ..security import require_json_body, require_local_client

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/update", tags=["update"])

# Nom du plan serialise entre /apply et /rollback (meme fichier que la CLI).
PLAN_FILE = "domainrecon_update_last_plan.json"

# Garde-fou commun aux ecritures : requete locale + corps JSON.
_LOCAL_JSON = [Depends(require_json_body), Depends(require_local_client)]


# =============================================================================
# Modeles de corps
# =============================================================================


class ApplyRequest(BaseModel):
    """Corps de POST /api/update/apply."""

    channel: str = Field("stable", max_length=32, description="Canal de publication")
    yes: bool = Field(False, description="Confirmation explicite demandee cote serveur")


class RollbackRequest(BaseModel):
    """Corps de POST /api/update/rollback. Vide par defaut : garde l'enveloppe JSON."""

    pass


# =============================================================================
# Utilitaires
# =============================================================================


def _plan_path() -> Path:
    """Emplacement du plan de retour arriere (meme que la CLI)."""
    return Path(tempfile.gettempdir()) / PLAN_FILE


def _manifest_url_for(channel: str) -> str | None:
    """URL du manifeste pour un canal.

    L'operateur peut fixer DOMAINRECON_UPDATE_MANIFEST_URL_<CANAL> pour un
    manifeste par canal ; a defaut, DOMAINRECON_UPDATE_MANIFEST_URL s'applique.
    None laisse le module `manifest` prendre son defaut en dur.
    """
    key = f"DOMAINRECON_UPDATE_MANIFEST_URL_{channel.strip().upper()}"
    specific = os.environ.get(key)
    if specific:
        return specific.strip() or None
    general = os.environ.get("DOMAINRECON_UPDATE_MANIFEST_URL")
    return general.strip() if general else None


def _manifest_to_dict(manifest: Any) -> dict[str, Any] | None:
    """Serialise un UpdateManifest en dict JSON-safe ; None reste None."""
    if manifest is None:
        return None
    data: dict[str, Any] = {}
    for name in (
        "version",
        "channel",
        "released_at",
        "min_from_version",
        "download_url",
        "sha256",
        "size_bytes",
        "signature",
        "changelog_url",
        "mandatory",
    ):
        if hasattr(manifest, name):
            data[name] = getattr(manifest, name)
    extra = getattr(manifest, "extra", None)
    if isinstance(extra, dict) and extra:
        data["extra"] = dict(extra)
    return data


def _short_error(exc: BaseException) -> str:
    """Court descriptif d'erreur pour le client (sans trace)."""
    text = str(exc).strip() or type(exc).__name__
    return text if len(text) <= 160 else text[:157] + "..."


def _detect_current_exe() -> Path:
    """Chemin de l'executable actif (livrable gele seulement, voir applier.is_packaged)."""
    return Path(sys.executable).resolve()


# =============================================================================
# GET /api/update/check
# =============================================================================


@router.get(
    "/check",
    responses={
        200: {"description": "Verification du manifeste distant"},
    },
)
async def check(
    channel: str = Query("stable", max_length=32, description="Canal de publication"),
    lang: LangQuery = None,
) -> dict[str, Any]:
    """Interroge le manifeste et compare a la version locale, sans jamais lever."""
    try:
        from ... import __version__ as current_version
    except Exception as exc:
        return {
            "available": False,
            "current": "?",
            "remote": None,
            "manifest": None,
            "channel": channel,
            "error": _short_error(exc),
        }

    try:
        from ...updater import manifest as manifest_module
    except Exception as exc:
        logger.warning("Module updater.manifest indisponible : %s", exc)
        return {
            "available": False,
            "current": current_version,
            "remote": None,
            "manifest": None,
            "channel": channel,
            "error": _short_error(exc),
        }

    url = _manifest_url_for(channel)
    try:
        manifest = await manifest_module.fetch_manifest(url=url)
    except Exception as exc:  # fail-closed sur toute surprise reseau/parse
        logger.info("Verification mise a jour : echec reseau %s", exc)
        return {
            "available": False,
            "current": current_version,
            "remote": None,
            "manifest": None,
            "channel": channel,
            "error": _short_error(exc),
        }

    if manifest is None:
        return {
            "available": False,
            "current": current_version,
            "remote": None,
            "manifest": None,
            "channel": channel,
            "error": "manifest_unavailable",
        }

    try:
        available = bool(manifest_module.is_update_available(current_version, manifest))
    except Exception as exc:
        return {
            "available": False,
            "current": current_version,
            "remote": getattr(manifest, "version", None),
            "manifest": _manifest_to_dict(manifest),
            "channel": channel,
            "error": _short_error(exc),
        }

    return {
        "available": available,
        "current": current_version,
        "remote": getattr(manifest, "version", None),
        "manifest": _manifest_to_dict(manifest),
        "channel": channel,
    }


# =============================================================================
# POST /api/update/apply
# =============================================================================


@router.post(
    "/apply",
    dependencies=_LOCAL_JSON,
    responses={
        200: {"description": "Mise a jour planifiee"},
        400: {"description": "Confirmation absente ou aucune mise a jour disponible"},
        403: {"description": "Requete non locale (api.local_only)"},
        409: {"description": "Application lancee depuis les sources : aucun executable a remplacer"},
        415: {"description": "Corps non JSON"},
        502: {"description": "Manifeste indisponible"},
    },
)
async def apply_update_route(body: ApplyRequest, lang: LangQuery = None) -> dict[str, Any]:
    """Telecharge, verifie SHA256, pose un plan et declenche le swap.

    Le remplacement effectif est delegue a `updater.applier.apply_update` :
    sous Windows un script detache attend la sortie du process pour swap, sous
    POSIX un rename atomique s'enchaine. Le plan reste sur disque pour un
    retour arriere ulterieur.
    """
    if not body.yes:
        raise ApiError(400, "update.confirm_required")

    try:
        from ... import __version__ as current_version
        from ...updater import applier, downloader
        from ...updater import manifest as manifest_module
    except Exception as exc:
        logger.error("Modules de mise a jour indisponibles : %s", exc)
        raise ApiError(500, "update.modules_unavailable") from exc

    # Avant tout telechargement : depuis les sources, rien a remplacer.
    if not applier.is_packaged():
        raise ApiError(409, msg("api.update_not_packaged"))

    url = _manifest_url_for(body.channel)
    try:
        manifest = await manifest_module.fetch_manifest(url=url)
    except Exception as exc:
        logger.warning("Manifeste inaccessible : %s", exc)
        raise ApiError(502, "update.manifest_unavailable") from exc

    if manifest is None:
        raise ApiError(502, "update.manifest_unavailable")

    try:
        available = bool(manifest_module.is_update_available(current_version, manifest))
    except Exception as exc:
        logger.warning("Comparaison version impossible : %s", exc)
        raise ApiError(500, "update.compare_failed") from exc

    if not available:
        return {
            "status": "up_to_date",
            "plan": {
                "current": current_version,
                "remote": getattr(manifest, "version", None),
                "channel": body.channel,
            },
        }

    # Fichier temporaire cible : nom base sur la version distante.
    tmp_dir = Path(tempfile.gettempdir())
    suffix = Path(getattr(manifest, "download_url", "") or "update.bin").suffix or ".bin"
    dest = tmp_dir / f"domainrecon-{getattr(manifest, 'version', 'update')}{suffix}"

    try:
        download = await downloader.download_update(manifest, dest)
    except Exception as exc:
        logger.error("Telechargement en erreur : %s", exc)
        raise ApiError(502, "update.download_failed") from exc

    status = download.get("status")
    if status != "ok":
        logger.warning("Telechargement non valide : %s", download.get("error"))
        return {
            "status": "download_failed",
            "plan": {
                "current": current_version,
                "remote": getattr(manifest, "version", None),
                "channel": body.channel,
                "download": download,
            },
        }

    current_exe = _detect_current_exe()
    try:
        plan = applier.plan_apply(current_exe, download["path"])
    except Exception as exc:
        logger.error("Plan impossible : %s", exc)
        raise ApiError(500, "update.plan_failed") from exc

    # Trace du plan pour un rollback ulterieur (meme emplacement que la CLI).
    plan_path = _plan_path()
    try:
        plan_path.write_text(json.dumps(plan, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError as exc:
        logger.warning("Plan non ecrit sur disque (%s) : %s", plan_path, exc)

    try:
        result = applier.apply_update(plan)
    except Exception as exc:
        logger.error("Application de la mise a jour echouee : %s", exc)
        raise ApiError(500, "update.apply_failed") from exc

    full_plan = dict(plan)
    full_plan["current_version"] = current_version
    full_plan["target_version"] = getattr(manifest, "version", None)
    full_plan["channel"] = body.channel
    full_plan["result"] = result
    full_plan["plan_file"] = str(plan_path)

    if isinstance(result, dict) and result.get("status") == "error":
        return {"status": "error", "plan": full_plan}

    return {"status": "scheduled", "plan": full_plan}


# =============================================================================
# POST /api/update/rollback
# =============================================================================


@router.post(
    "/rollback",
    dependencies=_LOCAL_JSON,
    responses={
        200: {"description": "Retour arriere declenche ou tentative"},
        403: {"description": "Requete non locale (api.local_only)"},
        409: {"description": "Aucun plan sauvegarde a restaurer"},
        415: {"description": "Corps non JSON"},
    },
)
async def rollback_route(body: RollbackRequest, lang: LangQuery = None) -> dict[str, Any]:
    """Relit le plan precedent et demande au module applier de restaurer."""
    plan_path = _plan_path()
    if not plan_path.exists():
        raise ApiError(409, "update.no_plan")

    try:
        plan = json.loads(plan_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("Plan illisible (%s) : %s", plan_path, exc)
        raise ApiError(500, "update.plan_unreadable") from exc

    try:
        from ...updater import applier
    except Exception as exc:
        logger.error("Module updater.applier indisponible : %s", exc)
        raise ApiError(500, "update.modules_unavailable") from exc

    try:
        result = applier.rollback(plan)
    except Exception as exc:
        logger.error("Rollback en erreur : %s", exc)
        raise ApiError(500, "update.rollback_failed") from exc

    # Marque le plan comme consomme pour eviter un double-rollback silencieux.
    try:
        done = plan_path.with_suffix(".done.json")
        os.replace(plan_path, done)
    except OSError:
        # Sans gravite : le plan reste en place.
        pass

    enriched = dict(plan)
    enriched["result"] = result

    if isinstance(result, dict) and result.get("status") == "error":
        return {"status": "error", "plan": enriched}

    return {"status": "ok", "plan": enriched}
