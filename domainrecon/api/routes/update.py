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

import logging
import sys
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
    """Chemin de l'executable actif (portable monofichier, voir applier.is_self_updatable)."""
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

    url = manifest_module.manifest_url_for(channel)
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
        409: {"description": "Pas le portable monofichier : rien a remplacer"},
        415: {"description": "Corps non JSON"},
        502: {"description": "Manifeste indisponible"},
    },
)
async def apply_update_route(body: ApplyRequest, lang: LangQuery = None) -> dict[str, Any]:
    """Telecharge, verifie SHA256, pose un plan et declenche le swap.

    Le remplacement effectif est delegue a `updater.applier.apply_update` :
    sous Windows un script detache attend la sortie du process pour swap, sous
    POSIX un rename atomique s'enchaine. L'ancien executable reste a cote,
    en .bak, pour un retour arriere ulterieur.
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

    # Avant tout telechargement : seul le portable monofichier se remplace lui-meme.
    if not applier.is_self_updatable():
        raise ApiError(409, msg("api.update_not_packaged"))

    url = manifest_module.manifest_url_for(body.channel)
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

    # A cote de l'executable : meme volume, et hors du dossier temporaire partage.
    current_exe = _detect_current_exe()
    dest = current_exe.with_name(current_exe.name + ".new")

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

    try:
        applier.check_executable(download["path"])
        plan = applier.plan_apply(current_exe, download["path"])
    except Exception as exc:
        logger.error("Plan impossible : %s", exc)
        raise ApiError(500, "update.plan_failed") from exc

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
        409: {"description": "Aucune version sauvegardee a restaurer"},
        415: {"description": "Corps non JSON"},
    },
)
async def rollback_route(body: RollbackRequest, lang: LangQuery = None) -> dict[str, Any]:
    """Remet en place la version sauvegardee a cote de l'executable (.bak)."""
    from ...updater import applier

    if not applier.is_self_updatable():
        raise ApiError(409, msg("api.update_not_packaged"))
    plan = applier.rollback_plan(_detect_current_exe())
    if plan is None:
        raise ApiError(409, "update.no_backup")
    result = applier.rollback(plan)
    status = "ok" if result["status"] == "ok" else "error"
    return {"status": status, "plan": {**plan, "result": result}}
