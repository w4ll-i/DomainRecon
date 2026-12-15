# =============================================================================
# DomainRecon - Ligne de commande : domainrecon update
# =============================================================================
#   domainrecon update --check                  vérifie la disponibilité
#   domainrecon update [--apply] [--yes]        télécharge, vérifie, applique
#   domainrecon update --rollback               restaure la version précédente
#
# Seul l'exécutable portable en un seul fichier se remplace lui-même : les autres
# livrables (installeur, zip, .deb) sont des dossiers, avec leurs données ailleurs.
# Un plan JSON est gardé dans le dossier temporaire pour le retour arrière.
#
# Les modules de `updater/` sont importés à la volée, pour que `domainrecon --help`
# reste rapide.
# =============================================================================

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from ._common import CliError, add_lang

PLAN_FILE = "domainrecon_update_last_plan.json"
RELEASES_URL = "https://github.com/w4ll-i/DomainRecon/releases"


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "update",
        help="vérifie, applique ou annule une mise à jour",
        description=(
            "Interroge le manifeste de version, télécharge l'exécutable portable, vérifie son "
            "empreinte SHA256 et le met en place. La version précédente est conservée (--rollback)."
        ),
    )
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--check", action="store_true", help="vérifie seulement la disponibilité")
    action.add_argument(
        "--apply", action="store_true", help="télécharge et applique la mise à jour (action par défaut)"
    )
    action.add_argument("--rollback", action="store_true", help="restaure la version précédente")
    parser.add_argument(
        "--channel",
        choices=("stable", "beta"),
        default="stable",
        help="canal de publication (défaut : stable)",
    )
    parser.add_argument("--manifest-url", metavar="URL", help="URL du manifeste (sinon celle du canal)")
    parser.add_argument(
        "--dest", metavar="FICHIER", help="exécutable à remplacer (sinon l'exécutable portable en cours)"
    )
    parser.add_argument("-y", "--yes", action="store_true", help="ne demande pas de confirmation")
    parser.add_argument(
        "--format", choices=("text", "json"), default="text", help="format de sortie (défaut : text)"
    )
    add_lang(parser)
    parser.set_defaults(handler=run)


def _emit(args: argparse.Namespace, payload: dict[str, Any], text: str) -> None:
    """Résultat sur la sortie standard : JSON ou texte, selon --format."""
    print(json.dumps(payload, ensure_ascii=False, indent=2) if args.format == "json" else text)


def _step(args: argparse.Namespace, text: str) -> None:
    """Étape en cours, en mode texte seulement."""
    if args.format != "json":
        print(text, flush=True)


def _confirm(prompt: str) -> bool:
    try:
        answer = input(f"{prompt} [o/N] ").strip().lower()
    except EOFError:
        return False
    return answer in ("o", "oui", "y", "yes")


def _detect_dest(explicit: str | None) -> Path:
    """Exécutable à remplacer ; CliError si rien ne peut l'être."""
    from ..updater import applier

    if explicit:
        dest = Path(explicit).expanduser().resolve()
        if not dest.is_file():
            raise CliError(f"--dest doit désigner un exécutable existant : {dest}")
        return dest
    if applier.is_self_updatable():
        return Path(sys.executable).resolve()
    raise CliError(
        "Seul l'exécutable portable en un seul fichier se met à jour lui-même. "
        f"Téléchargez la nouvelle version : {RELEASES_URL}"
    )


def _plan_path() -> Path:
    return Path(tempfile.gettempdir()) / PLAN_FILE


def run(args: argparse.Namespace) -> int:
    return _run_rollback(args) if args.rollback else _run_check_or_apply(args)


def _run_rollback(args: argparse.Namespace) -> int:
    from ..updater import applier

    path = _plan_path()
    if not path.exists():
        raise CliError("Aucune mise à jour à annuler.")
    try:
        plan = json.loads(path.read_text(encoding="utf-8"))
        current = plan["current"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise CliError(f"Plan de retour arrière illisible : {path}") from exc

    result = applier.rollback(plan)
    if result["status"] != "ok":
        # Le plan reste en place : le retour arrière peut être retenté.
        raise CliError(f"Retour arrière échoué : {result['error']}")
    path.unlink(missing_ok=True)
    _emit(
        args,
        {"action": "rollback", "ok": True, "current": current},
        f"Version précédente restaurée : {current}",
    )
    return 0


def _run_check_or_apply(args: argparse.Namespace) -> int:
    from .. import __version__ as current
    from ..updater import manifest as manifest_module

    url = args.manifest_url or manifest_module.manifest_url_for(args.channel)
    manifest = asyncio.run(manifest_module.fetch_manifest(url=url))
    if manifest is None:
        raise CliError(f"Manifeste de mise à jour indisponible ou invalide : {url}")
    if not args.manifest_url and manifest.channel != args.channel:
        raise CliError(f"Aucune version publiée sur le canal {args.channel}.")

    available = manifest_module.is_update_available(current, manifest)
    payload = {
        "action": "check",
        "update_available": available,
        "current": current,
        "latest": manifest.version,
        "channel": manifest.channel,
        "changelog_url": manifest.changelog_url,
    }
    if not available:
        if manifest_module.compare_versions(current, manifest.version) < 0:
            text = (
                f"Version {manifest.version} disponible, mais elle demande au moins la "
                f"{manifest.min_from_version} (version actuelle : {current}) : {RELEASES_URL}"
            )
        else:
            text = f"DomainRecon est à jour ({current})."
        _emit(args, payload, text)
        return 0
    if args.check:
        notes = f"\nNotes de version : {manifest.changelog_url}" if manifest.changelog_url else ""
        _emit(args, payload, f"Mise à jour disponible : {current} -> {manifest.version}{notes}")
        return 0
    return _apply(args, current, manifest)


def _apply(args: argparse.Namespace, current: str, manifest: Any) -> int:
    from ..updater import applier, downloader

    dest = _detect_dest(args.dest)
    if not args.yes:
        if args.format == "json":
            raise CliError("--format json ne pose pas de question : ajoutez --yes pour appliquer.")
        if not _confirm(f"Passer de la version {current} à la {manifest.version} ?"):
            print("Mise à jour annulée.")
            return 0

    # À côté de l'exécutable : même volume (renommage atomique), et un dossier protégé
    # en écriture échoue ici, avant d'avoir touché à quoi que ce soit.
    new = dest.with_name(dest.name + ".new")
    _step(args, f"Téléchargement : {manifest.download_url}")
    try:
        download = asyncio.run(downloader.download_update(manifest, new))
    except OSError as exc:
        raise CliError(f"Téléchargement impossible dans {dest.parent} : {exc}") from exc
    if download["status"] != "ok":
        raise CliError(f"Téléchargement refusé : {download['error']}")

    plan_path = _plan_path()
    try:
        applier.check_executable(new)
        plan = applier.plan_apply(dest, new)
        plan_path.write_text(json.dumps(plan, ensure_ascii=False, indent=2), encoding="utf-8")
        result = applier.apply_update(plan, launch_after=False)
        if result["status"] not in ("ok", "scheduled"):
            raise ValueError(result["error"])
    except (OSError, ValueError) as exc:
        new.unlink(missing_ok=True)
        raise CliError(f"Mise à jour non appliquée : {exc}") from exc

    done = result["status"] == "ok"
    _emit(
        args,
        {
            "action": "apply",
            "ok": True,
            "status": result["status"],
            "current": current,
            "latest": manifest.version,
            "dest": os.fspath(dest),
        },
        f"Mise à jour appliquée : {current} -> {manifest.version}"
        if done
        else f"Version {manifest.version} vérifiée : elle remplace la {current} et s'ouvre dans quelques secondes.",
    )
    return 0
