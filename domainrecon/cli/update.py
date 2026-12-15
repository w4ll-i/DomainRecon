# =============================================================================
# DomainRecon - Ligne de commande : domainrecon update
# =============================================================================
#   domainrecon update --check                  verifie la disponibilite
#   domainrecon update [--apply] [--yes]        telecharge, verifie, applique
#   domainrecon update --rollback               restaure la version precedente
#
# Canal stable par defaut ; --manifest-url force un manifeste local ou miroir.
# L'executable actif est detecte via sys.executable quand sys.frozen est pose
# (livrable portable). Un plan JSON est garde dans TEMP pour permettre un
# retour arriere apres --apply.
#
# Les sous-modules du dossier `updater/` sont importes a la volee pour laisser
# `domainrecon --help` rapide : la decouverte CLI ne charge que ce fichier.
# =============================================================================

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from ._common import CliError, add_lang, info

PLAN_FILE = "domainrecon_update_last_plan.json"


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "update",
        help="verifie, applique ou annule une mise a jour",
        description=(
            "Mise a jour de DomainRecon : interroge un manifeste de version, "
            "telecharge le livrable, verifie son empreinte SHA256 et remplace "
            "l'executable en place. Un plan de retour arriere est conserve."
        ),
    )
    parser.add_argument("--check", action="store_true", help="verifie seulement la disponibilite")
    parser.add_argument(
        "--apply",
        action="store_true",
        help="telecharge et applique la mise a jour (defaut si aucune action n'est demandee)",
    )
    parser.add_argument(
        "--rollback",
        action="store_true",
        help="restaure la version precedente a partir du plan sauvegarde",
    )
    parser.add_argument(
        "--channel",
        choices=("stable", "beta"),
        default="stable",
        help="canal de publication (defaut : stable)",
    )
    parser.add_argument(
        "--manifest-url",
        metavar="URL",
        help="URL du manifeste de version (sinon URL par defaut du canal)",
    )
    parser.add_argument(
        "--dest",
        metavar="PATH",
        help="executable a remplacer (sinon l'executable en cours, dans un livrable)",
    )
    parser.add_argument("-y", "--yes", action="store_true", help="ne demande pas de confirmation")
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="format de sortie (defaut : text)",
    )
    add_lang(parser)
    parser.set_defaults(handler=run)


# --- Petits utilitaires d'affichage ---------------------------------------


def _emit(payload: dict[str, Any], fmt: str) -> None:
    """Ecrit un bloc JSON si demande, sinon rien (le texte est deja imprime)."""
    if fmt == "json":
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2))
        sys.stdout.write("\n")
        sys.stdout.flush()


def _step(fmt: str, text: str) -> None:
    """Trace une etape sur la sortie standard en mode texte, ignoree en JSON."""
    if fmt != "json":
        print(text)


def _confirm(prompt: str) -> bool:
    """Demande une confirmation sur stdin ; renvoie Vrai pour « o » ou « y »."""
    try:
        answer = input(f"{prompt} [o/N] ").strip().lower()
    except EOFError:
        return False
    return answer in ("o", "oui", "y", "yes")


# --- Detection de l'executable --------------------------------------------


def _detect_dest(explicit: str | None) -> Path:
    """Chemin de l'executable a remplacer ; CliError depuis les sources sans --dest."""
    if explicit:
        return Path(explicit).expanduser().resolve()
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve()
    # Hors livrable gele, il n'y a pas d'executable : ne jamais viser le dossier du projet.
    raise CliError("Mise a jour impossible depuis les sources : utilisez git, ou precisez --dest.")


def _plan_path() -> Path:
    return Path(tempfile.gettempdir()) / PLAN_FILE


# --- Chemin principal ------------------------------------------------------


def run(args: argparse.Namespace) -> int:
    fmt = args.format
    if args.rollback:
        return _run_rollback(args, fmt)
    return _run_check_or_apply(args, fmt)


def _run_rollback(args: argparse.Namespace, fmt: str) -> int:
    """Restaure l'executable precedent a partir du plan sauvegarde."""
    path = _plan_path()
    if not path.exists():
        message = f"Aucun plan de retour arriere trouve : {path}"
        if fmt == "json":
            _emit({"action": "rollback", "ok": False, "error": message}, fmt)
        else:
            print(message, file=sys.stderr)
        return 2
    try:
        plan = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CliError(f"Plan illisible ({type(exc).__name__}: {exc})") from exc

    try:
        from ..updater import applier  # import tardif : charge rsync/copy seulement si utile
    except Exception as exc:
        raise CliError(f"Module updater.applier indisponible ({type(exc).__name__}: {exc})") from exc

    _step(fmt, "Retour arriere en cours...")
    try:
        result = applier.rollback(plan)
    except Exception as exc:
        raise CliError(f"Retour arriere echoue ({type(exc).__name__}: {exc})") from exc

    try:
        os.replace(path, path.with_suffix(".done.json"))
    except OSError:
        # Le plan reste en place si on ne peut pas le marquer : sans gravite.
        pass

    if fmt == "json":
        _emit({"action": "rollback", "ok": True, "result": result}, fmt)
    else:
        print(f"Version restauree : {result.get('restored_version', 'inconnue')}")
    return 0


def _run_check_or_apply(args: argparse.Namespace, fmt: str) -> int:
    """Interroge le manifeste puis sort, verifie ou applique selon les options."""
    try:
        from ..updater import manifest as manifest_module
    except Exception as exc:
        raise CliError(f"Module updater.manifest indisponible ({type(exc).__name__}: {exc})") from exc

    from .. import __version__ as current_version

    try:
        remote = manifest_module.fetch_manifest(url=args.manifest_url, channel=args.channel)
    except Exception as exc:
        raise CliError(f"Manifeste inaccessible ({type(exc).__name__}: {exc})") from exc

    try:
        comparison = manifest_module.compare(current_version, remote)
    except Exception as exc:
        raise CliError(f"Comparaison impossible ({type(exc).__name__}: {exc})") from exc

    available = bool(comparison.get("update_available"))
    target_version = comparison.get("latest") or remote.get("version", "?")
    changelog = remote.get("changelog_url") or remote.get("notes_url") or ""

    if not available:
        if fmt == "json":
            _emit(
                {
                    "action": "check",
                    "update_available": False,
                    "current": current_version,
                    "latest": target_version,
                    "channel": args.channel,
                },
                fmt,
            )
        else:
            print("A jour")
        return 0

    if args.check and not args.apply:
        if fmt == "json":
            _emit(
                {
                    "action": "check",
                    "update_available": True,
                    "current": current_version,
                    "latest": target_version,
                    "channel": args.channel,
                    "changelog_url": changelog,
                },
                fmt,
            )
        else:
            print(f"Mise a jour dispo : {target_version} ({changelog})")
        return 0

    # Chemin complet : telechargement, verification, application.
    if not args.yes and fmt != "json":
        if not _confirm(f"Appliquer la mise a jour vers {target_version} ?"):
            print("Mise a jour annulee.")
            return 0

    try:
        from ..updater import applier, downloader
    except Exception as exc:
        raise CliError(f"Modules updater indisponibles ({type(exc).__name__}: {exc})") from exc

    dest = _detect_dest(args.dest)
    asset_url = remote.get("url") or remote.get("download_url")
    expected_sha = remote.get("sha256") or remote.get("hash")
    asset_size = remote.get("size")
    if not asset_url or not expected_sha:
        raise CliError("Manifeste incomplet : champ 'url' ou 'sha256' manquant.")

    _step(fmt, f"Telechargement : {asset_url}")
    try:
        archive = downloader.download(
            url=asset_url,
            expected_sha256=expected_sha,
            expected_size=asset_size,
        )
    except Exception as exc:
        raise CliError(f"Telechargement echoue ({type(exc).__name__}: {exc})") from exc

    _step(fmt, f"Empreinte verifiee : {expected_sha[:16]}...")
    _step(fmt, f"Preparation de la cible : {dest}")

    try:
        plan = applier.plan_apply(
            dest=dest,
            archive_path=Path(archive),
            target_version=target_version,
            current_version=current_version,
            channel=args.channel,
        )
    except Exception as exc:
        raise CliError(f"Plan impossible a construire ({type(exc).__name__}: {exc})") from exc

    plan_path = _plan_path()
    try:
        plan_path.write_text(json.dumps(plan, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError as exc:
        raise CliError(f"Plan impossible a enregistrer dans {plan_path} ({exc})") from exc

    _step(fmt, f"Plan enregistre : {plan_path}")
    _step(fmt, "Application en cours...")

    try:
        result = applier.apply_update(plan)
    except Exception as exc:
        raise CliError(f"Application echouee ({type(exc).__name__}: {exc})") from exc

    if fmt == "json":
        _emit(
            {
                "action": "apply",
                "ok": True,
                "current": current_version,
                "latest": target_version,
                "channel": args.channel,
                "plan": str(plan_path),
                "result": result,
            },
            fmt,
        )
    else:
        print(f"Mise a jour appliquee : {current_version} -> {target_version}")
        hint = result.get("relaunch_hint") if isinstance(result, dict) else None
        if hint:
            info(str(hint))
    return 0


# --- Point d'entree autonome ---------------------------------------------


def main(argv: list[str] | None = None) -> int:
    """python -m domainrecon.cli.update ..."""
    parser = argparse.ArgumentParser(prog="domainrecon update")

    # Reutilise les flags en reconstruisant un parseur equivalent.
    class _Fake:
        def add_parser(self, name, **kwargs):
            return parser

    register(_Fake())
    args = parser.parse_args(argv)
    try:
        return int(run(args) or 0)
    except CliError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return exc.code
    except Exception as exc:  # garde-fou : jamais de trace brute en sortie utilisateur
        print(f"[!] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
