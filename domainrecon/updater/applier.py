"""Application de la mise à jour : plan, swap Windows via .cmd, rename POSIX."""

from __future__ import annotations

import contextlib
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

SwapStrategy = str  # 'windows_batch' | 'atomic'


def _is_windows() -> bool:
    return sys.platform.startswith("win")


def is_self_updatable() -> bool:
    """Vrai dans l'exécutable portable en un seul fichier, le seul qui puisse se remplacer lui-même.

    Les autres livrables sont des dossiers, dont les données sont ailleurs : y poser
    le monofichier ferait repartir l'application sur un historique vide.
    """
    from ..core import paths

    return paths.is_onefile_portable()


def check_executable(path: str | os.PathLike[str]) -> None:
    """ValueError si le fichier n'est pas un exécutable de cette plateforme (archive, page HTML, autre système)."""
    expected = b"MZ" if _is_windows() else b"\x7fELF"
    with open(path, "rb") as handle:
        if handle.read(len(expected)) != expected:
            raise ValueError("le fichier téléchargé n'est pas un exécutable pour ce système")


def plan_apply(
    current_exe: str | os.PathLike[str],
    downloaded_exe: str | os.PathLike[str],
) -> dict[str, Any]:
    """Prépare le plan de swap sans toucher au disque."""
    current = Path(current_exe).resolve()
    if current.is_dir():
        # Renommer un dossier en .bak emporterait tout ce qu'il contient.
        raise ValueError(f"not an executable: {current}")
    new = Path(downloaded_exe).resolve()
    backup = current.with_name(current.name + ".bak")
    strategy: SwapStrategy = "windows_batch" if _is_windows() else "atomic"
    return {
        "current": str(current),
        "new": str(new),
        "backup": str(backup),
        "swap_strategy": strategy,
    }


def _system_dir() -> Path:
    return Path(os.environ.get("SystemRoot") or r"C:\Windows") / "System32"


def write_windows_swap_script(plan: dict[str, Any]) -> str:
    """Écrit un .cmd qui attend, bascule le binaire, relance et s'efface."""
    current = plan["current"]
    new = plan["new"]
    backup = plan["backup"]

    pid = os.getpid()
    tmp_root = tempfile.gettempdir()
    script_path = Path(tmp_root) / f"domainrecon_update_{pid}.cmd"

    # Chemins complets : un ping.exe posé dans le dossier courant ne doit pas être lancé.
    system = _system_dir()

    def quoted(path: object) -> str:
        # Dans un script, % ouvre une variable même entre guillemets.
        return '"' + str(path).replace("%", "%%") + '"'

    # Pause brève pour laisser l'ancien process rendre la main sur le fichier (ping :
    # `timeout` refuse de tourner sans console). Le binaire courant devient la copie
    # .bak ; il est remis en place si le nouveau n'a pas pu être posé.
    lines = [
        "@echo off",
        "setlocal",
        f"{quoted(system / 'chcp.com')} 65001 >nul",
        f"{quoted(system / 'ping.exe')} -n 3 127.0.0.1 >nul",
        f"move /y {quoted(current)} {quoted(backup)} >nul 2>&1",
        f"if not exist {quoted(current)} move /y {quoted(new)} {quoted(current)} >nul 2>&1",
        f"if not exist {quoted(current)} move /y {quoted(backup)} {quoted(current)} >nul 2>&1",
        f'start "" /d {quoted(Path(current).parent)} {quoted(current)}',
        f"(goto) 2>nul & del /f /q {quoted(script_path)}",
        "exit /b 0",
        "",
    ]
    script_path.write_text("\r\n".join(lines), encoding="utf-8")
    return str(script_path)


def apply_update(plan: dict[str, Any], launch_after: bool = True) -> dict[str, Any]:
    """Applique le plan. Windows : script détaché. POSIX : rename en process."""
    strategy = plan.get("swap_strategy")
    try:
        if Path(plan["current"]).is_dir():
            return {"status": "error", "error": f"not an executable: {plan['current']}"}
        if strategy == "windows_batch":
            return _apply_windows(plan)
        if strategy == "atomic":
            return _apply_posix(plan, launch_after=launch_after)
        return {"status": "error", "error": f"unknown strategy: {strategy!r}"}
    except Exception as exc:
        return {"status": "error", "error": repr(exc)}


def rollback_plan(current_exe: str | os.PathLike[str]) -> dict[str, Any] | None:
    """Plan de retour arrière de cet exécutable ; None sans version sauvegardée.

    Déduit de l'exécutable, jamais relu dans un fichier : un plan déposé par un
    autre programme ferait remplacer n'importe quel fichier.
    """
    current = Path(current_exe).resolve()
    backup = current.with_name(current.name + ".bak")
    return {"current": str(current), "backup": str(backup)} if backup.is_file() else None


def rollback(plan: dict[str, Any]) -> dict[str, Any]:
    """Remet le binaire de sauvegarde à la place du courant."""
    current = Path(plan["current"])
    backup = Path(plan["backup"])
    try:
        if not backup.exists():
            return {"status": "error", "error": "no backup to restore"}
        # Windows refuse d'effacer un exécutable en cours, mais accepte de le renommer :
        # écarté, puis remis en place si la sauvegarde ne peut pas être posée.
        aside = current.with_name(current.name + ".old")
        moved = current.exists()
        if moved:
            os.replace(current, aside)
        try:
            os.replace(backup, current)
        except OSError:
            if moved:
                os.replace(aside, current)
            raise
        # Encore en cours d'exécution : il sera écrasé au prochain retour arrière.
        with contextlib.suppress(OSError):
            aside.unlink(missing_ok=True)
        return {"status": "ok", "error": None}
    except Exception as exc:
        return {"status": "error", "error": repr(exc)}


# --- stratégies internes ---------------------------------------------------


def _apply_windows(plan: dict[str, Any]) -> dict[str, Any]:
    script = write_windows_swap_script(plan)

    # Le script survit à ce processus. Console masquée plutôt qu'absente (DETACHED_PROCESS) :
    # sans console, chcp échoue et un chemin accentué est mal lu.
    CREATE_NEW_PROCESS_GROUP = 0x00000200
    CREATE_NO_WINDOW = 0x08000000
    flags = CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW

    subprocess.Popen(
        [str(_system_dir() / "cmd.exe"), "/d", "/c", script],
        cwd=_system_dir(),
        # Sans cela, le monofichier relancé se croirait l'enfant de celui-ci et
        # chercherait ses fichiers dans un dossier temporaire déjà effacé.
        env={**os.environ, "PYINSTALLER_RESET_ENVIRONMENT": "1"},
        creationflags=flags,
        close_fds=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return {"status": "scheduled", "error": None, "script": script}


def _apply_posix(plan: dict[str, Any], launch_after: bool) -> dict[str, Any]:
    current = Path(plan["current"])
    new = Path(plan["new"])
    backup = Path(plan["backup"])

    if not new.exists():
        return {"status": "error", "error": f"new binary missing: {new}"}

    # Backup du courant s'il existe.
    if current.exists():
        if backup.exists():
            try:
                backup.unlink()
            except OSError:
                pass
        os.replace(current, backup)

    # Rename atomique du nouveau binaire à la place du courant.
    os.replace(new, current)

    # Bit d'exécution pour le propriétaire + groupe + autres.
    try:
        mode = os.stat(current).st_mode
        os.chmod(current, mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError:
        pass

    if launch_after:
        # Remplace le process courant par le nouveau binaire.
        os.execv(str(current), [str(current)])

    return {"status": "ok", "error": None}
