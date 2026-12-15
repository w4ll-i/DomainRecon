"""Application de la mise à jour : plan, swap Windows via .cmd, rename POSIX."""

from __future__ import annotations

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


def is_packaged() -> bool:
    """Vrai dans un livrable (exécutable gelé). Depuis les sources, il n'y a pas d'exécutable à remplacer."""
    return bool(getattr(sys, "frozen", False))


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


def write_windows_swap_script(plan: dict[str, Any]) -> str:
    """Écrit un .cmd qui attend, bascule le binaire, relance et s'efface."""
    current = plan["current"]
    new = plan["new"]
    backup = plan["backup"]

    pid = os.getpid()
    tmp_root = tempfile.gettempdir()
    script_path = Path(tmp_root) / f"domainrecon_update_{pid}.cmd"

    # Pause brève pour laisser l'ancien process rendre la main sur le fichier.
    # Les 'move' remplacent le binaire courant par la nouvelle version et
    # conservent une copie .bak pour un rollback manuel si besoin.
    lines = [
        "@echo off",
        "setlocal",
        ">nul timeout /t 1 /nobreak",
        f'if exist "{backup}" del /f /q "{backup}" >nul 2>&1',
        f'move /y "{current}" "{backup}" >nul 2>&1',
        f'move /y "{new}" "{current}" >nul 2>&1',
        f'start "" "{current}"',
        f'(goto) 2>nul & del /f /q "{script_path}"',
        "exit /b 0",
        "",
    ]
    script_path.write_text("\r\n".join(lines), encoding="ascii")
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


def rollback(plan: dict[str, Any]) -> dict[str, Any]:
    """Remet le binaire de sauvegarde à la place du courant."""
    current = Path(plan["current"])
    backup = Path(plan["backup"])
    try:
        if not backup.exists():
            return {"status": "error", "error": "no backup to restore"}
        # Évite une erreur si current existe encore (nouveau binaire corrompu, par ex.).
        if current.exists():
            try:
                current.unlink()
            except OSError:
                pass
        os.replace(backup, current)
        return {"status": "ok", "error": None}
    except Exception as exc:
        return {"status": "error", "error": repr(exc)}


# --- stratégies internes ---------------------------------------------------


def _apply_windows(plan: dict[str, Any]) -> dict[str, Any]:
    script = write_windows_swap_script(plan)

    # Flags pour détacher complètement le process de swap.
    CREATE_NEW_PROCESS_GROUP = 0x00000200
    DETACHED_PROCESS = 0x00000008
    flags = CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS

    subprocess.Popen(
        ["cmd.exe", "/c", script],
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
