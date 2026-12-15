"""Commande `domainrecon update`, de bout en bout : seul le réseau est simulé."""

import asyncio
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

import httpx
import pytest

from domainrecon import __main__ as commande
from domainrecon import __version__
from domainrecon.updater import applier, downloader, manifest

ROOT = Path(__file__).resolve().parents[1]
MAGIC = b"MZ" if applier._is_windows() else b"\x7fELF"
NOUVEAU = MAGIC + b"nouvelle version" * 50


@pytest.fixture
def publie(monkeypatch, tmp_path):
    """Publie un manifeste et son binaire ; renvoie l'exécutable installé."""
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp))
    data = {
        "version": "99.0.0",
        "channel": "stable",
        "released_at": "2026-12-20T09:00:00Z",
        "min_from_version": None,
        "download_url": "https://example.invalid/app.exe",
        "sha256": hashlib.sha256(NOUVEAU).hexdigest(),
        "size_bytes": len(NOUVEAU),
        "changelog_url": "https://example.invalid/notes",
    }
    contenu = {"binaire": NOUVEAU}

    async def fetch(url, timeout):
        return json.dumps(data).encode()

    class Flux:
        total = None

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return None

        async def aiter_bytes(self, chunk_size):
            yield contenu["binaire"]

    monkeypatch.setattr(manifest, "_default_fetcher", fetch)
    monkeypatch.setattr(downloader, "_default_opener", lambda url, chunk_size: Flux())
    # Échange immédiat sur toutes les plateformes : le script Windows est détaché.
    monkeypatch.setattr(
        applier, "_apply_windows", lambda plan: applier._apply_posix(plan, launch_after=False)
    )
    exe = tmp_path / "app" / "DomainRecon.exe"
    exe.parent.mkdir()
    exe.write_bytes(b"ancienne version")
    return data, contenu, exe


def test_check(publie, capsys):
    assert commande.main(["update", "--check"]) == 0
    sortie = capsys.readouterr().out
    assert f"{__version__} -> 99.0.0" in sortie and "https://example.invalid/notes" in sortie


def test_check_json(publie, capsys):
    assert commande.main(["update", "--check", "--format", "json"]) == 0
    resultat = json.loads(capsys.readouterr().out)
    assert resultat["update_available"] is True and resultat["latest"] == "99.0.0"


def test_check_deja_a_jour(publie, capsys):
    publie[0]["version"] = __version__
    assert commande.main(["update", "--check"]) == 0
    assert "à jour" in capsys.readouterr().out


def test_check_version_minimale(publie, capsys):
    publie[0]["min_from_version"] = "98.0.0"
    assert commande.main(["update", "--check"]) == 0
    assert "98.0.0" in capsys.readouterr().out


def test_manifeste_invalide_ou_autre_canal(publie, capsys):
    assert commande.main(["update", "--check", "--channel", "beta"]) == 2
    del publie[0]["sha256"]
    assert commande.main(["update", "--check"]) == 2
    assert "indisponible ou invalide" in capsys.readouterr().err


def test_apply_puis_rollback(publie):
    _, _, exe = publie
    assert commande.main(["update", "--apply", "--yes", "--dest", str(exe)]) == 0
    assert exe.read_bytes() == NOUVEAU
    assert exe.with_name(exe.name + ".bak").read_bytes() == b"ancienne version"

    assert commande.main(["update", "--rollback", "--dest", str(exe)]) == 0
    assert exe.read_bytes() == b"ancienne version"
    assert [p.name for p in exe.parent.iterdir()] == [exe.name]
    assert commande.main(["update", "--rollback", "--dest", str(exe)]) == 2


@pytest.mark.parametrize("cas", ["empreinte", "pas un exécutable"])
def test_binaire_refuse_laisse_tout_en_place(publie, cas):
    data, contenu, exe = publie
    contenu["binaire"] = b"PK archive zip"
    if cas != "empreinte":
        data["sha256"] = hashlib.sha256(contenu["binaire"]).hexdigest()
        data["size_bytes"] = len(contenu["binaire"])
    assert commande.main(["update", "--apply", "--yes", "--dest", str(exe)]) == 2
    assert exe.read_bytes() == b"ancienne version"
    assert [p.name for p in exe.parent.iterdir()] == [exe.name]


def test_apply_demande_confirmation(publie, monkeypatch):
    _, _, exe = publie
    monkeypatch.setattr("builtins.input", lambda prompt: "n")
    assert commande.main(["update", "--dest", str(exe)]) == 0
    assert commande.main(["update", "--apply", "--format", "json", "--dest", str(exe)]) == 2
    assert exe.read_bytes() == b"ancienne version"


def test_apply_refuse_hors_portable_monofichier(publie, capsys):
    assert commande.main(["update", "--apply", "--yes"]) == 2
    assert "releases" in capsys.readouterr().err


def test_rollback_sans_sauvegarde_garde_la_version(publie):
    _, _, exe = publie
    assert commande.main(["update", "--apply", "--yes", "--dest", str(exe)]) == 0
    exe.with_name(exe.name + ".bak").unlink()
    assert commande.main(["update", "--rollback", "--dest", str(exe)]) == 2
    assert exe.read_bytes() == NOUVEAU


def test_rollback_ignore_un_plan_depose_dans_le_dossier_temporaire(publie, tmp_path):
    victime, piege = tmp_path / "victime.exe", tmp_path / "piege.exe"
    victime.write_bytes(b"victime")
    piege.write_bytes(b"piege")
    plan = Path(tempfile.gettempdir()) / "domainrecon_update_last_plan.json"
    plan.write_text(json.dumps({"current": str(victime), "backup": str(piege)}), encoding="utf-8")
    assert commande.main(["update", "--rollback"]) == 2
    assert victime.read_bytes() == b"victime"


@pytest.mark.parametrize("depart", ["http://example.invalid/a", "https://example.invalid/a"])
def test_https_exige_redirections_comprises(depart):
    """Une redirection vers http est refusée comme une adresse http directe."""
    vues = []

    def repond(request):
        vues.append(str(request.url))
        return httpx.Response(302, headers={"location": "http://example.invalid/b"})

    async def scenario():
        async with manifest.https_client(5) as client:
            client._transport = httpx.MockTransport(repond)
            client._mounts = {}
            await client.get(depart)

    with pytest.raises(httpx.UnsupportedProtocol):
        asyncio.run(scenario())
    assert all(url.startswith("https://") for url in vues)


def test_script_windows_par_chemins_complets(publie, monkeypatch):
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    exe = publie[2]
    script = Path(applier.write_windows_swap_script(applier.plan_apply(exe, exe.with_name("n.exe"))))
    lignes = script.read_text(encoding="utf-8").splitlines()
    for outil in ("chcp", "ping"):
        (ligne,) = [x for x in lignes if outil in x.lower()]
        assert ligne.startswith('"C:') and "System32" in ligne


def test_exemple_de_manifeste_accepte():
    data = json.loads((ROOT / "docs" / "update-manifest.example.json").read_text(encoding="utf-8"))
    lu = manifest.UpdateManifest.from_mapping(data)
    assert manifest.is_update_available("1.0.0", lu)


def test_adresse_par_canal(monkeypatch):
    monkeypatch.delenv("DOMAINRECON_UPDATE_MANIFEST_URL", raising=False)
    monkeypatch.setenv("DOMAINRECON_UPDATE_MANIFEST_URL_BETA", "https://example.invalid/beta.json")
    assert manifest.manifest_url_for("stable") == manifest.DEFAULT_MANIFEST_URL
    assert manifest.manifest_url_for("beta") == "https://example.invalid/beta.json"


@pytest.mark.skipif(sys.platform != "win32", reason="script .cmd propre à Windows")
def test_echange_windows_reel(tmp_path):
    """Le vrai script détaché, sur un chemin accentué avec % et &."""
    dossier = tmp_path / "é 100%TEMP% & x"
    dossier.mkdir()
    exe, new, backup = (dossier / nom for nom in ("App.exe", "App.exe.new", "App.exe.bak"))
    exe.write_bytes(b"ancienne version")
    shutil.copyfile(Path(os.environ["SystemRoot"]) / "System32" / "HOSTNAME.EXE", new)
    attendu = new.read_bytes()

    resultat = applier.apply_update(applier.plan_apply(exe, new))
    assert resultat["status"] == "scheduled"
    script = Path(resultat["script"])
    limite = time.monotonic() + 30
    while time.monotonic() < limite and (new.exists() or script.exists()):
        time.sleep(0.2)
    assert not script.exists()
    assert exe.read_bytes() == attendu
    assert backup.read_bytes() == b"ancienne version"
