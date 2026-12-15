"""Plafond de furtivité de POST /api/scans, et garde-fous de la mise à jour hors livrable."""

import asyncio
import sys

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from domainrecon.api.app import app
from domainrecon.api.jobs import JobManager, plan_scan
from domainrecon.api.routes.jobs import precheck_plan
from domainrecon.api.schemas import ScanJobRequest
from domainrecon.cli import update as cli_update
from domainrecon.cli._common import CliError
from domainrecon.engine import bridge
from domainrecon.engine.core import StealthLevel
from domainrecon.scanner import orchestrator
from domainrecon.scanner.modules import v2_postfrontier
from domainrecon.scanner.registry import ScanContext
from domainrecon.updater import applier, manifest


def _lance(plan) -> dict:
    """Arguments reçus par le scanner pour ce plan."""
    recus: dict = {}

    async def runner(domain, **kwargs):
        recus.update(kwargs)
        return {"domain": domain}

    async def scenario():
        jobs = JobManager(1, runner=runner, saver=lambda result: 1)
        job = jobs.start("example.com", plan=plan)
        await jobs.wait(job.id, 5)
        assert job.status == "done"

    asyncio.run(scenario())
    return recus


def test_stealth_de_la_requete_jusqu_au_scanner(monkeypatch):
    monkeypatch.setattr("domainrecon.api.routes.jobs.load_secrets", lambda: {})
    body = ScanJobRequest(
        domain="example.com",
        profile="personnalise",
        selected=["v2_postfrontier"],
        authorized_target=True,
        stealth="F0",
    )
    plan = asyncio.run(precheck_plan(body))
    assert plan.stealth == "F0"
    assert _lance(plan)["stealth_ceiling"] == "F0"


def test_sans_stealth_le_defaut_est_laisse_au_moteur():
    assert "stealth_ceiling" not in _lance(plan_scan())


@pytest.mark.parametrize("valeur", ["F6", "f0", "", 0])
def test_stealth_invalide_refuse(valeur):
    with pytest.raises(ValidationError):
        ScanJobRequest(domain="example.com", stealth=valeur)


def test_orchestrateur_pose_le_plafond_dans_le_contexte(monkeypatch):
    class Arret(Exception):
        pass

    vus = []

    async def resolution(domain):
        return ["93.184.216.34"], False

    async def vagues(specs, context, *args):
        vus.append(context.stealth_ceiling)
        raise Arret

    monkeypatch.setattr(orchestrator, "_resolve_target", resolution)
    monkeypatch.setattr(orchestrator, "_run_waves", vagues)
    with pytest.raises(Arret):
        asyncio.run(orchestrator.perform_full_scan("example.com", stealth_ceiling="F0"))
    assert vus == ["F0"]


@pytest.mark.parametrize(
    ("choisi", "attendu"), [("F0", StealthLevel.F0_PASSIVE), (None, StealthLevel.F4_ACTIVE)]
)
def test_le_module_v2_applique_le_plafond_du_scan(monkeypatch, choisi, attendu):
    monkeypatch.setenv("DOMAINRECON_V2_STEALTH", "F4")
    vus = []

    async def dag(context, stealth, **kwargs):
        vus.append(stealth)
        return {"measured": False}

    monkeypatch.setattr(bridge, "run_v2_dag", dag)
    context = ScanContext(domain="example.com", addresses=["93.184.216.34"], stealth_ceiling=choisi)
    asyncio.run(v2_postfrontier.run_v2_meta(context))
    assert vus == [attendu]


def test_apply_refuse_hors_portable_monofichier(monkeypatch):
    async def interdit(*args, **kwargs):
        raise AssertionError("aucun téléchargement attendu")

    monkeypatch.setattr(manifest, "fetch_manifest", interdit)
    monkeypatch.delattr(sys, "frozen", raising=False)
    with TestClient(app, base_url="http://localhost", client=("127.0.0.1", 50000)) as client:
        response = client.post("/api/update/apply", json={"yes": True})
    assert response.status_code == 409, response.text
    assert response.json()["code"] == "api.update_not_packaged"


def test_cli_sans_dest_refuse_depuis_les_sources(monkeypatch):
    monkeypatch.delattr(sys, "frozen", raising=False)
    with pytest.raises(CliError):
        cli_update._detect_dest(None)


def test_un_dossier_n_est_jamais_remplace(tmp_path):
    projet = tmp_path / "projet"
    projet.mkdir()
    nouveau = tmp_path / "nouveau.exe"
    nouveau.write_bytes(b"x")
    with pytest.raises(ValueError):
        applier.plan_apply(projet, nouveau)
    for strategie in ("atomic", "windows_batch"):
        plan = {
            "current": str(projet),
            "new": str(nouveau),
            "backup": str(tmp_path / "projet.bak"),
            "swap_strategy": strategie,
        }
        assert applier.apply_update(plan)["status"] == "error"
    assert projet.is_dir() and nouveau.exists()
