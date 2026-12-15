# =============================================================================
# DomainRecon - Tests de la persistance v2 (migration et enregistrement)
# =============================================================================
# Verifie :
#   1. ensure_v2_columns ajoute les colonnes manquantes et reste idempotente.
#   2. save_scan derive puis ecrit v2_score / v2_findings / v2_stealth quand le
#      module v2_postfrontier a mesure.
#   3. save_scan laisse ces colonnes a NULL quand le module n'a pas tourne.
#   4. Un echec de compute_v2_scoring est journalise mais n'empeche pas
#      l'enregistrement du scan.
#   5. Le champ v2 du schema Pydantic reste optionnel (null ou dict).
# =============================================================================

from __future__ import annotations

import logging
from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine, delete, inspect, text

from domainrecon.api import storage
from domainrecon.api.schemas import ScanResponse
from domainrecon.core.database import Base, SessionLocal, engine
from domainrecon.core.models import Scan, ensure_v2_columns


@pytest.fixture(autouse=True, scope="module")
def _tables_pretes():
    """Table scans creee une fois pour tout le module (idem test_modules_storage)."""
    Base.metadata.create_all(bind=engine)
    yield


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _base_result(domain: str, **overrides) -> dict:
    """Resultat minimal d'un scan tel que l'orchestrateur le passe a save_scan."""
    result = {
        "domain": domain,
        "ip_address": "203.0.113.42",
        "status": "success",
        "scan_duration": 1.0,
        "error_message": None,
    }
    result.update(overrides)
    return result


def _v2_slot(measured: bool = True, findings: list[dict] | None = None, stealth: str | None = "F2") -> dict:
    """Entree result['modules']['v2_postfrontier'] attendue par _derive_v2_columns."""
    return {
        "measured": measured,
        "findings": findings or [],
        "per_family": {},
        "score_impact": {},
        "budget": {},
        "stealth_ceiling": stealth,
    }


@pytest.fixture
def scans_crees():
    """Nettoie les scans crees par le test ; isole la base partagee des autres tests."""
    ids: list[int] = []
    yield ids
    if not ids:
        return
    with SessionLocal() as db:
        db.execute(delete(Scan).where(Scan.id.in_(ids)))
        db.commit()


# ---------------------------------------------------------------------------
# 1. Migration : ensure_v2_columns (idempotente, ajoute 3 colonnes)
# ---------------------------------------------------------------------------


def test_ensure_v2_columns_adds_missing(tmp_path):
    """Table scans sans colonnes v2 : ensure_v2_columns en ajoute 3, puis ne change plus rien."""
    db_path = tmp_path / "legacy.db"
    engine = create_engine(f"sqlite:///{db_path.as_posix()}")
    try:
        # Table scans heritee (avant la v2 postfrontier) : aucune des 3 colonnes.
        with engine.begin() as conn:
            conn.execute(
                text(
                    "CREATE TABLE scans ("
                    "id INTEGER PRIMARY KEY, "
                    "domain TEXT NOT NULL, "
                    "status TEXT NOT NULL DEFAULT 'success', "
                    "scan_timestamp TIMESTAMP NOT NULL"
                    ")"
                )
            )

        before = {col["name"] for col in inspect(engine).get_columns("scans")}
        assert "v2_score" not in before
        assert "v2_findings" not in before
        assert "v2_stealth" not in before

        # Premier appel : ajoute les 3 colonnes.
        ensure_v2_columns(engine)
        after = {col["name"] for col in inspect(engine).get_columns("scans")}
        assert {"v2_score", "v2_findings", "v2_stealth"}.issubset(after)

        # Second appel : idempotent, aucune erreur, aucune colonne doublee.
        ensure_v2_columns(engine)
        final = {col["name"] for col in inspect(engine).get_columns("scans")}
        assert final == after
    finally:
        engine.dispose()


def test_ensure_v2_columns_no_table_is_silent(tmp_path):
    """Pas de table scans : ensure_v2_columns revient sans lever ni journaliser une erreur."""
    db_path = tmp_path / "empty.db"
    engine = create_engine(f"sqlite:///{db_path.as_posix()}")
    try:
        ensure_v2_columns(engine)
        assert "scans" not in inspect(engine).get_table_names()
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# 2. Ecriture : save_scan avec v2_postfrontier
# ---------------------------------------------------------------------------


def test_save_scan_with_v2(scans_crees):
    """modules.v2_postfrontier.measured=True : les 3 colonnes sont ecrites et relues."""
    findings = [
        {
            "module_id": "tls",
            "severity": "medium",
            "code": "WEAK_CIPHER",
            "title": "Chiffrement faible",
        }
    ]
    result = _base_result(
        "v2.persist.example",
        modules={"v2_postfrontier": _v2_slot(measured=True, findings=findings, stealth="F3")},
    )

    scan_id = storage.save_scan(result)
    scans_crees.append(scan_id)

    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        assert scan is not None
        # Score : dict {global, per_family} produit par compute_v2_scoring.
        assert isinstance(scan.v2_score, dict)
        assert "global" in scan.v2_score
        assert "per_family" in scan.v2_score
        # Findings : liste de dicts, finding transmis preserve.
        assert isinstance(scan.v2_findings, list)
        assert len(scan.v2_findings) == 1
        assert scan.v2_findings[0]["code"] == "WEAK_CIPHER"
        # Plafond furtivite transmis tel quel.
        assert scan.v2_stealth == "F3"


# ---------------------------------------------------------------------------
# 3. Ecriture : save_scan sans v2_postfrontier
# ---------------------------------------------------------------------------


def test_save_scan_without_v2(scans_crees):
    """Resultat sans module v2 : les 3 colonnes v2 restent NULL en base."""
    result = _base_result("sans.v2.example")

    scan_id = storage.save_scan(result)
    scans_crees.append(scan_id)

    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        assert scan is not None
        assert scan.v2_score is None
        assert scan.v2_findings is None
        assert scan.v2_stealth is None


def test_save_scan_v2_unmeasured(scans_crees):
    """Module v2 present mais measured=False : les colonnes v2 restent NULL."""
    result = _base_result(
        "unmeasured.v2.example",
        modules={"v2_postfrontier": _v2_slot(measured=False)},
    )

    scan_id = storage.save_scan(result)
    scans_crees.append(scan_id)

    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        assert scan.v2_score is None
        assert scan.v2_findings is None
        assert scan.v2_stealth is None


# ---------------------------------------------------------------------------
# 4. Derivation defaillante : la ligne est tout de meme enregistree
# ---------------------------------------------------------------------------


def test_save_scan_v2_derivation_failure_logs_but_persists(scans_crees, monkeypatch, caplog):
    """compute_v2_scoring qui leve : scan sauve, colonnes v2 a NULL, warning journalise."""

    def _boom(*args, **kwargs):
        raise RuntimeError("boom scoring")

    # _derive_v2_columns importe compute_v2_scoring en interne (import tardif),
    # d'ou le monkeypatch sur le module source.
    monkeypatch.setattr("domainrecon.engine.scoring.compute_v2_scoring", _boom)

    result = _base_result(
        "fail.v2.example",
        modules={
            "v2_postfrontier": _v2_slot(
                measured=True,
                findings=[{"module_id": "dns", "severity": "low", "code": "X"}],
            )
        },
    )

    with caplog.at_level(logging.WARNING, logger="domainrecon.api.storage"):
        scan_id = storage.save_scan(result)
    scans_crees.append(scan_id)

    assert scan_id > 0
    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        assert scan is not None
        assert scan.v2_score is None
        assert scan.v2_findings is None
        assert scan.v2_stealth is None

    # Warning journalise : la trace mentionne la derivation v2.
    assert any("v2" in rec.getMessage().lower() for rec in caplog.records)


# ---------------------------------------------------------------------------
# 5. Schema Pydantic : champ v2 optionnel (dict ou None)
# ---------------------------------------------------------------------------


def _minimal_response_kwargs(**overrides) -> dict:
    """Champs minimaux requis par ScanResponse ; les autres prennent leur defaut."""
    kwargs = {
        "id": 1,
        "domain": "schema.v2.example",
        "scan_timestamp": datetime.now(timezone.utc),
        "status": "success",
    }
    kwargs.update(overrides)
    return kwargs


def test_schema_v2_field_optional():
    """ScanResponse valide avec v2=None (defaut) et avec un dict de scoring."""
    # Sans v2 : v2 vaut None par defaut.
    sans_v2 = ScanResponse.model_validate(_minimal_response_kwargs())
    assert sans_v2.v2 is None

    # Avec v2 : dict libre, conserve tel quel.
    bloc_v2 = {
        "score": {"global": {"score": 72, "grade": "C"}, "per_family": {}},
        "findings": [{"module_id": "tls", "code": "WEAK_CIPHER"}],
        "stealth": "F2",
    }
    avec_v2 = ScanResponse.model_validate(_minimal_response_kwargs(v2=bloc_v2))
    assert isinstance(avec_v2.v2, dict)
    assert avec_v2.v2["stealth"] == "F2"
    assert avec_v2.v2["score"]["global"]["grade"] == "C"
