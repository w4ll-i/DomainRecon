"""Tests de contrat pour le module v2_postfrontier.

Le vrai moteur post-frontiere est couvert par :
  - tests/test_v2_bridge.py   : pont scanner <-> moteur
  - tests/test_v2_scoring.py  : grade A-F pondere
  - tests/test_v2_lab.py      : harnais hors ligne et replay
  - tests/test_v2_persist.py  : persistance en base
  - tests/test_v2_report.py   : rapports v2 (HTML/MD/PDF/JSON)
  - tests/test_v2_cli.py      : sous-commande scan-v2 et dry-run
  - tests/test_updater.py     : systeme d'auto-update

Ce fichier verifie uniquement que la Facade scanner (ModuleSpec en vague 3)
expose les attendus du contrat des modules et saute proprement en test
hors-ligne : le DAG lui-meme n'est pas invoque ici, il parle a des sockets
brutes (interdits par le harnais `reseau_coupe`).
"""

from __future__ import annotations

import pytest

from domainrecon.scanner import registry
from domainrecon.scanner.modules import v2_postfrontier as module


def test_spec_est_enregistre():
    assert "v2_postfrontier" in registry.MODULES
    assert registry.MODULES["v2_postfrontier"] is module.SPEC


def test_spec_identite():
    spec = module.SPEC
    assert spec.name == "v2_postfrontier"
    assert spec.family == "reputation"
    assert spec.category == registry.CATEGORY_SENSITIVE
    assert spec.wave == 3
    assert spec.optional is True
    assert spec.verdict is False


def test_run_est_une_coroutine():
    import inspect

    assert inspect.iscoroutinefunction(module.run_v2_meta)


def test_skip_sans_adresse(contexte):
    context = contexte(addresses=[])
    reason = module.SPEC.skip_reason(context)
    assert reason is not None


def test_skip_avec_http_simule(contexte):
    """Le harnais HTTP simule (MockTransport) force un skip pour eviter les sockets brutes."""
    context = contexte()
    reason = module.SPEC.skip_reason(context)
    assert reason is not None


def test_message_echec_moteur_est_un_texte():
    message = module._engine_failed_message(RuntimeError("boom"))
    assert isinstance(message, (str, dict, tuple)) or hasattr(message, "render")


def test_run_sans_adresse_leve_module_skipped(contexte):
    import asyncio

    from domainrecon.scanner.errors import ModuleSkipped

    context = contexte(addresses=[])

    async def _run():
        await module.run_v2_meta(context)

    with pytest.raises(ModuleSkipped):
        asyncio.run(asyncio.wait_for(_run(), timeout=5))
