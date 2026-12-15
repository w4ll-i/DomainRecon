"""Tests de la sous-commande ligne de commande `domainrecon scan-v2`.

Verifie :
- l'enregistrement de la commande dans le parseur global,
- la trajectoire dry-run sans trafic reseau (budget rendu en JSON),
- le refus de F3+ sans la declaration --authorized.

Les tests remplacent les points IO (resolution DNS, estimation budget) par
des stubs deterministes. Aucun paquet n'est emis.
"""

from __future__ import annotations

import argparse

from domainrecon import cli
from domainrecon.cli import scan_v2

# ---------------------------------------------------------------------------
# Namespace mock : evite d'invoquer argparse pour composer les tests.
# ---------------------------------------------------------------------------


def _default_args(**overrides) -> argparse.Namespace:
    """Namespace par defaut d'un `scan-v2 example.test`.

    Les tests surchargent les champs utiles (stealth, authorized, dry_run,
    format) via `overrides`.
    """
    defaults = dict(
        domain="example.test",
        stealth="F2",
        seed=42,
        authorized=False,
        dry_run=False,
        modules=None,
        format="text",
        output=None,
        lang="fr",
    )
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


# ---------------------------------------------------------------------------
# 1. scan-v2 est bien enregistre dans le parseur
# ---------------------------------------------------------------------------


def test_scan_v2_registers():
    """`scan-v2` apparait parmi les sous-commandes exposees."""
    assert "scan-v2" in cli.command_names()
    parser = cli.build_parser()
    # Verifie aussi que le parseur accepte scan-v2 avec un domaine.
    args = parser.parse_args(["scan-v2", "example.test"])
    assert args.command == "scan-v2"
    assert args.domain == "example.test"


# ---------------------------------------------------------------------------
# 2. Dry-run : budget sans trafic reseau
# ---------------------------------------------------------------------------


def test_scan_v2_dry_run_no_network(monkeypatch, capsys):
    """--dry-run sort un JSON contenant active_modules et total_packets.

    Resolution DNS et estimation du budget remplacees par des stubs
    deterministes : aucun paquet reseau n'est emis.
    """
    # Stub de resolution DNS : evite socket.getaddrinfo.
    monkeypatch.setattr(
        scan_v2,
        "_resolve_addresses",
        lambda domain: ["203.0.113.1"],
    )

    # Stub du budget : la fonction est importee dynamiquement dans run()
    # depuis domainrecon.engine.scheduler ; patcher l'attribut du module
    # suffit car l'import local le relit a chaque appel.
    deterministic_budget = {
        "active_modules": 7,
        "total_packets": 42,
        "total_ms": 100,
        "stealth_ceiling": "F2",
        "seed": 42,
    }
    from domainrecon.engine import scheduler as _scheduler

    monkeypatch.setattr(
        _scheduler,
        "estimate_budget",
        lambda scheduler, stealth: dict(deterministic_budget),
    )

    # Stub de securite : build_engine_context ne doit pas etre invoque
    # en dry-run, mais on le remplace quand meme en cas de regression.
    from domainrecon.engine import bridge as _bridge

    async def _fake_build_ctx(*args, **kwargs):  # pragma: no cover - garde
        raise AssertionError("build_engine_context ne doit pas tourner en dry-run")

    monkeypatch.setattr(_bridge, "build_engine_context", _fake_build_ctx)

    args = _default_args(dry_run=True, format="json")
    exit_code = scan_v2.run(args)

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "active_modules" in captured.out
    assert "total_packets" in captured.out
    assert "42" in captured.out


# ---------------------------------------------------------------------------
# 3. F3+ exige --authorized
# ---------------------------------------------------------------------------


def test_scan_v2_requires_authorized_for_F3_plus(monkeypatch, capsys):
    """F4 sans --authorized sort en 2 et mentionne --authorized sur stderr."""

    # Garde : aucune resolution DNS ne doit etre tentee (le refus doit
    # intervenir avant toute IO).
    def _should_not_resolve(domain):  # pragma: no cover - garde
        raise AssertionError("resolve_addresses ne doit pas tourner avant le refus F3+")

    monkeypatch.setattr(scan_v2, "_resolve_addresses", _should_not_resolve)

    args = _default_args(stealth="F4", authorized=False)
    exit_code = scan_v2.run(args)

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "--authorized" in captured.err
