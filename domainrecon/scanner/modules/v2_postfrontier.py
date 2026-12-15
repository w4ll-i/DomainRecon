"""Module scanner v2_postfrontier.

Passerelle vers le moteur v2 (DAG post-frontier). Charge la pile lourde
seulement si le module est effectivement lance. Le resultat agrege est
retourne tel quel : « measured », « findings », « per_family »,
« score_impact », « budget », « stealth_ceiling ».
"""

from __future__ import annotations

import asyncio

from ...i18n import msg
from ..registry import ModuleSpec, ScanContext


async def run_v2_meta(context: ScanContext) -> dict:
    """Lance le DAG v2 sur la cible et renvoie son resultat agrege."""
    # Fermeture : pas d'adresse resolue, on ne tente rien.
    if context.ip_address is None:
        from ..errors import ModuleSkipped

        raise ModuleSkipped("v2.no_address")

    # Imports differes : le poids du moteur ne charge que sur execution.
    try:
        from ...engine.bridge import resolve_stealth_ceiling, run_v2_dag
    except Exception as exc:  # pragma: no cover - pont absent ou casse
        from ..errors import ModuleError

        raise ModuleError(_engine_failed_message(exc)) from exc

    try:
        stealth = resolve_stealth_ceiling(context)
        result = await run_v2_dag(context, stealth, seed=42, lang="fr")
    except asyncio.CancelledError:
        # Jamais avale : la coupure doit remonter.
        raise
    except Exception as exc:
        from ..errors import ModuleError

        raise ModuleError(_engine_failed_message(exc)) from exc

    if not isinstance(result, dict):
        from ..errors import ModuleError

        raise ModuleError(_engine_failed_message(None))
    # Le contrat des modules exige une cle "error" dans le dict de resultat
    # (contrat modules, §7) : None quand la mesure a abouti.
    result.setdefault("error", None)
    return result


def _engine_failed_message(exc: BaseException | None) -> object:
    """Message i18n « v2.engine_failed » si disponible, sinon un texte court.

    Jamais de stack-trace, jamais le contenu d'un secret.
    """
    try:
        message = msg("v2.engine_failed")
    except Exception:
        message = None
    if message is not None:
        return message
    if exc is None:
        return "Moteur v2 : resultat invalide."
    name = type(exc).__name__
    return f"Moteur v2 : echec ({name})."


def _skip_reason(context: ScanContext) -> object | None:
    """Pas d'adresse resolue : le DAG n'a rien a sonder.

    Egalement saute quand le contexte porte un client HTTP simule (tests
    de contrat hors ligne) : le moteur v2 utilise des sockets brutes qui
    ne passent pas par le client HTTP, et le harnais exige zero tentative
    reelle.
    """
    if context.ip_address is None:
        return msg("orchestrator.no_address")
    http = getattr(context, "http", None)
    if http is not None:
        try:
            import httpx

            transport = getattr(http, "_transport", None)
            if isinstance(transport, httpx.MockTransport):
                return msg("v2.test_harness")
        except Exception:
            pass
    return None


SPEC = ModuleSpec(
    name="v2_postfrontier",
    family="reputation",
    category="sensible",
    run=run_v2_meta,
    wave=3,
    timeout=900.0,
    skip_reason=_skip_reason,
    quick=False,
    optional=True,
    order=2000,
    verdict=False,
)
