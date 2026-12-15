"""Pont entre l'orchestrateur par vagues (scanner.*) et le moteur DAG v2.

Expose les helpers qui traduisent StealthLevel, construisent un
EngineScanContext a partir d'un ScannerScanContext, resolvent dynamiquement
les coroutines des modules v2, agregent les Findings et compilent un resultat
compatible avec les ModuleSpec du scanner historique.

Deterministe : pas de time.time() dans les chemins calcules. Fail closed :
toute import ou lookup qui echoue retombe sur un skip trace, jamais une
exception propagee hors du bridge.
"""
from __future__ import annotations

import importlib
import os
from collections.abc import Awaitable, Callable
from typing import Any

from .core import StealthLevel
from .scheduler import (
    DEFAULT_REGISTRY,
    DAGScheduler,
    ModuleRegistry,
    calibrate_baseline,
    estimate_budget,
)
from .scheduler import (
    ScanContext as EngineScanContext,
)

# ---------------------------------------------------------------------------
# Tables de correspondance : familles v2 -> familles scanner, severite -> poids
# ---------------------------------------------------------------------------

V2_TO_SCANNER_FAMILY: dict[str, str] = {
    "net": "network",
    "cloud": "network",
    "time": "network",
    "tls": "tls",
    "dns": "dns",
    "web": "web",
    "client": "web",
    "mail": "email",
    "corr": "reputation",
    "identity": "identity",
}


SEVERITY_WEIGHT: dict[str, int] = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 3,
    "HIGH": 6,
    "CRITICAL": 10,
}


# ---------------------------------------------------------------------------
# Parsing de StealthLevel depuis chaine ou entier
# ---------------------------------------------------------------------------

_STEALTH_STRING_MAP: dict[str, StealthLevel] = {
    "F0": StealthLevel.F0_PASSIVE,
    "F1": StealthLevel.F1_QUASI_PASSIVE,
    "F2": StealthLevel.F2_LIGHT,
    "F3": StealthLevel.F3_MEASURED,
    "F4": StealthLevel.F4_ACTIVE,
    "F5": StealthLevel.F5_INTRUSIVE,
}


_STEALTH_INT_MAP: dict[int, StealthLevel] = {
    0: StealthLevel.F0_PASSIVE,
    1: StealthLevel.F1_QUASI_PASSIVE,
    2: StealthLevel.F2_LIGHT,
    3: StealthLevel.F3_MEASURED,
    4: StealthLevel.F4_ACTIVE,
    5: StealthLevel.F5_INTRUSIVE,
}


def STEALTH_FROM_STRING(value: Any) -> StealthLevel:
    """Convertit une valeur libre vers un StealthLevel. Defaut : F2_LIGHT.

    Accepte "F0".."F5" (toute casse), un entier 0..5, un StealthLevel direct,
    ou None. Toute entree invalide retombe sur F2.
    """
    if isinstance(value, StealthLevel):
        return value
    if value is None:
        return StealthLevel.F2_LIGHT
    if isinstance(value, bool):
        return StealthLevel.F2_LIGHT
    if isinstance(value, int):
        return _STEALTH_INT_MAP.get(value, StealthLevel.F2_LIGHT)
    if isinstance(value, str):
        key = value.strip().upper()
        if key in _STEALTH_STRING_MAP:
            return _STEALTH_STRING_MAP[key]
        if key.isdigit():
            try:
                return _STEALTH_INT_MAP.get(int(key), StealthLevel.F2_LIGHT)
            except ValueError:
                return StealthLevel.F2_LIGHT
    return StealthLevel.F2_LIGHT


def resolve_stealth_ceiling(
    settings: Any = None,
    env: dict[str, str] | None = None,
) -> StealthLevel:
    """Resout le plafond de furtivite depuis settings, env, puis defaut.

    Priorite : settings.stealth_ceiling > env/os.environ > F2_LIGHT.
    """
    if settings is not None:
        candidate = getattr(settings, "stealth_ceiling", None)
        if candidate is not None:
            return STEALTH_FROM_STRING(candidate)
    source = env if env is not None else os.environ
    raw = source.get("DOMAINRECON_V2_STEALTH")
    if raw is None:
        return StealthLevel.F2_LIGHT
    return STEALTH_FROM_STRING(raw)


# ---------------------------------------------------------------------------
# Construction du contexte moteur depuis le contexte scanner
# ---------------------------------------------------------------------------

async def build_engine_context(
    scanner_ctx: Any,
    stealth: StealthLevel,
    seed: int = 42,
) -> EngineScanContext:
    """Fabrique un EngineScanContext a partir d'un ScannerScanContext.

    Separe les addresses en A/AAAA selon la presence de ':', calibre la
    ligne de base reseau, et pre-alloue les controleurs AIMD par IP cible.
    """
    addresses = list(getattr(scanner_ctx, "addresses", []) or [])
    a_records = [ip for ip in addresses if ":" not in ip]
    aaaa_records = [ip for ip in addresses if ":" in ip]

    engine_ctx = EngineScanContext(
        target_domain=getattr(scanner_ctx, "domain", ""),
        stealth_ceiling=stealth,
        target_ips=list(addresses),
        resolved={"A": a_records, "AAAA": aaaa_records},
        seed=seed,
    )
    engine_ctx.baseline = await calibrate_baseline(seed=seed)
    for ip in addresses:
        engine_ctx.aimd_for(ip)
    return engine_ctx


# ---------------------------------------------------------------------------
# Serialisation d'un Finding v2 vers dict scanner-friendly
# ---------------------------------------------------------------------------

def _bilingual_pick(obj: Any, lang: str) -> Any:
    """Retourne la variante langue d'un BilingualText, fallback vers fr."""
    if obj is None:
        return ""
    value = getattr(obj, lang, None)
    if value is not None:
        return value
    return getattr(obj, "fr", "")


def finding_to_result_dict(finding: Any, lang: str = "fr") -> dict[str, Any]:
    """Serialise un Finding en dict stable pour la couche scanner."""
    evidence = getattr(finding, "evidence", None)
    evidence_payload: Any = None
    if evidence is not None:
        try:
            evidence_payload = evidence.to_replay_dict()
        except Exception:
            evidence_payload = None

    remediation = getattr(finding, "remediation", None)
    remediation_payload: dict[str, Any] = {
        "explanation": "",
        "steps": "",
        "config_snippet": "",
        "doc_url": "",
    }
    if remediation is not None:
        remediation_payload = {
            "explanation": _bilingual_pick(
                getattr(remediation, "explanation", None), lang
            ),
            "steps": _bilingual_pick(getattr(remediation, "steps", None), lang),
            "config_snippet": getattr(remediation, "config_snippet", ""),
            "doc_url": getattr(remediation, "doc_url", ""),
        }

    return {
        "module_id": getattr(finding, "module_id", ""),
        "finding_id": getattr(finding, "finding_id", ""),
        "severity": getattr(finding, "severity", "INFO"),
        "title": _bilingual_pick(getattr(finding, "title", None), lang),
        "score_impact": int(getattr(finding, "score_impact", 0) or 0),
        "evidence": evidence_payload,
        "remediation": remediation_payload,
    }


# ---------------------------------------------------------------------------
# Groupement par famille scanner
# ---------------------------------------------------------------------------

def group_findings_by_scanner_family(
    findings: list[Any],
    registry: ModuleRegistry | None,
) -> dict[str, list[Any]]:
    """Regroupe les findings par famille scanner via lookup registry.

    Un module inconnu ou un registry absent retombe sur la famille 'reputation'
    pour conserver la trace sans perdre le finding.
    """
    grouped: dict[str, list[Any]] = {}
    for finding in findings:
        module_id = getattr(finding, "module_id", "")
        v2_family = "corr"
        if registry is not None:
            spec = registry.get(module_id) if module_id else None
            if spec is not None:
                v2_family = spec.family
        scanner_family = V2_TO_SCANNER_FAMILY.get(v2_family, "reputation")
        grouped.setdefault(scanner_family, []).append(finding)
    return grouped


# ---------------------------------------------------------------------------
# Agregation des impacts de score
# ---------------------------------------------------------------------------

def aggregate_score_impact(findings: list[Any]) -> int:
    """Somme les score_impact des findings, plancher a -100.

    Les score_impact v2 sont negatifs. Le plancher evite qu'un run bruite
    pousse le score final sous zero quand il est ajoute a une base de 100.
    """
    total = 0
    for finding in findings:
        try:
            total += int(getattr(finding, "score_impact", 0) or 0)
        except (TypeError, ValueError):
            continue
    if total < -100:
        return -100
    return total


# ---------------------------------------------------------------------------
# Compilation d'un resultat compatible scanner
# ---------------------------------------------------------------------------

def compile_v2_result(
    findings: list[Any],
    registry: ModuleRegistry | None,
    lang: str = "fr",
    budget: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compile le dict renvoye par la vague scanner-v2.

    Toujours measured=True : l'absence de findings signifie que les modules
    n'ont rien signale, pas que la mesure a echoue (les erreurs individuelles
    sont capturees cote scheduler et ne remontent pas ici).
    """
    grouped = group_findings_by_scanner_family(findings, registry)
    per_family = {family: len(items) for family, items in grouped.items()}
    stealth_label = ""
    if budget is not None:
        stealth_label = str(budget.get("stealth_ceiling", "") or "")
    return {
        "measured": True,
        "findings": [finding_to_result_dict(f, lang) for f in findings],
        "per_family": per_family,
        "score_impact": aggregate_score_impact(findings),
        "budget": dict(budget or {}),
        "stealth_ceiling": stealth_label,
    }


# ---------------------------------------------------------------------------
# Resolution dynamique des coroutines v2
# ---------------------------------------------------------------------------

# Alias de nom de fichier -> module Python reel. Les callable_name des specs
# emploient des noms courts ("dns_wire", "mail_probe", ...) qui ne mappent
# pas 1:1 avec les fichiers de domainrecon/modules_v2. Toute entree absente
# ici est tentee telle quelle, puis marquee skipped_import si elle manque.
_V2_FILE_ALIASES: dict[str, str] = {
    "net_transport": "net_transport",
    "tls_lab": "tls_quic_lab",
    "dns_wire": "dns_authoritative",
    "web_fp": "web_lab",
    "mail_probe": "mail_security",
    "correlate": "corr_hunter",
}


_V2_PACKAGE = "domainrecon.modules_v2"


ModuleCallable = Callable[[Any], Awaitable[list[Any]]]


def _parse_callable_name(callable_name: str) -> tuple[str, str]:
    """Decoupe '<fichier>.<fonction>' en (fichier, fonction).

    Entree malformee retombe sur ('', '') et sera traitee comme un skip.
    """
    if not callable_name or "." not in callable_name:
        return "", ""
    file_part, _, func_part = callable_name.partition(".")
    return file_part.strip(), func_part.strip()


def _resolve_callable(
    callable_name: str,
    module_cache: dict[str, Any],
    skipped_imports: set[str],
) -> ModuleCallable | None:
    """Resout un callable v2. None si introuvable, trace les manquants."""
    file_part, func_part = _parse_callable_name(callable_name)
    if not file_part or not func_part:
        return None
    real_module = _V2_FILE_ALIASES.get(file_part, file_part)
    if real_module in skipped_imports:
        return None
    module_obj = module_cache.get(real_module)
    if module_obj is None:
        try:
            module_obj = importlib.import_module(f"{_V2_PACKAGE}.{real_module}")
        except ImportError:
            skipped_imports.add(real_module)
            return None
        except Exception:
            # Fail closed : toute erreur d'import non-ImportError (SyntaxError,
            # erreur a l'import des deps internes) est traitee comme un skip.
            skipped_imports.add(real_module)
            return None
        module_cache[real_module] = module_obj
    func = getattr(module_obj, func_part, None)
    if func is None or not callable(func):
        return None
    return func  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# Filtrage du registre
# ---------------------------------------------------------------------------

def _filter_registry(
    base_registry: ModuleRegistry,
    module_filter: tuple[str, ...] | None,
) -> ModuleRegistry:
    """Copie filtree du registre : conserve seulement les module_ids demandes."""
    if module_filter is None:
        return base_registry
    allowed = {mid for mid in module_filter if mid}
    filtered = ModuleRegistry()
    for spec in base_registry.all_specs():
        if spec.module_id in allowed:
            filtered.register(spec)
    return filtered


# ---------------------------------------------------------------------------
# Entree principale : execution complete du DAG v2
# ---------------------------------------------------------------------------

async def run_v2_dag(
    scanner_ctx: Any,
    stealth: StealthLevel,
    seed: int = 42,
    lang: str = "fr",
    module_filter: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Pilote complet : contexte, callables, budget, execution, compilation.

    Les imports manquants cote modules_v2 sont captures silencieusement et
    recenses dans budget["skipped_import"] pour diagnostic. L'execution ne
    leve jamais : les exceptions internes au scheduler sont deja absorbees.
    """
    engine_ctx = await build_engine_context(scanner_ctx, stealth, seed=seed)
    registry = _filter_registry(DEFAULT_REGISTRY, module_filter)

    module_cache: dict[str, Any] = {}
    skipped_imports: set[str] = set()
    callables: dict[str, ModuleCallable] = {}
    for spec in registry.all_specs():
        resolved = _resolve_callable(
            spec.callable_name, module_cache, skipped_imports
        )
        if resolved is not None:
            callables[spec.module_id] = resolved

    scheduler = DAGScheduler(registry, engine_ctx, callables)
    budget: dict[str, Any] = dict(estimate_budget(scheduler, stealth))
    budget["stealth_ceiling"] = stealth.name
    budget["seed"] = seed
    budget["skipped_import"] = sorted(skipped_imports)
    budget["resolved_callables"] = len(callables)

    try:
        await scheduler.run()
    except Exception:
        # Fail closed : si meme le scheduler jette, on compile ce qu'on a.
        pass

    return compile_v2_result(engine_ctx.findings, registry, lang, budget)


__all__ = [
    "V2_TO_SCANNER_FAMILY",
    "SEVERITY_WEIGHT",
    "STEALTH_FROM_STRING",
    "resolve_stealth_ceiling",
    "build_engine_context",
    "finding_to_result_dict",
    "group_findings_by_scanner_family",
    "aggregate_score_impact",
    "compile_v2_result",
    "run_v2_dag",
]
