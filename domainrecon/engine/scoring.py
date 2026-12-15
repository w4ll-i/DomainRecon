"""Scoring v2 : barème par famille, grade global, fusion avec le barème legacy.

Pur Python, deterministe, fail closed. Les impacts par défaut suivent la table
SEVERITY_IMPACT (negatifs, monotones). Un critère non mesuré sort du poids
global : la note ne porte que sur les familles effectivement observees.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

# ---------------------------------------------------------------------------
# Barème : grades, impacts, poids de famille
# ---------------------------------------------------------------------------

# Seuils de grade, strictement decroissants : A >= 90, B >= 75, C >= 60, D >= 40,
# F sinon. Le score est borne dans [0, 100] avant lecture du grade.
GRADE_THRESHOLDS: tuple[tuple[str, int], ...] = (
    ("A", 90),
    ("B", 75),
    ("C", 60),
    ("D", 40),
    ("F", 0),
)


# Impact de score par defaut en fonction de la severite d'un finding. Les
# valeurs sont negatives et monotones : plus la severite est haute, plus la
# penalite est forte. Le finding v2 peut porter son propre `score_impact` ;
# cette table ne sert que de reference et de fallback.
SEVERITY_IMPACT: dict[str, int] = {
    "INFO": 0,
    "LOW": -1,
    "MEDIUM": -3,
    "HIGH": -6,
    "CRITICAL": -10,
}


# Rang de severite pour les tris. CRITICAL en tete, INFO en queue.
SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}


# Poids des familles scanner (somme = 1.00). Un critère non mesuré est retire
# du dénominateur, les autres poids restent inchangés et sont renormalises au
# calcul global.
FAMILY_WEIGHT: dict[str, float] = {
    "web": 0.20,
    "tls": 0.15,
    "network": 0.15,
    "email": 0.10,
    "dns": 0.10,
    "identity": 0.10,
    "reputation": 0.10,
    "leaks": 0.10,
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _clamp(value: int, low: int, high: int) -> int:
    return max(low, min(high, value))


def grade_from_score(score: Any) -> str:
    """Lettre de grade pour un score 0..100. Un score hors bornes est clampe.

    Entree non entier/float -> F (fail closed).
    """
    try:
        s = int(round(float(score)))
    except (TypeError, ValueError):
        return "F"
    s = _clamp(s, 0, 100)
    for letter, threshold in GRADE_THRESHOLDS:
        if s >= threshold:
            return letter
    return "F"


def _finding_impact(finding: Any) -> int:
    """Impact d'un finding : score_impact porte, sinon table SEVERITY_IMPACT."""
    raw = getattr(finding, "score_impact", None)
    if raw is None and isinstance(finding, dict):
        raw = finding.get("score_impact")
    if raw is not None:
        try:
            return int(raw)
        except (TypeError, ValueError):
            pass
    severity = getattr(finding, "severity", None)
    if severity is None and isinstance(finding, dict):
        severity = finding.get("severity")
    if not isinstance(severity, str):
        return 0
    return SEVERITY_IMPACT.get(severity.upper(), 0)


# ---------------------------------------------------------------------------
# Scoring par famille
# ---------------------------------------------------------------------------


def per_family_score(
    family: str,
    findings: Iterable[Any],
    measured_families: Iterable[str],
) -> dict[str, Any]:
    """Score d'une famille : 100 + somme des impacts, borne dans [0, 100].

    Une famille absente de `measured_families` renvoie une note vide (`score`
    None, `grade` 'N/A', `measured` False) : son poids sort du calcul global.
    """
    measured_set = set(measured_families or ())
    if family not in measured_set:
        return {"score": None, "grade": "N/A", "measured": False}

    try:
        iterable = list(findings or [])
    except TypeError:
        iterable = []
    total_impact = 0
    for finding in iterable:
        try:
            total_impact += _finding_impact(finding)
        except Exception:
            # Fail closed : un finding casse n'arrete pas le calcul.
            continue

    raw = 100 + total_impact
    score = _clamp(raw, 0, 100)
    return {"score": score, "grade": grade_from_score(score), "measured": True}


# ---------------------------------------------------------------------------
# Scoring global
# ---------------------------------------------------------------------------


def compute_global_score(
    per_family: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    """Score global pondere sur les familles mesurees uniquement.

    Les familles non mesurees sortent du dénominateur. Si aucune famille n'est
    mesuree, le score global est None et le grade 'N/A'.
    """
    total_weight = 0.0
    total_value = 0.0
    unmeasured: list[str] = []
    for family in FAMILY_WEIGHT:
        entry = per_family.get(family) or {}
        if not entry.get("measured"):
            unmeasured.append(family)
            continue
        score_value = entry.get("score")
        if not isinstance(score_value, (int, float)):
            unmeasured.append(family)
            continue
        weight = FAMILY_WEIGHT[family]
        total_weight += weight
        total_value += weight * float(score_value)

    if total_weight <= 0.0:
        return {
            "score": None,
            "grade": "N/A",
            "unmeasured_families": unmeasured,
        }
    score = int(round(total_value / total_weight))
    score = _clamp(score, 0, 100)
    return {
        "score": score,
        "grade": grade_from_score(score),
        "unmeasured_families": unmeasured,
    }


def compute_v2_scoring(
    findings_by_family: Mapping[str, Iterable[Any]],
    measured_families: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Pipeline complet : par-famille + global.

    `findings_by_family` : famille scanner -> liste de Findings. Les familles
    hors de FAMILY_WEIGHT sont ignorees. `measured_families` par defaut : les
    cles de `findings_by_family`.
    """
    source = dict(findings_by_family or {})
    if measured_families is None:
        measured = set(source.keys())
    else:
        measured = set(measured_families)

    per_family: dict[str, dict[str, Any]] = {}
    for family in FAMILY_WEIGHT:
        per_family[family] = per_family_score(
            family,
            source.get(family, []),
            measured,
        )

    global_result = compute_global_score(per_family)
    return {
        "global": global_result,
        "per_family": per_family,
    }


# ---------------------------------------------------------------------------
# Fusion avec le barème legacy
# ---------------------------------------------------------------------------


def blend_with_legacy(
    legacy: Mapping[str, Any],
    v2: Mapping[str, Any],
    v2_weight: float = 0.5,
) -> dict[str, Any]:
    """Fusionne un score legacy (0..100) avec le score v2.

    Si v2.global.score vaut None (ou si legacy.score est absent), on retombe
    sur la forme legacy seule (`source` = 'legacy'). Sinon melange lineaire
    pondere, grade recalcule a partir du score fusionne.
    """
    legacy = dict(legacy or {})
    v2_block = dict((v2 or {}).get("global") or {})

    legacy_score = legacy.get("score")
    v2_score = v2_block.get("score")

    if not isinstance(legacy_score, (int, float)):
        return {
            "score": None,
            "grade": "N/A",
            "source": "legacy",
        }
    if not isinstance(v2_score, (int, float)):
        return {
            "score": int(round(float(legacy_score))),
            "grade": legacy.get("grade") or grade_from_score(legacy_score),
            "source": "legacy",
        }

    weight = max(0.0, min(1.0, float(v2_weight)))
    blended = v2_score * weight + legacy_score * (1.0 - weight)
    score = _clamp(int(round(blended)), 0, 100)
    return {
        "score": score,
        "grade": grade_from_score(score),
        "source": "blend",
        "v2_weight": weight,
        "legacy_score": int(round(float(legacy_score))),
        "v2_score": int(round(float(v2_score))),
    }


# ---------------------------------------------------------------------------
# Resume de findings pour rapport
# ---------------------------------------------------------------------------


def summarize_findings_for_report(findings: Iterable[Any]) -> list[Any]:
    """Tri stable des findings par severite decroissante puis (module, id).

    Un finding dont la severite n'est pas reconnue est renvoye en queue.
    """
    try:
        items = list(findings or [])
    except TypeError:
        return []

    def _key(f: Any) -> tuple[int, str, str]:
        severity = getattr(f, "severity", None)
        if severity is None and isinstance(f, dict):
            severity = f.get("severity")
        rank = SEVERITY_RANK.get(str(severity or "").upper(), 99)
        module_id = str(getattr(f, "module_id", "") or (f.get("module_id") if isinstance(f, dict) else ""))
        finding_id = str(getattr(f, "finding_id", "") or (f.get("finding_id") if isinstance(f, dict) else ""))
        return (rank, module_id, finding_id)

    return sorted(items, key=_key)


__all__ = [
    "GRADE_THRESHOLDS",
    "SEVERITY_IMPACT",
    "SEVERITY_RANK",
    "FAMILY_WEIGHT",
    "grade_from_score",
    "per_family_score",
    "compute_global_score",
    "compute_v2_scoring",
    "blend_with_legacy",
    "summarize_findings_for_report",
]
