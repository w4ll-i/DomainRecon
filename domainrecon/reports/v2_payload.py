"""Charge utile du rapport v2 : agrege findings, scoring et metadonnees pour les gabarits.

Expose V2ReportPayload (dataclass), build_v2_payload (constructeur), les paletes
de couleurs grade/severite, et summarize_report_header (helper d'entete).

Pur stdlib. Deterministe : aucune lecture d'horloge, aucun time.time_ns ici.
Le caller injecte scanned_at_iso ou le laisse vide. Fail closed : entrees
malformees produisent une charge utile vide mais structuree.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, field
from typing import Any

from ..core.config import APP_VERSION
from ..engine.bridge import V2_TO_SCANNER_FAMILY
from ..engine.scheduler import DEFAULT_REGISTRY, ModuleRegistry
from ..engine.scoring import FAMILY_WEIGHT, compute_v2_scoring, grade_from_score
from .labels import norm_lang, tr

# ---------------------------------------------------------------------------
# Palettes de couleurs : grade et severite
# ---------------------------------------------------------------------------

# Codes hex stables pour les gabarits HTML/PDF. Correspondance couleur <-> note
# et couleur <-> severite. Valeurs choisies pour contraste suffisant sur fond
# blanc et lisibilite sur fond sombre.
GRADE_COLOR: dict[str, str] = {
    "A": "#1a9850",
    "B": "#66bd63",
    "C": "#fdae61",
    "D": "#f46d43",
    "F": "#d73027",
    "N/A": "#888888",
}


SEVERITY_COLOR: dict[str, str] = {
    "CRITICAL": "#8b0000",
    "HIGH": "#d73027",
    "MEDIUM": "#fdae61",
    "LOW": "#fee08b",
    "INFO": "#4292c6",
    "NONE": "#888888",
}


# Rang de severite pour determiner la pire. CRITICAL le plus haut.
_SEVERITY_RANK: dict[str, int] = {
    "INFO": 1,
    "LOW": 2,
    "MEDIUM": 3,
    "HIGH": 4,
    "CRITICAL": 5,
}


# Severites admises en entree. Toute valeur hors de ce set retombe sur INFO.
_VALID_SEVERITIES: frozenset[str] = frozenset(
    ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
)


# ---------------------------------------------------------------------------
# Dataclass : charge utile serialisable
# ---------------------------------------------------------------------------

@dataclass
class V2ReportPayload:
    """Charge utile du rapport v2, prete a etre serialisee pour les gabarits."""

    target: str
    scanned_at_iso: str
    stealth_ceiling: str
    grade: str
    score: int | None
    worst_severity: str
    total_findings: int
    findings_by_family: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    unmeasured_families: list[str] = field(default_factory=list)
    budget: dict[str, Any] = field(default_factory=dict)
    engine_version: str = APP_VERSION


# ---------------------------------------------------------------------------
# Helpers internes
# ---------------------------------------------------------------------------

def _as_dict(value: Any) -> dict[str, Any]:
    """Retourne un dict si value en est un, sinon un dict vide."""
    return value if isinstance(value, dict) else {}


def _bilingual_pair(obj: Any) -> tuple[str, str]:
    """Extrait (fr, en) d'un BilingualText, d'un dict {fr, en}, ou d'une chaine.

    Chaine simple : la meme valeur sert pour les deux langues (cas des findings
    deja compiles via compile_v2_result ou l'une des langues a ete perdue).
    """
    if obj is None:
        return "", ""
    fr_val = getattr(obj, "fr", None)
    en_val = getattr(obj, "en", None)
    if fr_val is not None or en_val is not None:
        return str(fr_val or ""), str(en_val or "")
    if isinstance(obj, dict):
        return str(obj.get("fr") or ""), str(obj.get("en") or "")
    text = str(obj)
    return text, text


def _get_attr_or_key(obj: Any, name: str, default: Any = None) -> Any:
    """Lecture tolerante : attribut d'objet ou cle de dict."""
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _normalize_severity(value: Any) -> str:
    """Severite normalisee ou INFO si invalide (fail closed)."""
    if not isinstance(value, str):
        return "INFO"
    upper = value.strip().upper()
    return upper if upper in _VALID_SEVERITIES else "INFO"


def _module_v2_family(
    module_id: str,
    registry: ModuleRegistry | None,
) -> str:
    """Famille v2 d'un module via registre, 'corr' si inconnue."""
    if not module_id or registry is None:
        return "corr"
    spec = registry.get(module_id)
    if spec is None:
        return "corr"
    return spec.family


def _scanner_family_of(module_id: str, registry: ModuleRegistry | None) -> str:
    """Famille scanner (dns, web, tls, ...) a partir du module_id."""
    v2_family = _module_v2_family(module_id, registry)
    return V2_TO_SCANNER_FAMILY.get(v2_family, "reputation")


def _finding_to_payload_dict(
    finding: Any,
    registry: ModuleRegistry | None,
) -> dict[str, Any]:
    """Projette un Finding (objet ou dict) sur la forme consommee par les gabarits.

    Les deux langues (fr, en) sont preservees quand elles existent. Un finding
    deja compile en dict (une seule langue) duplique son texte des deux cotes.
    """
    module_id = str(_get_attr_or_key(finding, "module_id", "") or "")
    finding_id = str(_get_attr_or_key(finding, "finding_id", "") or "")
    severity = _normalize_severity(_get_attr_or_key(finding, "severity", "INFO"))

    title_fr, title_en = _bilingual_pair(_get_attr_or_key(finding, "title"))

    # Remediation : objet RemediationSpec OU dict deja aplati.
    remediation_src = _get_attr_or_key(finding, "remediation")
    explanation_fr, explanation_en = _bilingual_pair(
        _get_attr_or_key(remediation_src, "explanation")
    )
    steps_fr, steps_en = _bilingual_pair(
        _get_attr_or_key(remediation_src, "steps")
    )
    config_snippet = str(
        _get_attr_or_key(remediation_src, "config_snippet", "") or ""
    )
    doc_url = str(_get_attr_or_key(remediation_src, "doc_url", "") or "")

    # score_impact : negatif attendu, mais on tolere toute valeur numerique.
    raw_impact = _get_attr_or_key(finding, "score_impact", 0)
    try:
        score_impact = int(raw_impact or 0)
    except (TypeError, ValueError):
        score_impact = 0

    scanner_family = _scanner_family_of(module_id, registry)

    return {
        "module_id": module_id,
        "finding_id": finding_id,
        "severity": severity,
        "title_fr": title_fr,
        "title_en": title_en,
        "score_impact": score_impact,
        "scanner_family": scanner_family,
        "remediation": {
            "explanation_fr": explanation_fr,
            "explanation_en": explanation_en,
            "steps_fr": steps_fr,
            "steps_en": steps_en,
            "config_snippet": config_snippet,
            "doc_url": doc_url,
        },
    }


def _group_by_scanner_family(
    findings: Iterable[Any],
    registry: ModuleRegistry | None,
) -> dict[str, list[dict[str, Any]]]:
    """Regroupe les findings projetes par famille scanner, ordre d'insertion stable."""
    grouped: dict[str, list[dict[str, Any]]] = {}
    for finding in findings:
        projected = _finding_to_payload_dict(finding, registry)
        family = projected["scanner_family"]
        grouped.setdefault(family, []).append(projected)
    return grouped


def _severity_counts(entries: Iterable[dict[str, Any]]) -> dict[str, int]:
    """Compte des severites presentes dans la liste (ordre canonique)."""
    counts = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for entry in entries:
        sev = entry.get("severity", "INFO")
        if sev in counts:
            counts[sev] += 1
    return counts


def _worst_severity(entries: Iterable[dict[str, Any]]) -> str:
    """Pire severite d'une collection. 'NONE' si collection vide."""
    best_rank = 0
    best_label = "NONE"
    for entry in entries:
        sev = entry.get("severity", "INFO")
        rank = _SEVERITY_RANK.get(sev, 0)
        if rank > best_rank:
            best_rank = rank
            best_label = sev
    return best_label


def _measured_families_from_source(
    scan_result: Mapping[str, Any],
    grouped: Mapping[str, list[dict[str, Any]]],
) -> set[str]:
    """Determine les familles effectivement mesurees.

    Priorite : scan_result.measured_families (si fournie), sinon cles de
    per_family quand present, sinon familles qui ont au moins un finding.
    """
    explicit = scan_result.get("measured_families")
    if isinstance(explicit, (list, tuple, set)):
        return {str(f) for f in explicit if isinstance(f, str) and f}
    per_family_src = scan_result.get("per_family")
    if isinstance(per_family_src, dict) and per_family_src:
        # per_family est soit un dict de counts (int), soit un dict de dicts.
        # Dans les deux cas, chaque cle presente est une famille mesuree.
        return {str(k) for k in per_family_src.keys() if isinstance(k, str)}
    return {family for family in grouped.keys()}


def _resolve_stealth_ceiling(scan_result: Mapping[str, Any]) -> str:
    """Lecture tolerante du plafond de furtivite depuis scan_result ou budget."""
    direct = scan_result.get("stealth_ceiling")
    if isinstance(direct, str) and direct:
        return direct
    budget = _as_dict(scan_result.get("budget"))
    label = budget.get("stealth_ceiling")
    return str(label) if isinstance(label, str) else ""


# ---------------------------------------------------------------------------
# Constructeur principal
# ---------------------------------------------------------------------------

def build_v2_payload(
    scan_result: Mapping[str, Any],
    lang: str = "fr",
) -> dict[str, Any]:
    """Compose la charge utile v2 depuis un resultat de scan.

    Entree : dict renvoye par engine.bridge.compile_v2_result OU dict portant
    au moins 'findings' (list d'objets Finding ou de dicts projetes). Cles
    optionnelles reconnues : 'per_family', 'score_impact', 'budget',
    'stealth_ceiling', 'target', 'scanned_at_iso', 'measured_families',
    'engine_version'.

    Sortie : dict JSON-safe (asdict de V2ReportPayload) pret pour les gabarits.
    """
    _ = norm_lang(lang)  # langue validee pour les consommateurs futurs
    source = _as_dict(scan_result)

    findings_raw: list[Any] = []
    raw = source.get("findings")
    if isinstance(raw, (list, tuple)):
        findings_raw = [item for item in raw if item is not None]

    grouped = _group_by_scanner_family(findings_raw, DEFAULT_REGISTRY)

    # Enrichit chaque famille avec les comptes de severite et la pire severite
    # locale. L'ordre d'insertion suit celui des findings traites.
    findings_by_family: dict[str, list[dict[str, Any]]] = {}
    for family, entries in grouped.items():
        findings_by_family[family] = list(entries)

    measured = _measured_families_from_source(source, findings_by_family)

    # Scoring : alimente avec les findings dejà projetes (dicts) ; le moteur de
    # scoring sait lire score_impact et severity sur les deux formes.
    scoring_input: dict[str, list[dict[str, Any]]] = dict(findings_by_family)
    # Les familles mesurees sans findings doivent apparaitre dans l'input pour
    # obtenir un score 100 et un grade A, pas 'N/A'.
    for family in measured:
        scoring_input.setdefault(family, [])

    scoring = compute_v2_scoring(scoring_input, measured_families=measured)
    global_block = _as_dict(scoring.get("global"))
    per_family_block = _as_dict(scoring.get("per_family"))

    # Determination grade/score selon la regle : vide + au moins une famille
    # mesuree -> A/100 ; vide sans famille mesuree -> N/A/None.
    total_findings = sum(len(v) for v in findings_by_family.values())
    if total_findings == 0:
        if measured:
            grade = "A"
            score: int | None = 100
        else:
            grade = "N/A"
            score = None
    else:
        raw_score = global_block.get("score")
        grade_val = global_block.get("grade")
        if isinstance(raw_score, (int, float)):
            score = int(raw_score)
            grade = grade_val if isinstance(grade_val, str) else grade_from_score(score)
        else:
            score = None
            grade = "N/A"

    worst = _worst_severity(
        entry for entries in findings_by_family.values() for entry in entries
    )

    # Enrichissement par famille : severity_counts + finding_count, meles au
    # bloc per_family de scoring quand present.
    enriched_per_family: dict[str, dict[str, Any]] = {}
    all_families = set(findings_by_family.keys()) | set(per_family_block.keys())
    for family in all_families:
        entries = findings_by_family.get(family, [])
        severity_counts = _severity_counts(entries)
        base = _as_dict(per_family_block.get(family))
        merged: dict[str, Any] = {
            "score": base.get("score"),
            "grade": base.get("grade", "N/A"),
            "measured": bool(base.get("measured", family in measured)),
            "finding_count": len(entries),
            "severity_counts": severity_counts,
            "worst_severity": _worst_severity(entries),
        }
        enriched_per_family[family] = merged

    unmeasured = [
        family
        for family in FAMILY_WEIGHT
        if family not in measured
    ]

    # Agrege un budget stable. Les cles d'origine sont conservees, et on
    # ajoute un drapeau 'resolved_callables' deja fourni par run_v2_dag.
    budget = dict(_as_dict(source.get("budget")))

    stealth_ceiling = _resolve_stealth_ceiling(source)

    target = str(source.get("target") or "")
    scanned_at_iso = str(source.get("scanned_at_iso") or "")
    engine_version = str(source.get("engine_version") or APP_VERSION)

    payload = V2ReportPayload(
        target=target,
        scanned_at_iso=scanned_at_iso,
        stealth_ceiling=stealth_ceiling,
        grade=grade,
        score=score,
        worst_severity=worst,
        total_findings=total_findings,
        findings_by_family=findings_by_family,
        unmeasured_families=unmeasured,
        budget=budget,
        engine_version=engine_version,
    )

    out = asdict(payload)
    # Attache le detail per_family enrichi en marge de la forme dataclass pour
    # que les gabarits y accedent sans recalcul.
    out["per_family"] = enriched_per_family
    out["grade_color"] = GRADE_COLOR.get(grade, GRADE_COLOR["N/A"])
    out["worst_severity_color"] = SEVERITY_COLOR.get(worst, SEVERITY_COLOR["NONE"])
    return out


# ---------------------------------------------------------------------------
# Helper d'entete de rapport
# ---------------------------------------------------------------------------

def summarize_report_header(
    payload: Mapping[str, Any],
    lang: str,
) -> dict[str, Any]:
    """Resume d'entete pret a injecter dans un gabarit : titre, sous-titre, badge.

    - title : libellee traduite ('Rapport DomainRecon' / 'DomainRecon report').
    - subtitle : 'Analyse du <target>' avec la date iso si disponible.
    - badge_label : lettre de note (ou 'N/A').
    - badge_color : couleur hex associee au grade.
    """
    lang_norm = norm_lang(lang)
    data = _as_dict(payload)
    grade = str(data.get("grade") or "N/A")
    target = str(data.get("target") or "")
    scanned_at = str(data.get("scanned_at_iso") or "")

    title = tr(lang_norm, "title")
    scanned_on = tr(lang_norm, "scanned_on")

    if target and scanned_at:
        subtitle = f"{scanned_on} {scanned_at} - {target}"
    elif target:
        subtitle = f"{scanned_on} {target}"
    elif scanned_at:
        subtitle = f"{scanned_on} {scanned_at}"
    else:
        subtitle = scanned_on

    badge_color = GRADE_COLOR.get(grade, GRADE_COLOR["N/A"])

    return {
        "title": title,
        "subtitle": subtitle,
        "badge_label": grade,
        "badge_color": badge_color,
    }


__all__ = [
    "GRADE_COLOR",
    "SEVERITY_COLOR",
    "V2ReportPayload",
    "build_v2_payload",
    "summarize_report_header",
]
