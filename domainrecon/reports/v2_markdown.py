# =============================================================================
# DomainRecon v2 - Rapport Markdown (bilingue fr/en)
# =============================================================================

from __future__ import annotations

from typing import Any, Iterable, Mapping

# ---------------------------------------------------------------------------
# Tables : etiquettes bilingues, emoji de severite, ordre
# ---------------------------------------------------------------------------

_SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}

_SEVERITY_EMOJI: dict[str, str] = {
    "CRITICAL": ":red_circle:",
    "HIGH": ":orange_circle:",
    "MEDIUM": ":warning:",
    "LOW": ":large_blue_circle:",
    "INFO": ":information_source:",
}

_FAMILY_LABELS: dict[str, dict[str, str]] = {
    "web": {"fr": "Web / HTTP", "en": "Web / HTTP"},
    "tls": {"fr": "TLS / certificats", "en": "TLS / certificates"},
    "network": {"fr": "Reseau", "en": "Network"},
    "email": {"fr": "Email", "en": "Email"},
    "dns": {"fr": "DNS", "en": "DNS"},
    "identity": {"fr": "Identite / exposition", "en": "Identity / exposure"},
    "reputation": {"fr": "Reputation", "en": "Reputation"},
    "corr": {"fr": "Correlation", "en": "Correlation"},
}

_I18N: dict[str, dict[str, str]] = {
    "fr": {
        "title_prefix": "DomainRecon v2",
        "note_label": "Note",
        "families_heading": "Familles",
        "col_family": "Famille",
        "col_grade": "Note",
        "col_score": "Score",
        "col_findings": "Findings",
        "col_severity": "Severite",
        "col_module": "Module",
        "col_title": "Titre",
        "col_impact": "Impact",
        "unmeasured": "Non mesuree",
        "measured_yes": "Oui",
        "measured_no": "Non",
        "findings_heading": "Findings",
        "no_findings": "Aucun finding reporte.",
        "finding_detail_heading": "Detail des findings",
        "explanation": "Explication",
        "steps": "Etapes",
        "config_snippet": "Extrait de configuration",
        "doc_url": "Documentation",
        "evidence": "Evidence (replay)",
        "unmeasured_families": "Familles non mesurees",
        "none": "Aucune",
        "overall": "Score global",
        "severity_counts": "Repartition",
    },
    "en": {
        "title_prefix": "DomainRecon v2",
        "note_label": "Grade",
        "families_heading": "Families",
        "col_family": "Family",
        "col_grade": "Grade",
        "col_score": "Score",
        "col_findings": "Findings",
        "col_severity": "Severity",
        "col_module": "Module",
        "col_title": "Title",
        "col_impact": "Impact",
        "unmeasured": "Not measured",
        "measured_yes": "Yes",
        "measured_no": "No",
        "findings_heading": "Findings",
        "no_findings": "No finding reported.",
        "finding_detail_heading": "Finding details",
        "explanation": "Explanation",
        "steps": "Steps",
        "config_snippet": "Config snippet",
        "doc_url": "Documentation",
        "evidence": "Evidence (replay)",
        "unmeasured_families": "Unmeasured families",
        "none": "None",
        "overall": "Overall score",
        "severity_counts": "Breakdown",
    },
}


# ---------------------------------------------------------------------------
# Helpers texte / cellule
# ---------------------------------------------------------------------------

def _lang(lang: str) -> str:
    """Normalise la langue vers fr ou en."""
    return "en" if (lang or "").lower().startswith("en") else "fr"


def _t(lang: str, key: str) -> str:
    """Lookup bilingue avec fallback fr."""
    table = _I18N.get(lang) or _I18N["fr"]
    return table.get(key) or _I18N["fr"].get(key) or key


def _cell(text: object) -> str:
    """Texte sur dans une cellule de tableau Markdown."""
    if text is None:
        return ""
    return str(text).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _fence(body: str) -> str:
    """Delimiteur de bloc de code assez long pour contenir n'importe quel contenu."""
    longest = 0
    run = 0
    for char in body:
        run = run + 1 if char == "`" else 0
        if run > longest:
            longest = run
    return "`" * max(3, longest + 1)


def _pick_bilingual(value: Any, lang: str) -> str:
    """Resout un BilingualText (objet, dict ou str) vers la langue cible."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, Mapping):
        picked = value.get(lang)
        if picked is None:
            picked = value.get("fr")
        return "" if picked is None else str(picked)
    picked = getattr(value, lang, None)
    if picked is None:
        picked = getattr(value, "fr", None)
    return "" if picked is None else str(picked)


def _family_label(family: str, lang: str) -> str:
    """Etiquette bilingue pour une famille scanner connue."""
    entry = _FAMILY_LABELS.get(family)
    if entry is None:
        return family
    return entry.get(lang) or entry.get("fr") or family


def _severity_sort_key(finding: Mapping[str, Any]) -> tuple[int, str]:
    """Tri : severite decroissante puis module_id."""
    sev = str(finding.get("severity") or "INFO").upper()
    rank = _SEVERITY_ORDER.get(sev, 99)
    return (rank, str(finding.get("module_id") or ""))


def _severity_emoji(severity: str) -> str:
    """Emoji GitHub associe a une severite."""
    sev = (severity or "INFO").upper()
    return _SEVERITY_EMOJI.get(sev, ":white_circle:")


def _format_score(score: Any) -> str:
    """Score numerique en entier, ou tiret si inconnu."""
    if score is None:
        return "-"
    try:
        return str(int(round(float(score))))
    except (TypeError, ValueError):
        return "-"


def _format_impact(value: Any) -> str:
    """Impact signe pour la table (negatif attendu)."""
    if value is None:
        return "0"
    try:
        return str(int(value))
    except (TypeError, ValueError):
        return "0"


def _severity_counts_text(counts: Mapping[str, Any] | None, lang: str) -> str:
    """Compacte CRITICAL/HIGH/MEDIUM/LOW/INFO en une cellule."""
    if not counts:
        return "-"
    parts: list[str] = []
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        raw = counts.get(sev)
        if raw is None or int(raw) <= 0:
            continue
        parts.append(f"{_severity_emoji(sev)} {sev} {int(raw)}")
    return " / ".join(parts) if parts else "-"


# ---------------------------------------------------------------------------
# Blocs de rendu
# ---------------------------------------------------------------------------

def _render_header(payload: Mapping[str, Any], lang: str) -> list[str]:
    """Ligne de titre et score global."""
    glob = payload.get("global") or {}
    domain = str(payload.get("domain") or "")
    grade = str(glob.get("grade") or "N/A")
    score = _format_score(glob.get("score"))
    note_label = _t(lang, "note_label")
    title_prefix = _t(lang, "title_prefix")
    bits = [title_prefix]
    if domain:
        bits.append(domain)
    bits.append(f"{note_label} {grade} ({score}/100)")
    return [f"# {' - '.join(bits)}", ""]


def _render_overall(payload: Mapping[str, Any], lang: str) -> list[str]:
    """Resume global : score, grade, familles non mesurees."""
    glob = payload.get("global") or {}
    grade = str(glob.get("grade") or "N/A")
    score = _format_score(glob.get("score"))
    unmeasured = list(glob.get("unmeasured_families") or [])
    overall_label = _t(lang, "overall")
    unmeasured_label = _t(lang, "unmeasured_families")
    none_label = _t(lang, "none")
    if unmeasured:
        labels = ", ".join(_family_label(fam, lang) for fam in unmeasured)
    else:
        labels = none_label
    return [
        f"**{overall_label} :** {grade} ({score}/100)",
        "",
        f"**{unmeasured_label} :** {labels}",
        "",
    ]


def _render_family_table(payload: Mapping[str, Any], lang: str) -> list[str]:
    """Tableau famille / grade / score / findings / repartition."""
    per_family: Mapping[str, Mapping[str, Any]] = payload.get("per_family") or {}
    heading = _t(lang, "families_heading")
    col_family = _t(lang, "col_family")
    col_grade = _t(lang, "col_grade")
    col_score = _t(lang, "col_score")
    col_findings = _t(lang, "col_findings")
    col_breakdown = _t(lang, "severity_counts")
    unmeasured_label = _t(lang, "unmeasured")

    lines: list[str] = [f"## {heading}", ""]
    if not per_family:
        lines += ["-", ""]
        return lines

    lines.append(
        f"| {col_family} | {col_grade} | {col_score} | {col_findings} | {col_breakdown} |"
    )
    lines.append("|---|---|---|---|---|")
    # Tri stable : par poids descendant implicite via l'ordre d'insertion du payload.
    for family, entry in per_family.items():
        label = _family_label(family, lang)
        measured = bool(entry.get("measured"))
        grade = str(entry.get("grade") or "N/A")
        score = _format_score(entry.get("score"))
        count = entry.get("finding_count")
        count_cell = "0" if count is None else str(int(count))
        breakdown = _severity_counts_text(entry.get("severity_counts"), lang)
        if not measured:
            grade = f"{grade} ({unmeasured_label})"
        lines.append(
            f"| {_cell(label)} | {_cell(grade)} | {_cell(score)} "
            f"| {_cell(count_cell)} | {_cell(breakdown)} |"
        )
    lines.append("")
    return lines


def _render_findings_table(findings: list[Mapping[str, Any]], lang: str) -> list[str]:
    """Tableau synthetique des findings tries par severite."""
    heading = _t(lang, "findings_heading")
    lines: list[str] = [f"## {heading}", ""]
    if not findings:
        lines += [_t(lang, "no_findings"), ""]
        return lines

    col_sev = _t(lang, "col_severity")
    col_module = _t(lang, "col_module")
    col_title = _t(lang, "col_title")
    col_impact = _t(lang, "col_impact")

    lines.append(f"| {col_sev} | {col_module} | {col_title} | {col_impact} |")
    lines.append("|---|---|---|---|")
    for finding in findings:
        sev = str(finding.get("severity") or "INFO").upper()
        emoji = _severity_emoji(sev)
        module_id = _cell(finding.get("module_id"))
        title = _cell(_pick_bilingual(finding.get("title"), lang))
        impact = _format_impact(finding.get("score_impact"))
        lines.append(
            f"| {emoji} {sev} | `{module_id}` | {title} | {impact} |"
        )
    lines.append("")
    return lines


def _render_evidence_block(evidence: Any) -> list[str]:
    """Rend l'evidence (si presente) en bloc json."""
    if evidence in (None, {}, []):
        return []
    import json

    try:
        body = json.dumps(evidence, ensure_ascii=False, indent=2, default=str, sort_keys=True)
    except (TypeError, ValueError):
        body = str(evidence)
    fence = _fence(body)
    return [f"{fence}json", body, fence, ""]


def _render_finding_section(
    finding: Mapping[str, Any],
    lang: str,
    index: int,
) -> list[str]:
    """Section detaillee pour un finding."""
    sev = str(finding.get("severity") or "INFO").upper()
    emoji = _severity_emoji(sev)
    module_id = str(finding.get("module_id") or "")
    finding_id = str(finding.get("finding_id") or "")
    title = _pick_bilingual(finding.get("title"), lang)
    impact = _format_impact(finding.get("score_impact"))

    header_bits = [f"{emoji} [{sev}]"]
    if title:
        header_bits.append(title)
    if module_id:
        header_bits.append(f"`{module_id}`")
    header = " ".join(header_bits)

    lines: list[str] = [f"### {index}. {header}", ""]
    meta: list[str] = []
    if finding_id:
        meta.append(f"- **ID :** `{finding_id}`")
    meta.append(f"- **{_t(lang, 'col_impact')} :** {impact}")
    lines += [*meta, ""]

    remediation: Mapping[str, Any] = finding.get("remediation") or {}
    explanation = _pick_bilingual(remediation.get("explanation"), lang)
    steps = _pick_bilingual(remediation.get("steps"), lang)
    snippet = remediation.get("config_snippet") or ""
    doc_url = remediation.get("doc_url") or ""

    if explanation:
        lines += [f"**{_t(lang, 'explanation')}**", "", str(explanation), ""]
    if steps:
        lines += [f"**{_t(lang, 'steps')}**", "", str(steps), ""]
    if snippet:
        snippet_text = str(snippet)
        fence = _fence(snippet_text)
        lines += [f"**{_t(lang, 'config_snippet')}**", "", fence, snippet_text, fence, ""]
    if doc_url:
        lines += [f"**{_t(lang, 'doc_url')} :** <{doc_url}>", ""]

    evidence_block = _render_evidence_block(finding.get("evidence"))
    if evidence_block:
        lines += [f"**{_t(lang, 'evidence')}**", "", *evidence_block]

    return lines


# ---------------------------------------------------------------------------
# API publique
# ---------------------------------------------------------------------------

def render_v2_markdown(payload: Mapping[str, Any], lang: str = "fr") -> bytes:
    """Rendu Markdown GitHub-flavored du payload v2.

    Structure :
      1. Titre H1 : prefix - domaine - note (score/100).
      2. Resume global : score, grade, familles non mesurees.
      3. Tableau par famille : grade, score, nombre de findings, repartition.
      4. Tableau synthetique des findings (une ligne par finding).
      5. Section detaillee par finding : explication, etapes, snippet, doc, evidence.

    Deterministe : aucun timestamp ni ordre non stable. Les findings sont tries
    par severite decroissante puis par module_id. Fail closed : un payload
    partiel produit un rendu lisible avec les champs manquants marques.
    """
    lang_norm = _lang(lang)
    data: Mapping[str, Any] = payload or {}

    raw_findings = data.get("findings") or []
    findings: list[Mapping[str, Any]] = [
        f for f in raw_findings if isinstance(f, Mapping)
    ]
    findings_sorted = sorted(findings, key=_severity_sort_key)

    lines: list[str] = []
    lines += _render_header(data, lang_norm)
    lines += _render_overall(data, lang_norm)
    lines += _render_family_table(data, lang_norm)
    lines += _render_findings_table(findings_sorted, lang_norm)

    if findings_sorted:
        lines += [f"## {_t(lang_norm, 'finding_detail_heading')}", ""]
        for index, finding in enumerate(findings_sorted, start=1):
            lines += _render_finding_section(finding, lang_norm, index)

    text = "\n".join(lines).rstrip("\n") + "\n"
    return text.encode("utf-8")


__all__ = ["render_v2_markdown"]
