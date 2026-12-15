# =============================================================================
# DomainRecon - Tests des rapports v2 (payload, rendu HTML/MD/PDF, dispatch)
# =============================================================================
# Verifie la construction du payload v2, les palettes de couleurs, le rendu
# HTML/Markdown bilingue, le PDF (ou son erreur attendue), l'entete resume et
# la bonne orchestration via reports.generate_sync. Pytest, offline, pur.
# =============================================================================

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from domainrecon.engine.core import (
    BilingualText,
    Evidence,
    EvidenceKind,
    Finding,
    RemediationSpec,
)
from domainrecon.reports import generate_sync
from domainrecon.reports.pdf import PdfUnavailableError
from domainrecon.reports.v2_html import render_v2_html
from domainrecon.reports.v2_markdown import render_v2_markdown
from domainrecon.reports.v2_payload import (
    GRADE_COLOR,
    SEVERITY_COLOR,
    build_v2_payload,
    summarize_report_header,
)
from domainrecon.reports.v2_pdf import render_v2_pdf


# ---------------------------------------------------------------------------
# Helpers de fabrication deterministes
# ---------------------------------------------------------------------------

def _remediation(
    exp_fr: str = "Expl FR",
    exp_en: str = "Expl EN",
    steps_fr: str = "Etape FR",
    steps_en: str = "Step EN",
    snippet: str = "nginx-config: block",
    doc_url: str = "https://example.test/doc",
) -> RemediationSpec:
    """Fabrique une remediation bilingue minimale."""
    return RemediationSpec(
        explanation=BilingualText(exp_fr, exp_en),
        steps=BilingualText(steps_fr, steps_en),
        config_snippet=snippet,
        doc_url=doc_url,
    )


def _evidence() -> Evidence:
    """Fabrique une preuve stable (timestamps injectes, aucune horloge)."""
    return Evidence(
        kind=EvidenceKind.OBSERVED,
        confidence=0.9,
        timestamp_ns=0,
        rtt_ms=12.5,
        raw_truncated=b"",
        samples=[],
        metadata={},
    )


def _finding(
    module_id: str,
    finding_id: str,
    severity: str,
    title_fr: str,
    title_en: str,
    score_impact: int = -5,
) -> Finding:
    """Fabrique un Finding bilingue."""
    return Finding(
        module_id=module_id,
        finding_id=finding_id,
        severity=severity,
        title=BilingualText(title_fr, title_en),
        evidence=_evidence(),
        score_impact=score_impact,
        remediation=_remediation(),
    )


def _scan_result_empty() -> dict[str, Any]:
    """Scan vide sans famille mesuree : grade N/A."""
    return {
        "target": "example.test",
        "scanned_at_iso": "2026-01-01T00:00:00Z",
        "findings": [],
        "measured_families": [],
        "budget": {},
    }


def _scan_result_with_findings() -> dict[str, Any]:
    """Scan avec trois findings sur deux familles scanner distinctes."""
    findings = [
        _finding(
            "dns_dnssec_delegation",
            "DNS-001",
            "HIGH",
            "Delegation DNSSEC cassee",
            "DNSSEC delegation broken",
            -20,
        ),
        _finding(
            "dns_open_resolver_snoop",
            "DNS-002",
            "MEDIUM",
            "Resolveur ouvert",
            "Open resolver",
            -8,
        ),
        _finding(
            "mail_mta_sts_dane_rpt",
            "MAIL-001",
            "LOW",
            "MTA-STS incomplet",
            "MTA-STS incomplete",
            -3,
        ),
    ]
    return {
        "target": "example.test",
        "scanned_at_iso": "2026-01-01T00:00:00Z",
        "findings": findings,
        "measured_families": ["dns", "email"],
        "budget": {"stealth_ceiling": "F2"},
        "stealth_ceiling": "F2",
    }


def _payload_for_render() -> dict[str, Any]:
    """Payload v2 cible pour les tests de rendu : expose aussi 'findings' plats."""
    payload = build_v2_payload(_scan_result_with_findings(), "fr")
    # v2_markdown lit payload["findings"] directement ; on y projete les dicts
    # deja aplatis par build_v2_payload pour rester deterministe.
    flat: list[dict[str, Any]] = []
    for entries in payload["findings_by_family"].values():
        flat.extend(entries)
    payload["findings"] = flat
    return payload


# ---------------------------------------------------------------------------
# 1 - 2 : build_v2_payload
# ---------------------------------------------------------------------------

def test_build_v2_payload_empty() -> None:
    """Scan sans finding ni famille mesuree : total 0, grade N/A."""
    payload = build_v2_payload(_scan_result_empty(), "fr")

    assert payload["total_findings"] == 0
    # Sans measured_families, build_v2_payload renvoie N/A et score None.
    assert payload["grade"] == "N/A"
    assert payload["score"] is None
    assert payload["findings_by_family"] == {}


def test_build_v2_payload_empty_with_measured() -> None:
    """Scan vide mais familles mesurees : grade A, score 100."""
    source = _scan_result_empty()
    source["measured_families"] = ["dns", "web"]
    payload = build_v2_payload(source, "fr")

    assert payload["total_findings"] == 0
    assert payload["grade"] == "A"
    assert payload["score"] == 100


def test_build_v2_payload_with_findings() -> None:
    """Trois findings sur deux familles : regroupement, pire severite, grade."""
    payload = build_v2_payload(_scan_result_with_findings(), "fr")

    assert payload["total_findings"] == 3
    families = payload["findings_by_family"]
    assert "dns" in families
    assert "email" in families
    assert len(families["dns"]) == 2
    assert len(families["email"]) == 1
    assert payload["worst_severity"] == "HIGH"
    # Grade et score doivent etre calcules (non N/A, non None).
    assert payload["grade"] in {"A", "B", "C", "D", "F"}
    assert isinstance(payload["score"], int)


# ---------------------------------------------------------------------------
# 3 - 4 : palettes de couleurs
# ---------------------------------------------------------------------------

def test_grade_color_map_complete() -> None:
    """GRADE_COLOR couvre A, B, C, D, F et N/A."""
    for key in ("A", "B", "C", "D", "F", "N/A"):
        assert key in GRADE_COLOR
        assert GRADE_COLOR[key].startswith("#")


def test_severity_color_map_complete() -> None:
    """SEVERITY_COLOR couvre les cinq severites canoniques."""
    for key in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        assert key in SEVERITY_COLOR
        assert SEVERITY_COLOR[key].startswith("#")


# ---------------------------------------------------------------------------
# 5 - 6 : rendu HTML (bytes, grade, titres, bilingue)
# ---------------------------------------------------------------------------

def test_render_v2_html_bytes_contain_grade_and_findings() -> None:
    """HTML : bytes, DOCTYPE, grade et premier titre FR presents."""
    payload = _payload_for_render()
    out = render_v2_html(payload, "fr")

    assert isinstance(out, bytes)
    assert b"<!doctype html" in out.lower()
    # Grade calcule rendu dans la page.
    assert payload["grade"].encode("utf-8") in out
    # Premier titre FR du premier finding doit apparaitre dans la version FR.
    assert "Delegation DNSSEC cassee".encode("utf-8") in out


def test_render_v2_html_bilingual() -> None:
    """HTML : titre FR present seulement en FR, titre EN present seulement en EN."""
    payload = _payload_for_render()
    html_fr = render_v2_html(payload, "fr").decode("utf-8")
    html_en = render_v2_html(payload, "en").decode("utf-8")

    fr_only = "Delegation DNSSEC cassee"
    en_only = "DNSSEC delegation broken"

    assert fr_only in html_fr
    assert fr_only not in html_en
    assert en_only in html_en
    assert en_only not in html_fr


# ---------------------------------------------------------------------------
# 7 : rendu Markdown (titre H1, separateur de table, module_id)
# ---------------------------------------------------------------------------

def test_render_v2_markdown_structure() -> None:
    """Markdown : heading H1, separateur de table, chaque module_id apparait."""
    payload = _payload_for_render()
    out = render_v2_markdown(payload, "fr")

    assert isinstance(out, bytes)
    text = out.decode("utf-8")
    assert text.lstrip().startswith("# ")
    assert "|---" in text or "| ---" in text
    for module_id in ("dns_dnssec_delegation", "dns_open_resolver_snoop", "mail_mta_sts_dane_rpt"):
        assert module_id in text


# ---------------------------------------------------------------------------
# 8 : rendu PDF (bytes PDF ou PdfUnavailableError)
# ---------------------------------------------------------------------------

def test_render_v2_pdf_available_or_raises() -> None:
    """PDF : soit bytes commencant par %PDF, soit PdfUnavailableError propre."""
    payload = _payload_for_render()
    try:
        out = asyncio.run(render_v2_pdf(payload, "fr"))
    except PdfUnavailableError:
        return
    assert isinstance(out, bytes)
    assert out.startswith(b"%PDF")


# ---------------------------------------------------------------------------
# 9 : entete resume (titre FR vs EN)
# ---------------------------------------------------------------------------

def test_summarize_report_header_fr_vs_en() -> None:
    """L'entete porte un titre francais en FR et anglais en EN."""
    payload = _payload_for_render()
    header_fr = summarize_report_header(payload, "fr")
    header_en = summarize_report_header(payload, "en")

    assert "Rapport" in header_fr["title"]
    assert "DomainRecon" in header_fr["title"]
    assert "report" in header_en["title"].lower()
    assert "DomainRecon" in header_en["title"]
    # Badge grade commun aux deux langues (meme payload).
    assert header_fr["badge_label"] == header_en["badge_label"]
    assert header_fr["badge_color"].startswith("#")


# ---------------------------------------------------------------------------
# 10 : dispatch via generate_sync
# ---------------------------------------------------------------------------

def test_generate_sync_dispatches_v2_html() -> None:
    """generate_sync('v2-html') produit un Report HTML a partir d'un payload v2."""
    v2_source = _scan_result_with_findings()
    # scan_payload complet : la section v2 est nichee sous la cle 'v2'.
    outer_payload = {
        "id": 1,
        "domain": "example.test",
        "v2": v2_source,
    }

    report = generate_sync(outer_payload, "v2-html", "fr")

    assert report.format == "v2-html"
    assert report.extension == "html"
    assert report.mime.startswith("text/html")
    assert isinstance(report.content, bytes)
    assert report.content.lstrip().lower().startswith(b"<!doctype")
