"""Tests unitaires du pont scanner <-> moteur v2.

Verifie :
- la conversion StealthLevel <- str/int (chemins valides et defauts),
- la resolution du plafond de furtivite depuis l'environnement,
- la table de correspondance familles v2 -> familles scanner,
- l'ordre des poids de severite,
- la selection fr/en d'un BilingualText dans un dict de finding,
- le regroupement des findings par famille scanner,
- le plancher a -100 de l'agregation des score_impact,
- la compilation d'un resultat v2 sans findings.

Aucune requete reseau. Findings construits a la main, sans scheduler.
"""

from __future__ import annotations

from domainrecon.engine.bridge import (
    SEVERITY_WEIGHT,
    STEALTH_FROM_STRING,
    V2_TO_SCANNER_FAMILY,
    aggregate_score_impact,
    compile_v2_result,
    finding_to_result_dict,
    group_findings_by_scanner_family,
    resolve_stealth_ceiling,
)
from domainrecon.engine.core import (
    BilingualText,
    Evidence,
    EvidenceKind,
    Finding,
    RemediationSpec,
    StealthLevel,
)
from domainrecon.engine.scheduler import DEFAULT_REGISTRY

# ---------------------------------------------------------------------------
# Fabrique de Finding sans toucher au reseau
# ---------------------------------------------------------------------------


def _make_finding(
    module_id: str = "net_tcp_stack_fp",
    finding_id: str = "fp-001",
    severity: str = "MEDIUM",
    title_fr: str = "FR titre",
    title_en: str = "EN title",
    score_impact: int = -5,
) -> Finding:
    """Construit un Finding deterministe pour les tests."""
    evidence = Evidence(
        kind=EvidenceKind.OBSERVED,
        confidence=0.9,
        timestamp_ns=0,
        rtt_ms=0.0,
    )
    remediation = RemediationSpec(
        explanation=BilingualText(fr="exp-fr", en="exp-en"),
        steps=BilingualText(fr="etapes-fr", en="steps-en"),
        config_snippet="snippet",
        doc_url="https://example.test/doc",
    )
    return Finding(
        module_id=module_id,
        finding_id=finding_id,
        severity=severity,
        title=BilingualText(fr=title_fr, en=title_en),
        evidence=evidence,
        score_impact=score_impact,
        remediation=remediation,
    )


# ---------------------------------------------------------------------------
# 1. STEALTH_FROM_STRING : entrees valides
# ---------------------------------------------------------------------------


def test_stealth_from_string_valid():
    """F0..F5 (chaine ou entier) doit tomber sur le palier correspondant."""
    assert STEALTH_FROM_STRING("F3") == StealthLevel.F3_MEASURED
    assert STEALTH_FROM_STRING(2) == StealthLevel.F2_LIGHT
    assert STEALTH_FROM_STRING("f0") == StealthLevel.F0_PASSIVE
    assert STEALTH_FROM_STRING("F5") == StealthLevel.F5_INTRUSIVE
    assert STEALTH_FROM_STRING(1) == StealthLevel.F1_QUASI_PASSIVE


# ---------------------------------------------------------------------------
# 2. STEALTH_FROM_STRING : entrees invalides retombent sur F2
# ---------------------------------------------------------------------------


def test_stealth_from_string_invalid_defaults_to_F2():
    """None, chaine inconnue, entier hors plage : plancher F2_LIGHT."""
    assert STEALTH_FROM_STRING(None) == StealthLevel.F2_LIGHT
    assert STEALTH_FROM_STRING("INVALID") == StealthLevel.F2_LIGHT
    assert STEALTH_FROM_STRING(42) == StealthLevel.F2_LIGHT
    assert STEALTH_FROM_STRING("") == StealthLevel.F2_LIGHT
    assert STEALTH_FROM_STRING(object()) == StealthLevel.F2_LIGHT


# ---------------------------------------------------------------------------
# 3. resolve_stealth_ceiling : env DOMAINRECON_V2_STEALTH respecte
# ---------------------------------------------------------------------------


def test_resolve_stealth_ceiling_from_env(monkeypatch):
    """La variable d'environnement l'emporte sur le defaut."""
    monkeypatch.setenv("DOMAINRECON_V2_STEALTH", "F4")
    assert resolve_stealth_ceiling() == StealthLevel.F4_ACTIVE


# ---------------------------------------------------------------------------
# 4. resolve_stealth_ceiling : defaut F2 en l'absence de variable
# ---------------------------------------------------------------------------


def test_resolve_stealth_ceiling_defaults_to_F2(monkeypatch):
    """Env absente : plafond F2_LIGHT."""
    monkeypatch.delenv("DOMAINRECON_V2_STEALTH", raising=False)
    assert resolve_stealth_ceiling() == StealthLevel.F2_LIGHT


# ---------------------------------------------------------------------------
# 5. V2_TO_SCANNER_FAMILY : couverture des 10 familles v2
# ---------------------------------------------------------------------------


def test_v2_to_scanner_family_mapping():
    """Les 10 familles v2 trouvent toutes leur famille scanner."""
    assert V2_TO_SCANNER_FAMILY["net"] == "network"
    assert V2_TO_SCANNER_FAMILY["cloud"] == "network"
    assert V2_TO_SCANNER_FAMILY["time"] == "network"
    assert V2_TO_SCANNER_FAMILY["tls"] == "tls"
    assert V2_TO_SCANNER_FAMILY["dns"] == "dns"
    assert V2_TO_SCANNER_FAMILY["web"] == "web"
    assert V2_TO_SCANNER_FAMILY["client"] == "web"
    assert V2_TO_SCANNER_FAMILY["mail"] == "email"
    assert V2_TO_SCANNER_FAMILY["corr"] == "reputation"
    assert V2_TO_SCANNER_FAMILY["identity"] == "identity"
    assert len(V2_TO_SCANNER_FAMILY) == 10


# ---------------------------------------------------------------------------
# 6. SEVERITY_WEIGHT : 5 entrees, ordre strict
# ---------------------------------------------------------------------------


def test_severity_weight():
    """INFO < LOW < MEDIUM < HIGH < CRITICAL, exactement 5 entrees."""
    assert set(SEVERITY_WEIGHT.keys()) == {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
    assert (
        SEVERITY_WEIGHT["INFO"]
        < SEVERITY_WEIGHT["LOW"]
        < SEVERITY_WEIGHT["MEDIUM"]
        < SEVERITY_WEIGHT["HIGH"]
        < SEVERITY_WEIGHT["CRITICAL"]
    )


# ---------------------------------------------------------------------------
# 7. finding_to_result_dict : selection de la langue
# ---------------------------------------------------------------------------


def test_finding_to_result_dict_fr():
    """lang='fr' sort le titre francais ; lang='en' sort le titre anglais."""
    finding = _make_finding(title_fr="FR titre", title_en="EN title")
    result_fr = finding_to_result_dict(finding, lang="fr")
    assert result_fr["title"] == "FR titre"
    result_en = finding_to_result_dict(finding, lang="en")
    assert result_en["title"] == "EN title"
    # Verifie aussi que le remediation suit la langue demandee.
    assert result_fr["remediation"]["explanation"] == "exp-fr"
    assert result_en["remediation"]["explanation"] == "exp-en"


# ---------------------------------------------------------------------------
# 8. group_findings_by_scanner_family : routage par registre
# ---------------------------------------------------------------------------


def test_group_findings_by_scanner_family():
    """3 findings sur 3 familles differentes atterrissent sur les bonnes cles.

    net_tcp_stack_fp            -> family "net"  -> scanner "network"
    mail_spf_dkim_dmarc_deep    -> family "mail" -> scanner "email"
    corr_surface_graph_rules    -> family "corr" -> scanner "reputation"
    """
    findings = [
        _make_finding(module_id="net_tcp_stack_fp"),
        _make_finding(module_id="mail_spf_dkim_dmarc_deep"),
        _make_finding(module_id="corr_surface_graph_rules"),
    ]
    grouped = group_findings_by_scanner_family(findings, DEFAULT_REGISTRY)
    assert "network" in grouped and len(grouped["network"]) == 1
    assert "email" in grouped and len(grouped["email"]) == 1
    assert "reputation" in grouped and len(grouped["reputation"]) == 1
    assert grouped["network"][0].module_id == "net_tcp_stack_fp"
    assert grouped["email"][0].module_id == "mail_spf_dkim_dmarc_deep"
    assert grouped["reputation"][0].module_id == "corr_surface_graph_rules"


# ---------------------------------------------------------------------------
# 9. aggregate_score_impact : plancher a -100
# ---------------------------------------------------------------------------


def test_aggregate_score_impact_floors_at_minus_100():
    """Vingt findings a -20 (total -400) sont clampes a -100."""
    findings = [_make_finding(score_impact=-20) for _ in range(20)]
    assert aggregate_score_impact(findings) == -100


# ---------------------------------------------------------------------------
# 10. compile_v2_result : cas vide
# ---------------------------------------------------------------------------


def test_compile_v2_result_empty():
    """Aucune constatation : measured=True, listes et compteurs a zero."""
    result = compile_v2_result([], DEFAULT_REGISTRY, lang="fr", budget={})
    assert result["measured"] is True
    assert result["findings"] == []
    assert result["per_family"] == {}
    assert result["score_impact"] == 0
    assert result["budget"] == {}
