# =============================================================================
# DomainRecon - Tests du scoring v2
# =============================================================================
# Verifie les seuils de grade, le bareme par famille, le melange avec le
# bareme legacy et le tri des findings pour les rapports.
# =============================================================================

from __future__ import annotations

from domainrecon.engine.core import (
    BilingualText,
    Evidence,
    EvidenceKind,
    Finding,
    RemediationSpec,
)
from domainrecon.engine.scoring import (
    FAMILY_WEIGHT,
    SEVERITY_IMPACT,
    blend_with_legacy,
    compute_global_score,
    compute_v2_scoring,
    grade_from_score,
    per_family_score,
    summarize_findings_for_report,
)

# ---------------------------------------------------------------------------
# Helpers : fabrication de findings de test, deterministes
# ---------------------------------------------------------------------------

def _make_remediation() -> RemediationSpec:
    return RemediationSpec(
        explanation=BilingualText("", ""),
        steps=BilingualText("", ""),
        config_snippet="",
        doc_url="",
    )


def _make_finding(
    module_id: str,
    finding_id: str,
    severity: str,
    score_impact: int,
) -> Finding:
    """Fabrique un Finding minimal avec severite et impact donnes."""
    evidence = Evidence(
        kind=EvidenceKind.OBSERVED,
        confidence=1.0,
        timestamp_ns=0,
        rtt_ms=0.0,
        raw_truncated=b"",
        samples=[],
        metadata={},
    )
    return Finding(
        module_id=module_id,
        finding_id=finding_id,
        severity=severity,
        title=BilingualText(fr="t", en="t"),
        evidence=evidence,
        score_impact=score_impact,
        remediation=_make_remediation(),
    )


# ---------------------------------------------------------------------------
# 1. Seuils de grade
# ---------------------------------------------------------------------------

def test_grade_from_score_boundaries():
    # A >= 90, B >= 75, C >= 60, D >= 40, F sinon ; clamp dans [0, 100].
    assert grade_from_score(90) == "A"
    assert grade_from_score(89) == "B"
    assert grade_from_score(75) == "B"
    assert grade_from_score(74) == "C"
    assert grade_from_score(60) == "C"
    assert grade_from_score(59) == "D"
    assert grade_from_score(40) == "D"
    assert grade_from_score(39) == "F"
    assert grade_from_score(0) == "F"
    assert grade_from_score(100) == "A"
    assert grade_from_score(101) == "A"
    assert grade_from_score(-5) == "F"


# ---------------------------------------------------------------------------
# 2. Impacts par defaut par severite
# ---------------------------------------------------------------------------

def test_severity_default_impact_ordering():
    assert SEVERITY_IMPACT["INFO"] == 0
    assert SEVERITY_IMPACT["LOW"] == -1
    assert SEVERITY_IMPACT["MEDIUM"] == -3
    assert SEVERITY_IMPACT["HIGH"] == -6
    assert SEVERITY_IMPACT["CRITICAL"] == -10
    # Monotonie stricte : chaque palier est strictement plus bas.
    ordered = [
        SEVERITY_IMPACT["INFO"],
        SEVERITY_IMPACT["LOW"],
        SEVERITY_IMPACT["MEDIUM"],
        SEVERITY_IMPACT["HIGH"],
        SEVERITY_IMPACT["CRITICAL"],
    ]
    for prev, curr in zip(ordered, ordered[1:], strict=False):
        assert curr < prev


# ---------------------------------------------------------------------------
# 3. Poids des familles
# ---------------------------------------------------------------------------

def test_family_weight_sums_to_one():
    total = sum(FAMILY_WEIGHT.values())
    assert abs(total - 1.00) < 1e-9


# ---------------------------------------------------------------------------
# 4. Famille mesuree sans finding
# ---------------------------------------------------------------------------

def test_per_family_score_empty_but_measured():
    result = per_family_score("network", [], measured_families={"network"})
    assert result["score"] == 100
    assert result["grade"] == "A"
    assert result["measured"] is True


# ---------------------------------------------------------------------------
# 5. Famille non mesuree
# ---------------------------------------------------------------------------

def test_per_family_score_not_measured():
    result = per_family_score("network", [], measured_families=set())
    assert result["score"] is None
    assert result["grade"] == "N/A"
    assert result["measured"] is False


# ---------------------------------------------------------------------------
# 6. Famille avec findings melanges
# ---------------------------------------------------------------------------

def test_per_family_score_with_findings():
    findings = [
        _make_finding("net_transport", "0001", "CRITICAL", -10),
        _make_finding("net_transport", "0002", "HIGH", -6),
        _make_finding("net_transport", "0003", "LOW", -1),
    ]
    result = per_family_score("network", findings, measured_families={"network"})
    assert result["score"] == 83
    assert result["grade"] == "B"
    assert result["measured"] is True


# ---------------------------------------------------------------------------
# 7. Global : une seule famille mesuree
# ---------------------------------------------------------------------------

def test_compute_global_score_single_family_measured():
    per_family = {family: {"score": None, "grade": "N/A", "measured": False} for family in FAMILY_WEIGHT}
    per_family["network"] = {"score": 50, "grade": "D", "measured": True}

    result = compute_global_score(per_family)

    assert result["score"] == 50
    assert result["grade"] == "D"
    # Les sept autres familles doivent apparaitre dans unmeasured.
    assert "network" not in result["unmeasured_families"]
    assert len(result["unmeasured_families"]) == len(FAMILY_WEIGHT) - 1


# ---------------------------------------------------------------------------
# 8. Global : toutes les familles mesurees a 100
# ---------------------------------------------------------------------------

def test_compute_global_score_all_measured_perfect():
    per_family = {
        family: {"score": 100, "grade": "A", "measured": True}
        for family in FAMILY_WEIGHT
    }
    result = compute_global_score(per_family)
    assert result["score"] == 100
    assert result["grade"] == "A"
    assert result["unmeasured_families"] == []


# ---------------------------------------------------------------------------
# 9. Pipeline complet
# ---------------------------------------------------------------------------

def test_compute_v2_scoring_end_to_end():
    findings_by_family = {
        "network": [_make_finding("net_transport", "0001", "LOW", -1)],
        "tls": [_make_finding("tls_lab", "0001", "MEDIUM", -3)],
    }
    result = compute_v2_scoring(findings_by_family)

    # Forme : global + per_family avec toutes les familles.
    assert "global" in result
    assert "per_family" in result
    assert set(result["per_family"].keys()) == set(FAMILY_WEIGHT.keys())

    # Familles mesurees : score numerique, grade lettre.
    assert result["per_family"]["network"]["measured"] is True
    assert result["per_family"]["network"]["score"] == 99
    assert result["per_family"]["tls"]["measured"] is True
    assert result["per_family"]["tls"]["score"] == 97

    # Non mesurees : score None, grade N/A.
    assert result["per_family"]["web"]["measured"] is False
    assert result["per_family"]["web"]["score"] is None
    assert result["per_family"]["web"]["grade"] == "N/A"

    # Global : grade pertinent.
    assert isinstance(result["global"]["score"], int)
    assert result["global"]["grade"] in {"A", "B", "C", "D", "F"}


# ---------------------------------------------------------------------------
# 10. Fusion equilibree avec le legacy
# ---------------------------------------------------------------------------

def test_blend_with_legacy_balanced():
    legacy = {"score": 80, "grade": "B"}
    v2 = {"global": {"score": 60, "grade": "C"}}
    result = blend_with_legacy(legacy, v2, v2_weight=0.5)
    assert result["score"] == 70
    assert result["grade"] == "C"
    assert result["source"] == "blend"


# ---------------------------------------------------------------------------
# 11. Fusion : v2 absent
# ---------------------------------------------------------------------------

def test_blend_with_legacy_v2_missing():
    legacy = {"score": 80, "grade": "B"}
    v2 = {"global": {"score": None, "grade": "N/A"}}
    result = blend_with_legacy(legacy, v2, v2_weight=0.5)
    assert result["score"] == 80
    assert result["grade"] == "B"
    assert result["source"] == "legacy"


# ---------------------------------------------------------------------------
# 12. Resume de findings : tri par severite
# ---------------------------------------------------------------------------

def test_summarize_findings_for_report_sorts_by_severity():
    low = _make_finding("m1", "0001", "LOW", -1)
    critical = _make_finding("m2", "0001", "CRITICAL", -10)
    high = _make_finding("m3", "0001", "HIGH", -6)

    ordered = summarize_findings_for_report([low, critical, high])

    assert [f.severity for f in ordered] == ["CRITICAL", "HIGH", "LOW"]
