# =============================================================================
# DomainRecon - Rapports v2 : PDF
# =============================================================================
# Le PDF v2 est tiré du HTML v2 (reports.v2_html.render_v2_html) et passe par
# le meme pipeline Chromium/Playwright que reports.pdf : page chargee depuis
# la memoire, JavaScript desactive, reseau refuse. Chromium absent ou v2_html
# manquant : PdfUnavailableError, les autres sorties v2 restent disponibles.
# =============================================================================

from __future__ import annotations

import logging
from typing import Any

from .pdf import PdfUnavailableError, html_to_pdf

logger = logging.getLogger(__name__)

_SUPPORTED_LANGS = ("fr", "en")


def _normalize_lang(lang: str) -> str:
    # Garde-fou : seules les deux langues cataloguees sont servies.
    code = (lang or "fr").strip().lower()
    if code not in _SUPPORTED_LANGS:
        return "fr"
    return code


async def render_v2_pdf(payload: dict[str, Any], lang: str = "fr") -> bytes:
    """PDF v2 (A4) rendu depuis le HTML v2 du payload.

    Delegue d'abord a reports.v2_html.render_v2_html pour obtenir la page HTML
    deterministe, puis la passe au meme moteur Chromium que reports.pdf. Toute
    absence du moteur (Playwright, Chromium) ou du module v2_html est signalee
    par PdfUnavailableError, afin que les autres formats du rapport puissent
    continuer a etre produits.
    """

    try:
        from .v2_html import render_v2_html
    except ImportError as exc:
        logger.warning("Module v2_html indisponible pour le PDF v2 : %s", exc)
        raise PdfUnavailableError(
            "Le rendu HTML v2 est indisponible : impossible de produire le PDF v2."
        ) from exc

    normalized = _normalize_lang(lang)

    try:
        html = render_v2_html(payload, lang=normalized)
    except TypeError:
        # Compatibilite : signature sans mot-cle `lang` -> positionnel.
        html = render_v2_html(payload, normalized)

    if not isinstance(html, str) or not html:
        raise PdfUnavailableError("Le HTML v2 produit est vide : PDF non generable.")

    # html_to_pdf releve PdfUnavailableError si Chromium/Playwright manque ou
    # echoue : on laisse remonter tel quel, sans reemballage.
    return await html_to_pdf(html)
