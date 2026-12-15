# =============================================================================
# DomainRecon - Ligne de commande : domainrecon history
# =============================================================================

from __future__ import annotations

import argparse
import json

from ._common import add_lang, grade_of, open_storage, table


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "history",
        help="historique des scans",
        description="Liste les scans enregistrés, du plus récent au plus ancien.",
    )
    parser.add_argument("-n", "--limit", type=int, default=20, help="nombre de scans (défaut : 20)")
    parser.add_argument("--domain", help="filtre sur le domaine (texte contenu)")
    parser.add_argument(
        "--grade", type=str.upper, choices=("A", "B", "C", "D", "F", "N/A"), help="filtre sur la note"
    )
    parser.add_argument("--status", choices=("success", "partial", "error"), help="filtre sur le statut")
    parser.add_argument(
        "--with-v2",
        action="store_true",
        help="n'affiche que les scans disposant d'une note v2 postfrontier",
    )
    parser.add_argument(
        "--format", choices=("text", "json"), default="text", help="présentation (défaut : text)"
    )
    add_lang(parser)
    parser.set_defaults(handler=run)


def _v2_grade(v2_score: object) -> str:
    """Note v2 lisible (A à F) depuis la colonne v2_score, sinon « - »."""
    if not isinstance(v2_score, dict):
        return "-"
    grade = grade_of({"security_score": v2_score})
    return grade if grade != "N/A" else "-"


def _rows(args: argparse.Namespace) -> tuple[int, list[dict]]:
    from sqlalchemy.orm import load_only

    from ..api.routes.history import _grade_filter
    from ..core.database import SessionLocal
    from ..core.models import Scan

    with_v2 = bool(getattr(args, "with_v2", False))
    limit = max(1, args.limit)

    with SessionLocal() as db:
        query = db.query(Scan)
        if args.domain and args.domain.strip():
            query = query.filter(Scan.domain.icontains(args.domain.strip(), autoescape=True))
        if args.grade:
            query = query.filter(_grade_filter(args.grade))
        if args.status:
            query = query.filter(Scan.status == args.status)
        if with_v2:
            # Les anciens scans n'ont pas de v2_score ; on exclut NULL côté SQL,
            # le filtrage fin (grade dérivable) se fait en Python plus bas.
            query = query.filter(Scan.v2_score.isnot(None))
        total = query.count()
        scans = (
            query.options(
                load_only(
                    Scan.domain,
                    Scan.security_score,
                    Scan.v2_score,
                    Scan.scan_timestamp,
                    Scan.status,
                    Scan.profile,
                )
            )
            .order_by(Scan.scan_timestamp.desc(), Scan.id.desc())
            .limit(limit if not with_v2 else max(limit * 4, limit))
            .all()
        )
        rows = []
        for scan in scans:
            score = scan.security_score if isinstance(scan.security_score, dict) else {}
            value = score.get("score")
            v2 = _v2_grade(scan.v2_score)
            if with_v2 and v2 == "-":
                continue
            rows.append(
                {
                    "id": scan.id,
                    "domain": scan.domain,
                    "timestamp": scan.scan_timestamp.strftime("%Y-%m-%d %H:%M")
                    if scan.scan_timestamp
                    else "",
                    "grade": grade_of({"security_score": score}),
                    "v2": v2,
                    "score": value
                    if isinstance(value, (int, float)) and not isinstance(value, bool)
                    else None,
                    "status": scan.status,
                    "profile": scan.profile,
                }
            )
            if len(rows) >= limit:
                break
    if with_v2:
        total = len(rows) if len(rows) < limit else total
    return total, rows


def run(args: argparse.Namespace) -> int:
    open_storage()
    total, rows = _rows(args)
    if args.format == "json":
        print(json.dumps({"total": total, "scans": rows}, ensure_ascii=False, indent=2))
        return 0
    if not rows:
        print("Aucun scan enregistré." if args.lang == "fr" else "No scan recorded.")
        return 0
    with_v2 = bool(getattr(args, "with_v2", False))
    if with_v2:
        headers = ("ID", "DATE (UTC)", "DOMAINE", "NOTE", "SCORE", "STATUT", "PROFIL", "V2")
        body = [
            (
                r["id"],
                r["timestamp"],
                r["domain"],
                r["grade"],
                "" if r["score"] is None else f"{r['score']:g}",
                r["status"],
                r["profile"] or "",
                r["v2"],
            )
            for r in rows
        ]
    else:
        headers = ("ID", "DATE (UTC)", "DOMAINE", "NOTE", "SCORE", "STATUT", "PROFIL")
        body = [
            (
                r["id"],
                r["timestamp"],
                r["domain"],
                r["grade"],
                "" if r["score"] is None else f"{r['score']:g}",
                r["status"],
                r["profile"] or "",
            )
            for r in rows
        ]
    print(table(headers, body))
    if total > len(rows):
        print(f"\n{len(rows)} scan(s) affiché(s) sur {total} (voir --limit).")
    return 0
