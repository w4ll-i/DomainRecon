"""Famille mail: SMTP smuggling, SPF/DKIM/DMARC, MTA-STS/DANE/TLS-RPT.

Trois sondes asynchrones:
- probe_smtp_smuggling_behav: audit SMTP (banner, EHLO, smuggling CVE-2023-51764,
  catch-all, VRFY/EXPN).
- probe_spf_dkim_dmarc_deep: audit profond des politiques d'authentification mail.
- probe_mta_sts_dane_rpt: cross-check TLS transport (MTA-STS, TLS-RPT, DANE/TLSA).

Dependances: standard library + dnspython + httpx + cryptography (deja presentes
dans le projet). Deterministe, fail-closed sur erreur reseau.
"""

from __future__ import annotations

import asyncio
import base64
import re
import ssl
import time
from dataclasses import dataclass
from typing import Any

import httpx

try:
    import dns.asyncresolver
    import dns.exception
    import dns.flags
    import dns.message
    import dns.name
    import dns.rdatatype
    import dns.resolver

    _DNSPY_AVAILABLE = True
except ImportError:  # pragma: no cover
    _DNSPY_AVAILABLE = False

try:
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes as _crypto_hashes
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

    _CRYPTO_AVAILABLE = True
except ImportError:  # pragma: no cover
    _CRYPTO_AVAILABLE = False

from domainrecon.engine.core import (
    AIMDController,
    BilingualText,
    Evidence,
    EvidenceKind,
    Finding,
    RemediationSpec,
    StealthLevel,
)

# ---------------------------------------------------------------------------
# Constantes et tables
# ---------------------------------------------------------------------------

_MODULE_ID = "mail_security"

# Timeouts (secondes) par palier de furtivite.
_TIMEOUTS: dict[StealthLevel, float] = {
    StealthLevel.F0_PASSIVE: 2.0,
    StealthLevel.F1_QUASI_PASSIVE: 3.0,
    StealthLevel.F2_LIGHT: 4.0,
    StealthLevel.F3_MEASURED: 5.0,
    StealthLevel.F4_ACTIVE: 7.0,
    StealthLevel.F5_INTRUSIVE: 10.0,
}

# Impact de score canonique par severite.
_SEVERITY_SCORE: dict[str, int] = {
    "INFO": 0,
    "LOW": -1,
    "MEDIUM": -3,
    "HIGH": -6,
    "CRITICAL": -8,
}

_DEFAULT_DKIM_SELECTORS: tuple[str, ...] = (
    "default",
    "google",
    "selector1",
    "selector2",
    "k1",
    "mail",
)

_HOSTNAME_SAFE = re.compile(r"^[A-Za-z0-9.\-]{1,253}$")


# ---------------------------------------------------------------------------
# Helpers partages
# ---------------------------------------------------------------------------


def _stealth_blocks(stealth: StealthLevel) -> bool:
    """Vrai si le palier interdit toute emission sortante."""
    return stealth == StealthLevel.F0_PASSIVE


def _timeout_for(stealth: StealthLevel) -> float:
    """Timeout reseau associe au palier de furtivite."""
    return _TIMEOUTS.get(stealth, 4.0)


def _remediation(
    fr_expl: str,
    en_expl: str,
    fr_steps: str,
    en_steps: str,
    snippet: str = "",
    doc_url: str = "https://datatracker.ietf.org/doc/html/rfc5321",
) -> RemediationSpec:
    """Fabrique compacte d'une RemediationSpec bilingue."""
    return RemediationSpec(
        explanation=BilingualText(fr=fr_expl, en=en_expl),
        steps=BilingualText(fr=fr_steps, en=en_steps),
        config_snippet=snippet,
        doc_url=doc_url,
    )


def _make_evidence(
    kind: EvidenceKind,
    confidence: float,
    rtt_ms: float,
    raw: bytes,
    metadata: dict[str, Any] | None = None,
) -> Evidence:
    """Construit une Evidence avec troncature defensive a 512 octets."""
    return Evidence(
        kind=kind,
        confidence=confidence,
        timestamp_ns=time.time_ns(),
        rtt_ms=rtt_ms,
        raw_truncated=(raw or b"")[:512],
        samples=[],
        metadata=dict(metadata or {}),
    )


def _finding(
    finding_id: str,
    severity: str,
    title_fr: str,
    title_en: str,
    evidence: Evidence,
    remediation: RemediationSpec,
    score: int | None = None,
) -> Finding:
    """Raccourci bilingue pour fabriquer un Finding."""
    impact = _SEVERITY_SCORE.get(severity, 0) if score is None else score
    return Finding(
        module_id=_MODULE_ID,
        finding_id=finding_id,
        severity=severity,
        title=BilingualText(fr=title_fr, en=title_en),
        evidence=evidence,
        score_impact=impact,
        remediation=remediation,
    )


def _is_valid_host(name: str) -> bool:
    """Garde-fou syntaxique sur un nom d'hote."""
    if not name:
        return False
    stripped = name.rstrip(".")
    if not stripped or len(stripped) > 253:
        return False
    return bool(_HOSTNAME_SAFE.match(stripped))


# ---------------------------------------------------------------------------
# Resolveur dnspython asynchrone fail-closed
# ---------------------------------------------------------------------------


def _make_resolver(resolver_ip: str, timeout: float) -> Any:
    """Instancie un resolver asynchrone pointant sur resolver_ip."""
    if not _DNSPY_AVAILABLE:
        return None
    try:
        res = dns.asyncresolver.Resolver(configure=False)
        res.nameservers = [resolver_ip]
        res.lifetime = timeout
        res.timeout = timeout
        return res
    except Exception:
        return None


async def _resolve_txt(resolver: Any, qname: str) -> tuple[list[str], float, bytes]:
    """Resout les TXT, retourne (chaines, rtt_ms, raw_wire_truncated)."""
    if resolver is None:
        return [], 0.0, b""
    start = time.monotonic()
    try:
        answer = await resolver.resolve(qname, "TXT", raise_on_no_answer=False)
    except Exception:
        return [], (time.monotonic() - start) * 1000.0, b""
    rtt_ms = (time.monotonic() - start) * 1000.0
    strings: list[str] = []
    try:
        for rr in answer:
            if hasattr(rr, "strings"):
                parts: list[str] = []
                for chunk in rr.strings:
                    try:
                        parts.append(chunk.decode("utf-8", errors="replace"))
                    except Exception:
                        parts.append("")
                strings.append("".join(parts))
    except Exception:
        pass
    raw = b""
    try:
        if answer.response is not None:
            raw = answer.response.to_wire()[:512]
    except Exception:
        raw = b""
    return strings, rtt_ms, raw


async def _resolve_mx(resolver: Any, qname: str) -> list[tuple[int, str]]:
    """Liste les MX (preference, exchange) tries par preference croissante."""
    if resolver is None:
        return []
    try:
        answer = await resolver.resolve(qname, "MX", raise_on_no_answer=False)
    except Exception:
        return []
    out: list[tuple[int, str]] = []
    try:
        for rr in answer:
            pref = int(getattr(rr, "preference", 0))
            exchange = str(getattr(rr, "exchange", "")).rstrip(".")
            if exchange:
                out.append((pref, exchange))
    except Exception:
        return []
    out.sort(key=lambda t: t[0])
    return out


async def _resolve_a_count(resolver: Any, qname: str) -> int:
    """Compte les enregistrements A pour qname (0 si NXDOMAIN/NODATA)."""
    if resolver is None:
        return 0
    try:
        answer = await resolver.resolve(qname, "A", raise_on_no_answer=False)
    except Exception:
        return 0
    try:
        return sum(1 for _ in answer)
    except Exception:
        return 0


async def _resolve_tlsa(
    resolver: Any,
    qname: str,
) -> tuple[list[tuple[int, int, int, bytes]], bool, bytes]:
    """Resout TLSA; retourne (records, ad_bit, raw_wire)."""
    if resolver is None:
        return [], False, b""
    try:
        answer = await resolver.resolve(qname, "TLSA", raise_on_no_answer=False)
    except Exception:
        return [], False, b""
    records: list[tuple[int, int, int, bytes]] = []
    try:
        for rr in answer:
            usage = int(getattr(rr, "usage", 0))
            selector = int(getattr(rr, "selector", 0))
            mtype = int(getattr(rr, "mtype", 0))
            cert = bytes(getattr(rr, "cert", b""))
            records.append((usage, selector, mtype, cert))
    except Exception:
        return [], False, b""
    ad_bit = False
    raw = b""
    try:
        if answer.response is not None:
            ad_bit = bool(answer.response.flags & dns.flags.AD)
            raw = answer.response.to_wire()[:512]
    except Exception:
        pass
    return records, ad_bit, raw


# ---------------------------------------------------------------------------
# SMTP: dialogue minimal asynchrone
# ---------------------------------------------------------------------------


@dataclass
class _SmtpTurn:
    """Un tour de dialogue SMTP: ligne envoyee, reponses brutes, code, rtt."""

    sent: bytes
    received: bytes
    code: int
    rtt_ms: float


@dataclass
class _SmtpSession:
    """Session SMTP ouverte en TCP clair (pas de STARTTLS pour l'audit)."""

    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    banner: bytes
    banner_rtt_ms: float

    async def close(self) -> None:
        """Ferme la session proprement, swallow sur erreur."""
        try:
            self.writer.write(b"QUIT\r\n")
            try:
                await asyncio.wait_for(self.writer.drain(), timeout=1.0)
            except Exception:
                pass
        except Exception:
            pass
        try:
            self.writer.close()
        except Exception:
            pass


async def _smtp_read_reply(
    reader: asyncio.StreamReader,
    timeout: float,
) -> tuple[int, bytes]:
    """Lit une reponse SMTP multi-lignes (code + donnees brutes)."""
    buf = bytearray()
    code = 0
    try:
        while True:
            line = await asyncio.wait_for(reader.readline(), timeout=timeout)
            if not line:
                break
            buf.extend(line)
            if len(line) >= 4:
                try:
                    cur_code = int(line[:3])
                except ValueError:
                    cur_code = 0
                code = cur_code
                sep = chr(line[3]) if len(line) >= 4 else " "
                if sep == " ":
                    break
            if len(buf) > 65536:
                break
    except (asyncio.TimeoutError, OSError, ValueError):
        pass
    return code, bytes(buf)


async def _smtp_cmd(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    cmd: bytes,
    timeout: float,
) -> _SmtpTurn:
    """Envoie une commande SMTP et collecte la reponse multi-ligne."""
    start = time.monotonic()
    try:
        writer.write(cmd)
        await asyncio.wait_for(writer.drain(), timeout=timeout)
    except (OSError, asyncio.TimeoutError):
        return _SmtpTurn(sent=cmd, received=b"", code=0, rtt_ms=0.0)
    code, received = await _smtp_read_reply(reader, timeout)
    rtt_ms = (time.monotonic() - start) * 1000.0
    return _SmtpTurn(sent=cmd, received=received, code=code, rtt_ms=rtt_ms)


async def _smtp_connect(host: str, port: int, timeout: float) -> _SmtpSession | None:
    """Ouvre une connexion TCP vers host:port et lit la banner. None sur echec."""
    start = time.monotonic()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host=host, port=port),
            timeout=timeout,
        )
    except (OSError, asyncio.TimeoutError, ValueError):
        return None
    code, banner = await _smtp_read_reply(reader, timeout)
    if code == 0:
        try:
            writer.close()
        except Exception:
            pass
        return None
    rtt_ms = (time.monotonic() - start) * 1000.0
    return _SmtpSession(
        reader=reader,
        writer=writer,
        banner=banner,
        banner_rtt_ms=rtt_ms,
    )


def _parse_ehlo_caps(ehlo_reply: bytes) -> dict[str, Any]:
    """Extrait les capacites d'une reponse EHLO (STARTTLS, SIZE, AUTH, ...)."""
    caps: dict[str, Any] = {
        "starttls": False,
        "pipelining": False,
        "eight_bit": False,
        "size": 0,
        "auth": [],
        "vrfy": False,
        "expn": False,
        "chunking": False,
    }
    text = ehlo_reply.decode("latin-1", errors="replace")
    for line in text.splitlines():
        line_stripped = line[4:].strip() if len(line) >= 4 else line.strip()
        if not line_stripped:
            continue
        upper = line_stripped.upper()
        if upper == "STARTTLS":
            caps["starttls"] = True
        elif upper == "PIPELINING":
            caps["pipelining"] = True
        elif upper == "8BITMIME":
            caps["eight_bit"] = True
        elif upper == "CHUNKING":
            caps["chunking"] = True
        elif upper == "VRFY":
            caps["vrfy"] = True
        elif upper == "EXPN":
            caps["expn"] = True
        elif upper.startswith("SIZE"):
            parts = line_stripped.split()
            if len(parts) >= 2 and parts[1].isdigit():
                caps["size"] = int(parts[1])
        elif upper.startswith("AUTH"):
            mechs = line_stripped.split()[1:]
            caps["auth"] = [m.upper() for m in mechs]
    return caps


# ---------------------------------------------------------------------------
# Probe 1: SMTP smuggling + catch-all + VRFY/EXPN
# ---------------------------------------------------------------------------


async def probe_smtp_smuggling_behav(
    target_mx: str,
    aimd: AIMDController,
    stealth: StealthLevel,
    from_addr: str = "test@invalid.example",
    rcpt_addr: str = "postmaster",
) -> list[Finding]:
    """Audit comportemental SMTP: smuggling CVE-2023-51764, catch-all, VRFY/EXPN.

    Sequence: TCP 25, banner, EHLO, test smuggling (<CR><LF>.<CR>), test catch-all,
    test VRFY/EXPN sur un alias systeme. Chaque etape appelle aimd.acquire; les
    512 premiers octets de la reponse DATA sont captures dans l'Evidence.
    """
    if _stealth_blocks(stealth) or not target_mx or not _is_valid_host(target_mx):
        return []

    timeout = _timeout_for(stealth)
    findings: list[Finding] = []

    await aimd.acquire(stealth)
    session = await _smtp_connect(target_mx, 25, timeout)
    if session is None:
        aimd.on_throttle_or_drop()
        return []
    aimd.on_success()

    try:
        # 1) EHLO et capacites.
        await aimd.acquire(stealth)
        ehlo_turn = await _smtp_cmd(
            session.reader,
            session.writer,
            b"EHLO domainrecon.audit\r\n",
            timeout,
        )
        if ehlo_turn.code == 0:
            aimd.on_throttle_or_drop()
            return findings
        aimd.on_success()
        caps = _parse_ehlo_caps(ehlo_turn.received)

        # Note capacites: pas une faute en soi, metadata pour contexte.
        findings.append(
            _finding(
                finding_id="smtp_capabilities",
                severity="INFO",
                title_fr="Capacites SMTP annoncees par EHLO",
                title_en="SMTP capabilities advertised via EHLO",
                evidence=_make_evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=0.95,
                    rtt_ms=ehlo_turn.rtt_ms,
                    raw=ehlo_turn.received,
                    metadata={
                        "mx": target_mx,
                        "banner": session.banner.decode("latin-1", errors="replace")[:200],
                        "capabilities": caps,
                    },
                ),
                remediation=_remediation(
                    fr_expl="Capacites exposees publiquement par le serveur de reception.",
                    en_expl="Capabilities publicly advertised by the receiving server.",
                    fr_steps="Verifier que seules les capacites necessaires sont annoncees.",
                    en_steps="Ensure only the necessary capabilities are advertised.",
                    doc_url="https://datatracker.ietf.org/doc/html/rfc5321#section-4.1.1.1",
                ),
            )
        )

        # 2) Absence de STARTTLS: HIGH si STARTTLS absent sur port 25 submission.
        if not caps.get("starttls"):
            findings.append(
                _finding(
                    finding_id="smtp_starttls_absent",
                    severity="HIGH",
                    title_fr="STARTTLS absent sur le MX",
                    title_en="STARTTLS missing on MX",
                    evidence=_make_evidence(
                        kind=EvidenceKind.OBSERVED,
                        confidence=0.95,
                        rtt_ms=ehlo_turn.rtt_ms,
                        raw=ehlo_turn.received,
                        metadata={"mx": target_mx, "capabilities": caps},
                    ),
                    remediation=_remediation(
                        fr_expl="Sans STARTTLS, les echanges circulent en clair sur Internet.",
                        en_expl="Without STARTTLS, mail transits in cleartext across the Internet.",
                        fr_steps="Deployer un certificat valide et activer STARTTLS cote MX.",
                        en_steps="Deploy a valid certificate and enable STARTTLS on the MX.",
                        doc_url="https://datatracker.ietf.org/doc/html/rfc3207",
                    ),
                )
            )

        # 3) Test SMTP smuggling CVE-2023-51764.
        # Envoi d'un message avec une sequence "<CR><LF>.<CR>" malformee (manque LF).
        # Un serveur conforme doit rejeter ou traiter comme fin de donnees uniforme.
        smuggling_evidence: bytes = b""
        smuggling_accepted = False
        smuggling_rtt = 0.0
        try:
            # MAIL FROM.
            await aimd.acquire(stealth)
            mail_turn = await _smtp_cmd(
                session.reader,
                session.writer,
                f"MAIL FROM:<{from_addr}>\r\n".encode("ascii", errors="replace"),
                timeout,
            )
            if mail_turn.code in (250, 251):
                aimd.on_success()
                # RCPT TO: cible qui doit exister (postmaster@domain).
                await aimd.acquire(stealth)
                rcpt_full = rcpt_addr if "@" in rcpt_addr else f"{rcpt_addr}@{target_mx}"
                rcpt_turn = await _smtp_cmd(
                    session.reader,
                    session.writer,
                    f"RCPT TO:<{rcpt_full}>\r\n".encode("ascii", errors="replace"),
                    timeout,
                )
                if rcpt_turn.code in (250, 251):
                    aimd.on_success()
                    # DATA.
                    await aimd.acquire(stealth)
                    data_turn = await _smtp_cmd(
                        session.reader,
                        session.writer,
                        b"DATA\r\n",
                        timeout,
                    )
                    if data_turn.code == 354:
                        aimd.on_success()
                        # Payload avec sequence malformee: le corps contient
                        # <CR><LF>.<CR> au lieu de <CR><LF>.<CR><LF>.
                        # Les serveurs vulnerables acceptent le frame tronque.
                        payload = (
                            b"From: audit@invalid.example\r\n"
                            b"To: " + rcpt_full.encode("ascii", errors="replace") + b"\r\n"
                            b"Subject: audit-smuggling\r\n"
                            b"\r\n"
                            b"audit payload\r\n"
                            b"\r\n.\r"
                            b"SMUGGLED: this should never be seen as a new frame\r\n"
                            b"\r\n.\r\n"
                        )
                        smuggling_start = time.monotonic()
                        try:
                            session.writer.write(payload)
                            await asyncio.wait_for(session.writer.drain(), timeout=timeout)
                        except Exception:
                            pass
                        code, smuggling_evidence = await _smtp_read_reply(
                            session.reader,
                            timeout,
                        )
                        smuggling_rtt = (time.monotonic() - smuggling_start) * 1000.0
                        # Un code 250 OK sur un DATA avec LF manquant peut
                        # indiquer l'acceptation du frame tronque.
                        if code == 250:
                            smuggling_accepted = True
                        aimd.on_success()
                    else:
                        aimd.on_throttle_or_drop()
                else:
                    aimd.on_throttle_or_drop()
            else:
                aimd.on_throttle_or_drop()
        except Exception:
            smuggling_accepted = False

        if smuggling_accepted:
            findings.append(
                _finding(
                    finding_id="smtp_smuggling_cve_2023_51764",
                    severity="CRITICAL",
                    title_fr="SMTP smuggling accepte (CVE-2023-51764)",
                    title_en="SMTP smuggling accepted (CVE-2023-51764)",
                    evidence=_make_evidence(
                        kind=EvidenceKind.OBSERVED,
                        confidence=0.9,
                        rtt_ms=smuggling_rtt,
                        raw=smuggling_evidence,
                        metadata={
                            "mx": target_mx,
                            "payload_frame": "CRLF.CR without trailing LF",
                            "response_code": 250,
                        },
                    ),
                    remediation=_remediation(
                        fr_expl="Le serveur accepte un terminator malforme et autorise l'injection d'un second message spoofe.",
                        en_expl="The server accepts a malformed terminator and allows injection of a second spoofed message.",
                        fr_steps="Mettre a jour Postfix/Exim/Sendmail ou appliquer les mitigations: smtpd_forbid_bare_newline=yes.",
                        en_steps="Upgrade Postfix/Exim/Sendmail or apply mitigations: smtpd_forbid_bare_newline=yes.",
                        snippet="# Postfix:\nsmtpd_forbid_bare_newline = yes\nsmtpd_forbid_bare_newline_exclusions = $mynetworks\n",
                        doc_url="https://nvd.nist.gov/vuln/detail/CVE-2023-51764",
                    ),
                    score=-5,
                )
            )

        # 4) Catch-all: RCPT TO sur un mailbox aleatoire mais deterministe.
        # Utilise un suffixe stable derive du MX pour rester deterministe.
        # Si session.writer est utilisable, reset avec RSET.
        try:
            await aimd.acquire(stealth)
            rset_turn = await _smtp_cmd(
                session.reader,
                session.writer,
                b"RSET\r\n",
                timeout,
            )
            if rset_turn.code != 250:
                raise RuntimeError("rset_failed")
            aimd.on_success()

            # MAIL FROM pour catch-all probe.
            await aimd.acquire(stealth)
            mail_turn = await _smtp_cmd(
                session.reader,
                session.writer,
                f"MAIL FROM:<{from_addr}>\r\n".encode("ascii", errors="replace"),
                timeout,
            )
            if mail_turn.code not in (250, 251):
                raise RuntimeError("mail_from_failed")
            aimd.on_success()

            # Local part aleatoire deterministe.
            # Le domaine est deduit du MX si rcpt_addr est juste un local part.
            if "@" in rcpt_addr:
                target_domain = rcpt_addr.split("@", 1)[1]
            else:
                parts = target_mx.split(".")
                target_domain = ".".join(parts[-2:]) if len(parts) >= 2 else target_mx
            random_local = "aud-xq7k4-noexist-" + target_mx.replace(".", "-")[:16]
            random_rcpt = f"{random_local}@{target_domain}"

            await aimd.acquire(stealth)
            catch_turn = await _smtp_cmd(
                session.reader,
                session.writer,
                f"RCPT TO:<{random_rcpt}>\r\n".encode("ascii", errors="replace"),
                timeout,
            )
            if catch_turn.code in (250, 251):
                aimd.on_success()
                findings.append(
                    _finding(
                        finding_id="smtp_catch_all",
                        severity="MEDIUM",
                        title_fr="Catch-all SMTP: boite inexistante acceptee",
                        title_en="SMTP catch-all: non-existent mailbox accepted",
                        evidence=_make_evidence(
                            kind=EvidenceKind.OBSERVED,
                            confidence=0.85,
                            rtt_ms=catch_turn.rtt_ms,
                            raw=catch_turn.received,
                            metadata={
                                "mx": target_mx,
                                "rcpt": random_rcpt,
                                "code": catch_turn.code,
                            },
                        ),
                        remediation=_remediation(
                            fr_expl="Une boite inexistante acceptee facilite le mail bombing et l'enumeration.",
                            en_expl="Accepting non-existent mailboxes enables mail bombing and enumeration.",
                            fr_steps="Rejeter les destinataires inconnus avec 550 User unknown.",
                            en_steps="Reject unknown recipients with 550 User unknown.",
                            doc_url="https://datatracker.ietf.org/doc/html/rfc5321#section-3.3",
                        ),
                        score=-3,
                    )
                )
            else:
                aimd.on_success()
        except Exception:
            pass

        # 5) VRFY / EXPN enabled: possibilite d'enumeration.
        if caps.get("vrfy"):
            await aimd.acquire(stealth)
            vrfy_turn = await _smtp_cmd(
                session.reader,
                session.writer,
                b"VRFY postmaster\r\n",
                timeout,
            )
            if vrfy_turn.code in (250, 251, 252):
                aimd.on_success()
                findings.append(
                    _finding(
                        finding_id="smtp_vrfy_enabled",
                        severity="LOW",
                        title_fr="VRFY actif: enumeration des alias possible",
                        title_en="VRFY enabled: alias enumeration possible",
                        evidence=_make_evidence(
                            kind=EvidenceKind.OBSERVED,
                            confidence=0.9,
                            rtt_ms=vrfy_turn.rtt_ms,
                            raw=vrfy_turn.received,
                            metadata={"mx": target_mx, "code": vrfy_turn.code},
                        ),
                        remediation=_remediation(
                            fr_expl="VRFY permet d'enumerer les comptes locaux.",
                            en_expl="VRFY allows enumeration of local accounts.",
                            fr_steps="Desactiver VRFY (smtpd_disable_vrfy_command = yes).",
                            en_steps="Disable VRFY (smtpd_disable_vrfy_command = yes).",
                            snippet="# Postfix:\nsmtpd_disable_vrfy_command = yes\n",
                            doc_url="https://datatracker.ietf.org/doc/html/rfc5321#section-3.5.1",
                        ),
                        score=-2,
                    )
                )
            else:
                aimd.on_success()

        if caps.get("expn"):
            await aimd.acquire(stealth)
            expn_turn = await _smtp_cmd(
                session.reader,
                session.writer,
                b"EXPN postmaster\r\n",
                timeout,
            )
            if expn_turn.code in (250, 251, 252):
                aimd.on_success()
                findings.append(
                    _finding(
                        finding_id="smtp_expn_enabled",
                        severity="LOW",
                        title_fr="EXPN actif: enumeration des listes possible",
                        title_en="EXPN enabled: list expansion possible",
                        evidence=_make_evidence(
                            kind=EvidenceKind.OBSERVED,
                            confidence=0.9,
                            rtt_ms=expn_turn.rtt_ms,
                            raw=expn_turn.received,
                            metadata={"mx": target_mx, "code": expn_turn.code},
                        ),
                        remediation=_remediation(
                            fr_expl="EXPN revele la composition des mailing lists internes.",
                            en_expl="EXPN discloses the composition of internal mailing lists.",
                            fr_steps="Desactiver EXPN sur le MX public.",
                            en_steps="Disable EXPN on the public MX.",
                            doc_url="https://datatracker.ietf.org/doc/html/rfc5321#section-3.5.2",
                        ),
                        score=-2,
                    )
                )
            else:
                aimd.on_success()
    finally:
        await session.close()

    return findings


# ---------------------------------------------------------------------------
# SPF: parsing et compte de lookups
# ---------------------------------------------------------------------------

_SPF_MECH = re.compile(
    r"(?P<qual>[+\-?~])?(?P<name>all|include|a|mx|ptr|ip4|ip6|exists|redirect|exp)"
    r"(?:[:=](?P<arg>[^\s]+))?",
    re.IGNORECASE,
)


def _parse_spf(txt: str) -> list[tuple[str, str, str]]:
    """Decompose un enregistrement SPF en (qualifier, mechanism, argument)."""
    out: list[tuple[str, str, str]] = []
    if not txt.lower().startswith("v=spf1"):
        return out
    for match in _SPF_MECH.finditer(txt):
        name = (match.group("name") or "").lower()
        qual = match.group("qual") or "+"
        arg = (match.group("arg") or "").strip()
        out.append((qual, name, arg))
    return out


async def _count_spf_lookups(
    resolver: Any,
    domain: str,
    depth: int = 0,
    visited: set[str] | None = None,
) -> tuple[int, int, list[str]]:
    """Compte lookups et void lookups selon RFC 7208.

    Retourne (lookups_count, void_count, trail).
    """
    if visited is None:
        visited = set()
    if depth > 10 or not domain or domain in visited:
        return 0, 0, []
    visited.add(domain)
    trail: list[str] = [domain]
    txts, _rtt, _raw = await _resolve_txt(resolver, domain)
    spf_record = ""
    for t in txts:
        if t.lower().startswith("v=spf1"):
            spf_record = t
            break
    if not spf_record:
        return 0, 1 if depth > 0 else 0, trail
    parsed = _parse_spf(spf_record)
    lookups = 0
    voids = 0
    for _qual, mech, arg in parsed:
        if mech in ("include", "redirect"):
            if not arg:
                continue
            lookups += 1
            sub_lk, sub_void, sub_trail = await _count_spf_lookups(
                resolver,
                arg,
                depth + 1,
                visited,
            )
            lookups += sub_lk
            voids += sub_void
            trail.extend(sub_trail)
        elif mech in ("a", "mx"):
            target = arg or domain
            lookups += 1
            try:
                answer = await resolver.resolve(
                    target,
                    "A" if mech == "a" else "MX",
                    raise_on_no_answer=False,
                )
                if answer is None or not list(answer):
                    voids += 1
            except Exception:
                voids += 1
        elif mech == "ptr":
            lookups += 1
        elif mech == "exists":
            if arg:
                lookups += 1
                try:
                    answer = await resolver.resolve(
                        arg,
                        "A",
                        raise_on_no_answer=False,
                    )
                    if answer is None or not list(answer):
                        voids += 1
                except Exception:
                    voids += 1
    return lookups, voids, trail


# ---------------------------------------------------------------------------
# DKIM: parsing cle publique
# ---------------------------------------------------------------------------


def _parse_dkim_record(txt: str) -> dict[str, str]:
    """Parse un enregistrement DKIM TXT en dict de tags."""
    out: dict[str, str] = {}
    for part in txt.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, _, v = part.partition("=")
        out[k.strip().lower()] = v.strip()
    return out


def _dkim_key_bits(pubkey_b64: str) -> tuple[int, str, bool]:
    """Decode une cle publique DKIM; retourne (bits, algorithme, parse_ok).

    bits=0 et parse_ok=False en cas d'echec.
    """
    if not pubkey_b64 or not _CRYPTO_AVAILABLE:
        return 0, "unknown", False
    try:
        key_bytes = base64.b64decode(pubkey_b64 + "===", validate=False)
    except Exception:
        return 0, "unknown", False
    try:
        pubkey = serialization.load_der_public_key(key_bytes, backend=default_backend())
    except Exception:
        return 0, "unknown", False
    if isinstance(pubkey, rsa.RSAPublicKey):
        return pubkey.key_size, "rsa", True
    if isinstance(pubkey, ed25519.Ed25519PublicKey):
        return 256, "ed25519", True
    return 0, "unknown", False


# ---------------------------------------------------------------------------
# Probe 2: SPF/DKIM/DMARC deep audit
# ---------------------------------------------------------------------------


async def probe_spf_dkim_dmarc_deep(
    domain: str,
    resolver_ip: str,
    aimd: AIMDController,
    stealth: StealthLevel,
    dkim_selectors: tuple[str, ...] | list[str] = _DEFAULT_DKIM_SELECTORS,
) -> list[Finding]:
    """Audit profond des politiques d'authentification mail d'un domaine.

    - SPF: parse mechanisms, compte lookups DNS (>10 = HIGH), void lookups (>2 = HIGH).
    - DKIM: pour chaque selector, extrait p=, decode la cle, verifie taille.
    - DMARC: parse politique, aligne SP/PCT/alignement/reporting.
    """
    if _stealth_blocks(stealth) or not domain or not resolver_ip:
        return []
    if not _DNSPY_AVAILABLE:
        return []

    timeout = _timeout_for(stealth)
    resolver = _make_resolver(resolver_ip, timeout)
    if resolver is None:
        return []

    domain = domain.rstrip(".")
    findings: list[Finding] = []

    # --- SPF ---
    await aimd.acquire(stealth)
    spf_txts, spf_rtt, spf_raw = await _resolve_txt(resolver, domain)
    if spf_txts:
        aimd.on_success()
    else:
        aimd.on_throttle_or_drop()

    spf_record = ""
    for t in spf_txts:
        if t.lower().startswith("v=spf1"):
            spf_record = t
            break

    if spf_record:
        await aimd.acquire(stealth)
        total_lookups, void_lookups, trail = await _count_spf_lookups(resolver, domain)
        aimd.on_success()

        severity = "INFO"
        if total_lookups > 10:
            severity = "HIGH"
        findings.append(
            _finding(
                finding_id="spf_lookup_budget",
                severity=severity,
                title_fr=f"SPF: {total_lookups} lookups DNS (budget RFC 7208 = 10)",
                title_en=f"SPF: {total_lookups} DNS lookups (RFC 7208 budget = 10)",
                evidence=_make_evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=0.9,
                    rtt_ms=spf_rtt,
                    raw=(spf_record.encode("utf-8", errors="replace") or spf_raw)[:512],
                    metadata={
                        "domain": domain,
                        "record": spf_record,
                        "lookups": total_lookups,
                        "trail": trail[:32],
                    },
                ),
                remediation=_remediation(
                    fr_expl="Au dela de 10 lookups, les validateurs retournent PermError.",
                    en_expl="Beyond 10 lookups, validators return PermError.",
                    fr_steps="Consolider les include: aplatir ou utiliser des macros exists:.",
                    en_steps="Consolidate includes: flatten or use exists: macros.",
                    doc_url="https://datatracker.ietf.org/doc/html/rfc7208#section-4.6.4",
                ),
                score=-6 if severity == "HIGH" else 0,
            )
        )

        if void_lookups > 2:
            findings.append(
                _finding(
                    finding_id="spf_void_lookups",
                    severity="HIGH",
                    title_fr=f"SPF: {void_lookups} void lookups (budget = 2)",
                    title_en=f"SPF: {void_lookups} void lookups (budget = 2)",
                    evidence=_make_evidence(
                        kind=EvidenceKind.OBSERVED,
                        confidence=0.85,
                        rtt_ms=spf_rtt,
                        raw=spf_record.encode("utf-8", errors="replace")[:512],
                        metadata={
                            "domain": domain,
                            "void_lookups": void_lookups,
                            "trail": trail[:32],
                        },
                    ),
                    remediation=_remediation(
                        fr_expl="Les void lookups revelent des includes casses, PermError garantie.",
                        en_expl="Void lookups reveal broken includes, PermError guaranteed.",
                        fr_steps="Supprimer les includes qui pointent vers NXDOMAIN/NoData.",
                        en_steps="Remove includes that resolve to NXDOMAIN/NoData.",
                        doc_url="https://datatracker.ietf.org/doc/html/rfc7208#section-4.6.4",
                    ),
                    score=-6,
                )
            )
    else:
        findings.append(
            _finding(
                finding_id="spf_absent",
                severity="MEDIUM",
                title_fr="SPF absent sur le domaine",
                title_en="SPF missing on the domain",
                evidence=_make_evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=0.95,
                    rtt_ms=spf_rtt,
                    raw=spf_raw,
                    metadata={"domain": domain, "txt_count": len(spf_txts)},
                ),
                remediation=_remediation(
                    fr_expl="Sans SPF, l'origine IP ne peut etre validee par les recepteurs.",
                    en_expl="Without SPF, receivers cannot validate the sending IP origin.",
                    fr_steps="Publier un enregistrement TXT v=spf1 ... -all aligne avec les emetteurs.",
                    en_steps="Publish a TXT v=spf1 ... -all record aligned with legitimate senders.",
                    doc_url="https://datatracker.ietf.org/doc/html/rfc7208",
                ),
                score=-3,
            )
        )

    # --- DKIM ---
    for selector in dkim_selectors:
        qname = f"{selector}._domainkey.{domain}"
        await aimd.acquire(stealth)
        txts, rtt, raw = await _resolve_txt(resolver, qname)
        if not txts:
            aimd.on_throttle_or_drop()
            continue
        aimd.on_success()
        # Un selector peut avoir plusieurs TXT; concat sur le premier avec p=.
        dkim_record = next((t for t in txts if "p=" in t.lower()), None)
        if not dkim_record:
            continue
        tags = _parse_dkim_record(dkim_record)
        pubkey_b64 = tags.get("p", "")
        algorithm = tags.get("k", "rsa").lower()

        if pubkey_b64 == "":
            # p= vide: cle revoquee mais publiee.
            findings.append(
                _finding(
                    finding_id=f"dkim_revoked_{selector}",
                    severity="HIGH",
                    title_fr=f"DKIM {selector}: cle revoquee (p= vide)",
                    title_en=f"DKIM {selector}: revoked key (empty p=)",
                    evidence=_make_evidence(
                        kind=EvidenceKind.OBSERVED,
                        confidence=0.95,
                        rtt_ms=rtt,
                        raw=dkim_record.encode("utf-8", errors="replace")[:512],
                        metadata={"selector": selector, "domain": domain, "record": dkim_record},
                    ),
                    remediation=_remediation(
                        fr_expl="Publier une cle revoquee facilite le forge; supprimer le TXT.",
                        en_expl="Publishing a revoked key enables forgery; remove the TXT entry.",
                        fr_steps="Retirer completement l'enregistrement _domainkey obsolete.",
                        en_steps="Fully remove the obsolete _domainkey record.",
                        doc_url="https://datatracker.ietf.org/doc/html/rfc6376#section-3.6.1",
                    ),
                    score=-6,
                )
            )
            continue

        bits, algo_detected, parse_ok = _dkim_key_bits(pubkey_b64)
        if not parse_ok:
            findings.append(
                _finding(
                    finding_id=f"dkim_malformed_{selector}",
                    severity="MEDIUM",
                    title_fr=f"DKIM {selector}: cle publique malformee",
                    title_en=f"DKIM {selector}: malformed public key",
                    evidence=_make_evidence(
                        kind=EvidenceKind.OBSERVED,
                        confidence=0.8,
                        rtt_ms=rtt,
                        raw=dkim_record.encode("utf-8", errors="replace")[:512],
                        metadata={"selector": selector, "domain": domain},
                    ),
                    remediation=_remediation(
                        fr_expl="Cle publique DKIM illisible: les signatures ne peuvent etre verifiees.",
                        en_expl="Unreadable DKIM public key: signatures cannot be verified.",
                        fr_steps="Regenerer une paire DKIM et republier le TXT.",
                        en_steps="Regenerate a DKIM key pair and republish the TXT.",
                        doc_url="https://datatracker.ietf.org/doc/html/rfc6376",
                    ),
                    score=-3,
                )
            )
            continue

        severity = "INFO"
        if algo_detected == "rsa" and bits < 2048:
            severity = "MEDIUM"
        notes: dict[str, Any] = {
            "selector": selector,
            "domain": domain,
            "algorithm": algo_detected,
            "bits": bits,
            "tags": tags,
        }
        if algorithm == "ed25519" or algo_detected == "ed25519":
            notes["ed25519"] = True

        findings.append(
            _finding(
                finding_id=f"dkim_key_{selector}",
                severity=severity,
                title_fr=f"DKIM {selector}: cle {algo_detected} {bits} bits",
                title_en=f"DKIM {selector}: {algo_detected} key, {bits} bits",
                evidence=_make_evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=0.9,
                    rtt_ms=rtt,
                    raw=dkim_record.encode("utf-8", errors="replace")[:512],
                    metadata=notes,
                ),
                remediation=_remediation(
                    fr_expl="Les cles RSA de moins de 2048 bits sont considerees faibles par la plupart des validateurs.",
                    en_expl="RSA keys below 2048 bits are considered weak by most validators.",
                    fr_steps="Regenerer avec RSA-2048 minimum ou Ed25519.",
                    en_steps="Regenerate with RSA-2048 or Ed25519 minimum.",
                    doc_url="https://datatracker.ietf.org/doc/html/rfc8301",
                ),
                score=-4 if severity == "MEDIUM" else 0,
            )
        )

    # --- DMARC ---
    await aimd.acquire(stealth)
    dmarc_qname = f"_dmarc.{domain}"
    dmarc_txts, dmarc_rtt, dmarc_raw = await _resolve_txt(resolver, dmarc_qname)
    if dmarc_txts:
        aimd.on_success()
    else:
        aimd.on_throttle_or_drop()

    dmarc_record = next((t for t in dmarc_txts if t.lower().startswith("v=dmarc1")), None)
    if not dmarc_record:
        findings.append(
            _finding(
                finding_id="dmarc_absent",
                severity="CRITICAL",
                title_fr="DMARC absent sur le domaine",
                title_en="DMARC missing on the domain",
                evidence=_make_evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=0.95,
                    rtt_ms=dmarc_rtt,
                    raw=dmarc_raw,
                    metadata={"domain": domain, "qname": dmarc_qname},
                ),
                remediation=_remediation(
                    fr_expl="Sans DMARC, SPF et DKIM ne declenchent aucune politique de rejet.",
                    en_expl="Without DMARC, SPF and DKIM do not trigger any rejection policy.",
                    fr_steps="Publier v=DMARC1; p=reject; rua=mailto:dmarc@domain; adkim=s; aspf=s.",
                    en_steps="Publish v=DMARC1; p=reject; rua=mailto:dmarc@domain; adkim=s; aspf=s.",
                    doc_url="https://datatracker.ietf.org/doc/html/rfc7489",
                ),
                score=-6,
            )
        )
    else:
        tags = _parse_dkim_record(dmarc_record)
        policy = tags.get("p", "").lower()
        subpolicy = tags.get("sp", "").lower()
        pct_raw = tags.get("pct", "100")
        try:
            pct = int(pct_raw)
        except ValueError:
            pct = 100
        adkim = tags.get("adkim", "r").lower()
        aspf = tags.get("aspf", "r").lower()
        rua = tags.get("rua", "")
        ruf = tags.get("ruf", "")

        if policy in ("", "none"):
            findings.append(
                _finding(
                    finding_id="dmarc_policy_none",
                    severity="CRITICAL",
                    title_fr=f"DMARC: politique faible (p={policy or 'absent'})",
                    title_en=f"DMARC: weak policy (p={policy or 'absent'})",
                    evidence=_make_evidence(
                        kind=EvidenceKind.OBSERVED,
                        confidence=0.95,
                        rtt_ms=dmarc_rtt,
                        raw=dmarc_record.encode("utf-8", errors="replace")[:512],
                        metadata={"domain": domain, "tags": tags},
                    ),
                    remediation=_remediation(
                        fr_expl="p=none ne bloque rien; le domaine reste usurpable.",
                        en_expl="p=none blocks nothing; the domain remains spoofable.",
                        fr_steps="Passer progressivement a p=quarantine puis p=reject.",
                        en_steps="Progressively move to p=quarantine then p=reject.",
                        doc_url="https://datatracker.ietf.org/doc/html/rfc7489#section-6.3",
                    ),
                    score=-6,
                )
            )

        if not subpolicy and policy in ("reject", "quarantine"):
            findings.append(
                _finding(
                    finding_id="dmarc_subpolicy_missing",
                    severity="HIGH",
                    title_fr="DMARC: sp= absent (sous-domaines non couverts)",
                    title_en="DMARC: sp= missing (subdomains uncovered)",
                    evidence=_make_evidence(
                        kind=EvidenceKind.OBSERVED,
                        confidence=0.85,
                        rtt_ms=dmarc_rtt,
                        raw=dmarc_record.encode("utf-8", errors="replace")[:512],
                        metadata={"domain": domain, "policy": policy},
                    ),
                    remediation=_remediation(
                        fr_expl="Sans sp=, les sous-domaines heritent de p= mais ne sont pas explicitement couverts.",
                        en_expl="Without sp=, subdomains inherit p= but are not explicitly covered.",
                        fr_steps="Ajouter sp=reject pour verrouiller les sous-domaines.",
                        en_steps="Add sp=reject to lock down subdomains.",
                        doc_url="https://datatracker.ietf.org/doc/html/rfc7489#section-6.3",
                    ),
                    score=-4,
                )
            )

        if pct < 100:
            findings.append(
                _finding(
                    finding_id="dmarc_partial_enforcement",
                    severity="LOW",
                    title_fr=f"DMARC: pct={pct} (application partielle)",
                    title_en=f"DMARC: pct={pct} (partial enforcement)",
                    evidence=_make_evidence(
                        kind=EvidenceKind.OBSERVED,
                        confidence=0.9,
                        rtt_ms=dmarc_rtt,
                        raw=dmarc_record.encode("utf-8", errors="replace")[:512],
                        metadata={"domain": domain, "pct": pct},
                    ),
                    remediation=_remediation(
                        fr_expl="pct<100 laisse passer une fraction du trafic sans application.",
                        en_expl="pct<100 lets a fraction of traffic bypass enforcement.",
                        fr_steps="Monter progressivement a pct=100 une fois le reporting stabilise.",
                        en_steps="Gradually ramp pct to 100 once reporting is stable.",
                        doc_url="https://datatracker.ietf.org/doc/html/rfc7489#section-6.3",
                    ),
                    score=-2,
                )
            )

        if adkim == "r" or aspf == "r":
            findings.append(
                _finding(
                    finding_id="dmarc_alignment_relaxed",
                    severity="INFO",
                    title_fr=f"DMARC: alignement relache (adkim={adkim}, aspf={aspf})",
                    title_en=f"DMARC: relaxed alignment (adkim={adkim}, aspf={aspf})",
                    evidence=_make_evidence(
                        kind=EvidenceKind.OBSERVED,
                        confidence=0.9,
                        rtt_ms=dmarc_rtt,
                        raw=dmarc_record.encode("utf-8", errors="replace")[:512],
                        metadata={
                            "domain": domain,
                            "adkim": adkim,
                            "aspf": aspf,
                            "rua": rua,
                            "ruf": ruf,
                        },
                    ),
                    remediation=_remediation(
                        fr_expl="L'alignement strict (s) couvre les sous-domaines exacts seulement.",
                        en_expl="Strict alignment (s) only covers exact subdomains.",
                        fr_steps="Passer adkim=s et aspf=s pour renforcer l'anti-spoof.",
                        en_steps="Switch adkim=s and aspf=s to harden anti-spoof.",
                        doc_url="https://datatracker.ietf.org/doc/html/rfc7489#section-3.1",
                    ),
                    score=0,
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Probe 3: MTA-STS, TLS-RPT, DANE/TLSA
# ---------------------------------------------------------------------------


def _parse_mta_sts_policy(text: str) -> dict[str, Any]:
    """Parse un fichier policy MTA-STS (version, mode, mx, max_age)."""
    out: dict[str, Any] = {
        "version": "",
        "mode": "",
        "mx": [],
        "max_age": 0,
    }
    if not text:
        return out
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if key == "version":
            out["version"] = value
        elif key == "mode":
            out["mode"] = value.lower()
        elif key == "mx":
            out["mx"].append(value)
        elif key == "max_age":
            try:
                out["max_age"] = int(value)
            except ValueError:
                out["max_age"] = 0
    return out


async def _fetch_mta_sts(domain: str, timeout: float) -> tuple[str, int, bytes]:
    """Telecharge mta-sts.txt sur https://mta-sts.<domain>/ (TLS validation ON)."""
    url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(timeout),
            verify=True,
            follow_redirects=False,
            http2=False,
        ) as client:
            resp = await client.get(url, headers={"User-Agent": "domainrecon/1.0"})
            body = resp.text if resp.content else ""
            return body, resp.status_code, resp.content[:512]
    except Exception:
        return "", 0, b""


async def _starttls_fetch_cert(
    mx_host: str,
    timeout: float,
) -> tuple[bytes, bytes]:
    """Ouvre SMTP+STARTTLS vers mx_host:25, retourne (leaf_der, spki_der)."""
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host=mx_host, port=25),
            timeout=timeout,
        )
        # Lire banner.
        await _smtp_read_reply(reader, timeout)
        # EHLO.
        writer.write(b"EHLO domainrecon.audit\r\n")
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        await _smtp_read_reply(reader, timeout)
        # STARTTLS.
        writer.write(b"STARTTLS\r\n")
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        code, _ = await _smtp_read_reply(reader, timeout)
        if code != 220:
            return b"", b""
        # Upgrade TLS via start_tls.
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE
        transport = writer.transport
        loop = asyncio.get_event_loop()
        new_transport = await loop.start_tls(
            transport,
            writer._protocol,  # type: ignore[attr-defined]
            ssl_ctx,
            server_hostname=mx_host,
            server_side=False,
        )
        if new_transport is None:
            return b"", b""
        ssl_obj = new_transport.get_extra_info("ssl_object")
        if ssl_obj is None:
            return b"", b""
        leaf_der = ssl_obj.getpeercert(binary_form=True) or b""
        spki_der = b""
        if _CRYPTO_AVAILABLE and leaf_der:
            try:
                cert = x509.load_der_x509_certificate(leaf_der, backend=default_backend())
                spki_der = cert.public_key().public_bytes(
                    encoding=serialization.Encoding.DER,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            except Exception:
                spki_der = b""
        return leaf_der, spki_der
    except Exception:
        return b"", b""
    finally:
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass


def _tlsa_match(
    tlsa: tuple[int, int, int, bytes],
    leaf_der: bytes,
    spki_der: bytes,
) -> bool:
    """Confronte un enregistrement TLSA au couple (leaf, spki) collecte."""
    if not _CRYPTO_AVAILABLE:
        return False
    usage, selector, mtype, assoc = tlsa
    if selector == 0:
        source = leaf_der
    elif selector == 1:
        source = spki_der
    else:
        return False
    if not source or not assoc:
        return False
    if mtype == 0:
        return source == assoc
    if mtype == 1:
        digest = _crypto_hashes.Hash(_crypto_hashes.SHA256(), backend=default_backend())
        digest.update(source)
        return digest.finalize() == assoc
    if mtype == 2:
        digest = _crypto_hashes.Hash(_crypto_hashes.SHA512(), backend=default_backend())
        digest.update(source)
        return digest.finalize() == assoc
    return False


async def probe_mta_sts_dane_rpt(
    domain: str,
    resolver_ip: str,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> list[Finding]:
    """Audit du transport TLS mail: MTA-STS, TLS-RPT, DANE/TLSA + STARTTLS compare."""
    if _stealth_blocks(stealth) or not domain or not resolver_ip:
        return []
    if not _DNSPY_AVAILABLE:
        return []

    timeout = _timeout_for(stealth)
    resolver = _make_resolver(resolver_ip, timeout)
    if resolver is None:
        return []
    domain = domain.rstrip(".")
    findings: list[Finding] = []

    # Enum MX pour piloter MTA-STS et DANE.
    await aimd.acquire(stealth)
    mx_list = await _resolve_mx(resolver, domain)
    if mx_list:
        aimd.on_success()
    else:
        aimd.on_throttle_or_drop()

    mx_host_zero = mx_list[0][1] if mx_list else ""

    # --- MTA-STS ---
    # TXT _mta-sts.<domain> pour recuperer l'id.
    await aimd.acquire(stealth)
    sts_txts, sts_rtt, sts_raw = await _resolve_txt(resolver, f"_mta-sts.{domain}")
    if sts_txts:
        aimd.on_success()
    else:
        aimd.on_throttle_or_drop()
    sts_id_record = next((t for t in sts_txts if t.lower().startswith("v=stsv1")), None)

    # Fetch policy HTTPS.
    await aimd.acquire(stealth)
    body, status, raw_body = await _fetch_mta_sts(domain, timeout)
    if status == 200 and body:
        aimd.on_success()
    else:
        aimd.on_throttle_or_drop()

    sts_policy = _parse_mta_sts_policy(body) if body else {}

    starttls_announced = False
    if mx_host_zero and _is_valid_host(mx_host_zero):
        await aimd.acquire(stealth)
        probe_session = await _smtp_connect(mx_host_zero, 25, timeout)
        if probe_session is not None:
            aimd.on_success()
            try:
                ehlo = await _smtp_cmd(
                    probe_session.reader,
                    probe_session.writer,
                    b"EHLO domainrecon.audit\r\n",
                    timeout,
                )
                caps = _parse_ehlo_caps(ehlo.received)
                starttls_announced = bool(caps.get("starttls"))
            finally:
                await probe_session.close()
        else:
            aimd.on_throttle_or_drop()

    if not sts_id_record and not sts_policy.get("mode"):
        if starttls_announced:
            findings.append(
                _finding(
                    finding_id="mta_sts_absent",
                    severity="MEDIUM",
                    title_fr="MTA-STS absent alors que le MX expose STARTTLS",
                    title_en="MTA-STS missing while MX advertises STARTTLS",
                    evidence=_make_evidence(
                        kind=EvidenceKind.OBSERVED,
                        confidence=0.85,
                        rtt_ms=sts_rtt,
                        raw=(sts_raw or raw_body)[:512],
                        metadata={
                            "domain": domain,
                            "mx": mx_host_zero,
                            "txt_id": sts_id_record,
                            "http_status": status,
                        },
                    ),
                    remediation=_remediation(
                        fr_expl="Sans MTA-STS, le downgrade STARTTLS est trivial par un attaquant actif.",
                        en_expl="Without MTA-STS, STARTTLS downgrade is trivial for an active attacker.",
                        fr_steps="Publier _mta-sts.<domain> TXT + /.well-known/mta-sts.txt (mode=enforce).",
                        en_steps="Publish _mta-sts.<domain> TXT + /.well-known/mta-sts.txt (mode=enforce).",
                        snippet="version: STSv1\nmode: enforce\nmx: mx.example.com\nmax_age: 604800\n",
                        doc_url="https://datatracker.ietf.org/doc/html/rfc8461",
                    ),
                    score=-4,
                )
            )
    else:
        mode = sts_policy.get("mode", "")
        if mode == "testing":
            findings.append(
                _finding(
                    finding_id="mta_sts_testing_mode",
                    severity="MEDIUM",
                    title_fr="MTA-STS en mode testing (non applique)",
                    title_en="MTA-STS in testing mode (not enforced)",
                    evidence=_make_evidence(
                        kind=EvidenceKind.OBSERVED,
                        confidence=0.9,
                        rtt_ms=0.0,
                        raw=raw_body,
                        metadata={
                            "domain": domain,
                            "policy": sts_policy,
                            "txt_id": sts_id_record,
                        },
                    ),
                    remediation=_remediation(
                        fr_expl="En testing, les echecs sont rapportes mais pas bloques.",
                        en_expl="In testing, failures are reported but not blocked.",
                        fr_steps="Passer mode: enforce apres validation du reporting.",
                        en_steps="Switch mode: enforce after reporting validation.",
                        doc_url="https://datatracker.ietf.org/doc/html/rfc8461#section-5",
                    ),
                    score=-4,
                )
            )

    # --- TLS-RPT ---
    await aimd.acquire(stealth)
    rpt_txts, rpt_rtt, rpt_raw = await _resolve_txt(resolver, f"_smtp._tls.{domain}")
    if rpt_txts:
        aimd.on_success()
    else:
        aimd.on_throttle_or_drop()
    rpt_record = next((t for t in rpt_txts if t.lower().startswith("v=tlsrptv1")), None)
    if not rpt_record:
        findings.append(
            _finding(
                finding_id="tls_rpt_absent",
                severity="LOW",
                title_fr="TLS-RPT absent (_smtp._tls)",
                title_en="TLS-RPT missing (_smtp._tls)",
                evidence=_make_evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=0.9,
                    rtt_ms=rpt_rtt,
                    raw=rpt_raw,
                    metadata={"domain": domain},
                ),
                remediation=_remediation(
                    fr_expl="Sans TLS-RPT, aucune visibilite sur les echecs TLS.",
                    en_expl="Without TLS-RPT, no visibility on TLS failures.",
                    fr_steps="Publier v=TLSRPTv1; rua=mailto:tlsrpt@domain.",
                    en_steps="Publish v=TLSRPTv1; rua=mailto:tlsrpt@domain.",
                    doc_url="https://datatracker.ietf.org/doc/html/rfc8460",
                ),
                score=-1,
            )
        )

    # --- DANE/TLSA ---
    for pref, mx_host in mx_list:
        if not _is_valid_host(mx_host):
            continue
        tlsa_name = f"_25._tcp.{mx_host}"

        await aimd.acquire(stealth)
        tlsa_records, ad_bit, tlsa_raw = await _resolve_tlsa(resolver, tlsa_name)
        if tlsa_records:
            aimd.on_success()
        else:
            aimd.on_throttle_or_drop()
            continue

        if tlsa_records and not ad_bit:
            findings.append(
                _finding(
                    finding_id=f"dane_tlsa_no_dnssec_{mx_host}",
                    severity="HIGH",
                    title_fr=f"TLSA sur {mx_host} sans DNSSEC (AD=0)",
                    title_en=f"TLSA on {mx_host} without DNSSEC (AD=0)",
                    evidence=_make_evidence(
                        kind=EvidenceKind.OBSERVED,
                        confidence=0.9,
                        rtt_ms=0.0,
                        raw=tlsa_raw,
                        metadata={
                            "mx": mx_host,
                            "tlsa_name": tlsa_name,
                            "records": len(tlsa_records),
                        },
                    ),
                    remediation=_remediation(
                        fr_expl="TLSA sans DNSSEC signe est inutilisable; vulnerable aux reponses forgees.",
                        en_expl="TLSA without DNSSEC is unusable; vulnerable to forged responses.",
                        fr_steps="Activer DNSSEC sur la zone et republier les TLSA signees.",
                        en_steps="Enable DNSSEC on the zone and republish signed TLSA records.",
                        doc_url="https://datatracker.ietf.org/doc/html/rfc7671",
                    ),
                    score=-4,
                )
            )

        # Compare STARTTLS cert vs TLSA.
        await aimd.acquire(stealth)
        leaf_der, spki_der = await _starttls_fetch_cert(mx_host, timeout)
        if leaf_der or spki_der:
            aimd.on_success()
        else:
            aimd.on_throttle_or_drop()
            continue

        matched_any = False
        for rec in tlsa_records:
            if _tlsa_match(rec, leaf_der, spki_der):
                matched_any = True
                break

        if not matched_any:
            findings.append(
                _finding(
                    finding_id=f"dane_tlsa_mismatch_{mx_host}",
                    severity="HIGH",
                    title_fr=f"DANE mismatch sur {mx_host}: TLSA ne correspond pas au cert",
                    title_en=f"DANE mismatch on {mx_host}: TLSA does not match live cert",
                    evidence=_make_evidence(
                        kind=EvidenceKind.OBSERVED,
                        confidence=0.9,
                        rtt_ms=0.0,
                        raw=leaf_der[:512] if leaf_der else spki_der[:512],
                        metadata={
                            "mx": mx_host,
                            "preference": pref,
                            "tlsa_count": len(tlsa_records),
                            "leaf_bytes": len(leaf_der),
                            "spki_bytes": len(spki_der),
                            "ad_bit": ad_bit,
                        },
                    ),
                    remediation=_remediation(
                        fr_expl="Le cert servi ne correspond a aucun TLSA; les validateurs DANE vont rejeter.",
                        en_expl="The served cert matches no TLSA; DANE validators will reject.",
                        fr_steps="Regenerer le TLSA (usage=3, selector=1, mtype=1) a partir du cert actif.",
                        en_steps="Regenerate TLSA (usage=3, selector=1, mtype=1) from the active cert.",
                        doc_url="https://datatracker.ietf.org/doc/html/rfc6698",
                    ),
                    score=-4,
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Exports
# ---------------------------------------------------------------------------

__all__ = [
    "probe_smtp_smuggling_behav",
    "probe_spf_dkim_dmarc_deep",
    "probe_mta_sts_dane_rpt",
]
