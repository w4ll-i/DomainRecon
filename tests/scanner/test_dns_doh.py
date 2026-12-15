# =============================================================================
# DomainRecon - Tests du repli DoH (scanner.dns_doh + bascule DnsQuerier)
# =============================================================================
# Aucun socket reel : httpx.AsyncClient remplace par un faux client, boucle
# asyncio locale a chaque appel. Verifie le mapping rrtype, l'ordre des
# fournisseurs, les codes de statut NOERROR / NXDOMAIN, le decoupage des TXT
# et la bascule UDP -> DoH dans DnsQuerier.
# EN: Offline unit tests for the DoH fallback module and the UDP->DoH bridge.
# =============================================================================

from __future__ import annotations

import asyncio
import importlib
import logging

import dns.resolver
import httpx
import pytest

from domainrecon.scanner import dns as scanner_dns
from domainrecon.scanner import dns_doh


# -----------------------------------------------------------------------------
# Outils communs : faux client httpx et fabriques de reponses
# -----------------------------------------------------------------------------
class _FakeResp:
    """Reponse minimale compatible resp.raise_for_status / resp.json."""

    def __init__(self, payload: dict, status_code: int = 200) -> None:
        self._payload = payload
        self.status_code = status_code

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            # On passe None pour request/response : le code teste ne lit que
            # le type d'exception, pas ses attributs.
            raise httpx.HTTPStatusError("boom", request=None, response=None)

    def json(self) -> dict:
        return self._payload


class _FakeAsyncClient:
    """Faux httpx.AsyncClient : delegue a un handler (url -> reponse / exception)."""

    def __init__(self, handler, **_kw):
        self._handler = handler
        self.calls: list[str] = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        return False

    async def get(self, url, params=None, headers=None, timeout=None):
        self.calls.append(url)
        result = self._handler(url, params or {}, headers or {})
        if isinstance(result, BaseException):
            raise result
        return result

    async def aclose(self) -> None:
        return None


def _install_fake_client(monkeypatch, handler) -> _FakeAsyncClient:
    """Branche _FakeAsyncClient a la place de httpx.AsyncClient dans dns_doh."""
    instance = _FakeAsyncClient(handler)

    def _factory(*_args, **_kwargs):
        return instance

    monkeypatch.setattr(dns_doh.httpx, "AsyncClient", _factory)
    return instance


def _answer_entry(rtype_code: int, data: str, name: str = "example.com.", ttl: int = 300) -> dict:
    return {"name": name, "type": rtype_code, "TTL": ttl, "data": data}


# =============================================================================
# 1. _MAP_TYPE : les rrtypes attendus par les scanners sont couverts
# =============================================================================
def test_map_type_covers_common_rrtypes() -> None:
    for key in ("A", "AAAA", "TXT", "MX", "TLSA", "SRV", "CAA"):
        assert key in dns_doh._MAP_TYPE, f"rrtype absent du mapping : {key}"
    # Codes IANA attendus, pour verrouiller la stabilite du mapping.
    assert dns_doh._MAP_TYPE["A"] == 1
    assert dns_doh._MAP_TYPE["AAAA"] == 28
    assert dns_doh._MAP_TYPE["TXT"] == 16
    assert dns_doh._MAP_TYPE["MX"] == 15
    assert dns_doh._MAP_TYPE["TLSA"] == 52
    assert dns_doh._MAP_TYPE["SRV"] == 33
    assert dns_doh._MAP_TYPE["CAA"] == 257


# =============================================================================
# 2. resolve_doh : premier fournisseur repond, resultat normalise
# =============================================================================
def test_resolve_doh_returns_answers_from_first_provider(monkeypatch) -> None:
    cloudflare_url = dns_doh.DEFAULT_PROVIDERS[0][1]
    payload = {
        "Status": 0,
        "Answer": [_answer_entry(1, "93.184.216.34")],
    }

    def handler(url: str, _params, _headers):
        assert url == cloudflare_url, "premier fournisseur attendu"
        return _FakeResp(payload)

    fake = _install_fake_client(monkeypatch, handler)
    answers = asyncio.run(dns_doh.resolve_doh("example.com", "A"))

    assert fake.calls == [cloudflare_url]
    assert len(answers) == 1
    answer = answers[0]
    assert isinstance(answer, dns_doh.DoHAnswer)
    assert answer.rrtype == "A"
    assert answer.name == "example.com"
    assert answer.data == "93.184.216.34"
    assert answer.ttl == 300


# =============================================================================
# 3. resolve_doh : bascule si le premier fournisseur echoue
# =============================================================================
def test_resolve_doh_falls_through_providers(monkeypatch) -> None:
    cloudflare_url = dns_doh.DEFAULT_PROVIDERS[0][1]
    google_url = dns_doh.DEFAULT_PROVIDERS[1][1]
    payload = {
        "Status": 0,
        "Answer": [_answer_entry(1, "203.0.113.5")],
    }

    def handler(url: str, _params, _headers):
        if url == cloudflare_url:
            # Erreur reseau synthetique : le code basculera.
            return httpx.ConnectError("cloudflare down")
        if url == google_url:
            return _FakeResp(payload)
        pytest.fail(f"fournisseur inattendu interroge : {url}")

    fake = _install_fake_client(monkeypatch, handler)
    answers = asyncio.run(dns_doh.resolve_doh("example.com", "A"))

    assert fake.calls == [cloudflare_url, google_url]
    assert len(answers) == 1
    assert answers[0].data == "203.0.113.5"


# =============================================================================
# 4. resolve_doh : tous les fournisseurs echouent -> LifetimeTimeout
# =============================================================================
def test_resolve_doh_all_providers_fail_raises_lifetime_timeout(monkeypatch) -> None:
    def handler(_url: str, _params, _headers):
        return httpx.ConnectError("pare-feu")

    fake = _install_fake_client(monkeypatch, handler)

    with pytest.raises(dns.resolver.LifetimeTimeout):
        asyncio.run(dns_doh.resolve_doh("example.com", "A"))

    # Les trois fournisseurs ont ete essayes avant la levee.
    assert len(fake.calls) == len(dns_doh.DEFAULT_PROVIDERS)


# =============================================================================
# 5. resolve_doh : Status == 3 (NXDOMAIN) -> dns.resolver.NXDOMAIN
# =============================================================================
def test_resolve_doh_nxdomain_raises_nxdomain(monkeypatch) -> None:
    def handler(_url: str, _params, _headers):
        return _FakeResp({"Status": 3, "Answer": []})

    _install_fake_client(monkeypatch, handler)

    with pytest.raises(dns.resolver.NXDOMAIN):
        asyncio.run(dns_doh.resolve_doh("absent.example.com", "A"))


# =============================================================================
# 6. TXT : les guillemets qui encadrent la valeur sont retires
# =============================================================================
def test_txt_data_stripping_removes_surrounding_quotes(monkeypatch) -> None:
    payload = {
        "Status": 0,
        "Answer": [
            {
                "name": "_dmarc.example.com.",
                "type": 16,
                "TTL": 60,
                "data": '"v=DMARC1; p=reject"',
            }
        ],
    }

    def handler(_url: str, _params, _headers):
        return _FakeResp(payload)

    _install_fake_client(monkeypatch, handler)
    answers = asyncio.run(dns_doh.resolve_doh("_dmarc.example.com", "TXT"))

    assert len(answers) == 1
    assert answers[0].rrtype == "TXT"
    assert answers[0].data == "v=DMARC1; p=reject"


# =============================================================================
# 7. DOMAINRECON_DNS_DOH=off : le module dns neutralise la bascule
# =============================================================================
def test_doh_env_toggle_off_disables_fallback(monkeypatch) -> None:
    monkeypatch.setenv("DOMAINRECON_DNS_DOH", "off")
    reloaded = importlib.reload(scanner_dns)
    try:
        assert reloaded.DOH_FALLBACK_ENABLED is False
        assert reloaded._DOH_MODE == "off"
    finally:
        # Restaure l'etat du module pour les tests suivants : monkeypatch
        # remet la variable d'env a sa valeur initiale, un dernier reload la
        # fait relire.
        monkeypatch.delenv("DOMAINRECON_DNS_DOH", raising=False)
        importlib.reload(scanner_dns)


# =============================================================================
# 8. DnsQuerier : UDP LifetimeTimeout -> bascule DoH + log
# =============================================================================
def test_dnsquerier_doh_fallback_on_udp_timeout(monkeypatch, caplog) -> None:
    # On s'assure que la bascule est active quel que soit l'env du runner.
    monkeypatch.setattr(scanner_dns, "DOH_FALLBACK_ENABLED", True)
    monkeypatch.setattr(scanner_dns, "_DOH_MODE", "auto")

    # Resolveur UDP qui simule le pare-feu bloquant : LifetimeTimeout, qui
    # herite de dns.exception.Timeout (branche "timeout" du DnsQuerier).
    class _TimeoutResolver:
        timeout = 1.0

        def resolve(self, *_args, **_kwargs):
            raise dns.resolver.LifetimeTimeout(errors=[], timeout=1.0)

    canned = [
        dns_doh.DoHAnswer(rrtype="A", name="example.com", data="198.51.100.7", ttl=120),
    ]

    async def _fake_resolve_doh(_name, _rtype, **_kw):
        return canned

    monkeypatch.setattr(dns_doh, "resolve_doh", _fake_resolve_doh)

    querier = scanner_dns.DnsQuerier(query_timeout=1.0, budget=5.0)
    querier._resolver = _TimeoutResolver()

    with caplog.at_level(logging.INFO, logger=scanner_dns.logger.name):
        result = querier.lookup("example.com", "A")

    assert result.status == "ok", f"statut inattendu : {result.status} ({result.error!r})"
    assert len(result.answers) == 1
    # Le rdata adapte expose .to_text() (dnspython-parse ou repli brut).
    rendered = result.answers[0].to_text()
    assert "198.51.100.7" in rendered
    # Trace de la bascule : message explicite "fallback DoH".
    assert any("fallback DoH" in record.getMessage() for record in caplog.records), (
        "aucun log de bascule DoH"
    )
