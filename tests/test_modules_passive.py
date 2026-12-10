"""Offline checks for the passive hosts / tenant / leaked_logins modules."""

from argus import modules_passive as P


def test_under_is_a_label_boundary():
    assert P.under("a.acme.com", "acme.com") and P.under("acme.com", "acme.com")
    assert not P.under("evil-acme.com", "acme.com") and not P.under("acme.com.evil.io", "acme.com")


def test_clean_drops_junk_and_outsiders():
    got = P._clean(["*.A.acme.com.", "b.acme.com", "x@acme.com", "evilacme.com", "c d.acme.com"], "acme.com")
    assert got == {"a.acme.com", "b.acme.com"}


def test_hosts_merges_sources_and_survives_failures(monkeypatch):
    monkeypatch.setattr(P, "SOURCES", {
        "one": lambda d: ({"a.acme.com", "b.acme.com"}, ""),
        "two": lambda d: ({"b.acme.com", "c.acme.com"}, ""),
        "down": lambda d: (None, "HTTP 503"),
        "bug": lambda d: 1 / 0,
    })
    (f,) = list(P.hosts("acme.com"))
    assert f.data["subdomains"] == ["a.acme.com", "b.acme.com", "c.acme.com"]
    assert f.data["corroborated"] == ["b.acme.com"]
    assert f.data["sources"]["down"] == "HTTP 503" and f.data["sources"]["bug"] == "ZeroDivisionError"
    assert "2 source(s)" in f.title


def test_hosts_with_nothing(monkeypatch):
    monkeypatch.setattr(P, "SOURCES", {"down": lambda d: (None, "x")})
    (f,) = list(P.hosts("acme.com"))
    assert f.severity == "info" and "subdomains" not in f.data


def test_tenant_facts_federated():
    openid = {"token_endpoint": "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/oauth2/v2.0/token",
              "tenant_region_scope": "EU", "cloud_instance_name": "microsoftonline.com"}
    realm = {"NameSpaceType": "Federated", "FederationBrandName": "Acme",
             "AuthURL": "https://sts.acme.com/adfs/ls/?username=x"}
    f = P.tenant_facts(openid, realm)
    assert f["tenant_id"].startswith("11111111") and f["region"] == "EU"
    assert f["sign_in"] == "Federated" and f["federation_host"] == "sts.acme.com"
    assert P.tenant_facts(None, {"NameSpaceType": "Unknown"}) == {}


def test_tenant_module_adds_login_server_to_the_graph(monkeypatch):
    answers = {
        "openid-configuration": {"token_endpoint": "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/x"},
        "getuserrealm": {"NameSpaceType": "Federated", "AuthURL": "https://sts.acme.com/adfs"},
    }
    monkeypatch.setattr(P, "http_json", lambda url, timeout=12.0: next(v for k, v in answers.items() if k in url))
    (f,) = list(P.tenant("acme.com"))
    assert "federated to sts.acme.com" in f.title and f.data["subdomains"] == ["sts.acme.com"]


def test_stealer_facts_and_severity(monkeypatch):
    doc = {"employees": 2, "users": 5, "data": {
        "employees_urls": [{"url": "https://sso.acme.com/login", "occurrence": 9}],
        "clients_urls": [{"url": "https://shop.other.io/x", "occurrence": 1}]}}
    f = P.stealer_facts(doc, "acme.com")
    assert f["subdomains"] == ["sso.acme.com"] and f["employee_login_urls"][0]["seen"] == 9
    monkeypatch.setattr(P, "http_json", lambda url, timeout=12.0: doc)
    (finding,) = list(P.leaked_logins("acme.com"))
    assert finding.severity == "high"
    monkeypatch.setattr(P, "http_json", lambda url, timeout=12.0: {"employees": 0, "users": 0})
    (finding,) = list(P.leaked_logins("acme.com"))
    assert finding.severity == "info"
    monkeypatch.setattr(P, "http_json", lambda url, timeout=12.0: None)
    (finding,) = list(P.leaked_logins("acme.com"))
    assert "did not answer" in finding.title


def test_registered_and_wired_into_pivot():
    from argus.core import MODULES
    import importlib
    pivot = importlib.import_module("argus.pivot")
    for name in ("hosts", "tenant", "leaked_logins"):
        assert MODULES[name].kind == "domain"
    from argus.core import Finding
    for m in ("hosts", "tenant", "leaked_logins"):
        out = pivot._extract(Finding(m, "acme.com", "t", data={"subdomains": ["a.acme.com"]}))
        assert ("subdomain", "a.acme.com", "subdomain_of") in out
