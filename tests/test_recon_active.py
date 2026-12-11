"""Offline checks for subdomain permutation and cloud-bucket discovery."""

from argus import providers as P
from argus.pivot import Entity, Graph


def test_permutations_vary_known_names_and_exclude_them():
    known = ["api.acme.com", "web1.acme.com", "acme.com", "x.other.com"]
    out = P.permutations(known, "acme.com", 500)
    assert "api-dev.acme.com" in out and "dev-api.acme.com" in out
    assert "web2.acme.com" in out and "web0.acme.com" in out
    assert "api.acme.com" not in out and "web1.acme.com" not in out     # known excluded
    assert all(h.endswith(".acme.com") for h in out)
    assert not any("other.com" in h for h in out)                        # foreign label ignored


def test_permutations_respect_limit_and_label_rules():
    out = P.permutations(["a.acme.com"], "acme.com", 5)
    assert len(out) == 5
    assert all(len(h.split(".")[0]) <= 63 for h in out)


def test_wildcard_zone_is_filtered(monkeypatch):
    answers = {}

    def fake(name, **kw):
        # every random probe and every candidate resolves to the same wildcard IP,
        # except api-dev which has its own
        if name.startswith("api-dev"):
            return ["5.5.5.5"]
        return ["1.2.3.4"]
    monkeypatch.setattr(P, "_doh_a", fake)
    res = P.resolve_candidates("acme.com", ["api-dev.acme.com", "api-stg.acme.com"])
    assert res["wildcard"] == ["1.2.3.4"]
    assert "api-dev.acme.com" in res["live"] and "api-stg.acme.com" not in res["live"]


def test_resolver_failure_is_not_a_hit(monkeypatch):
    monkeypatch.setattr(P, "_doh_a", lambda n, **kw: None)
    res = P.resolve_candidates("acme.com", ["x.acme.com"])
    assert res["live"] == {} and res["wildcard"] is None


def test_enrich_permutations_is_gated(monkeypatch):
    g = Graph()
    g.add(Entity("domain", "acme.com", 0))
    g.add(Entity("subdomain", "api.acme.com", 0))
    monkeypatch.setattr(P, "_gate", lambda host, tech, *a, **k: False)
    monkeypatch.setattr(P, "resolve_candidates", lambda *a, **k: (_ for _ in ()).throw(AssertionError("resolved")))
    assert P.enrich_permutations(g) == 0


def test_enrich_permutations_records_hidden_hosts(monkeypatch):
    g = Graph()
    g.add(Entity("domain", "acme.com", 0))
    g.add(Entity("subdomain", "api.acme.com", 0))
    monkeypatch.setattr(P, "_gate", lambda *a, **k: True)
    monkeypatch.setattr(P, "resolve_candidates", lambda d, c, **k: {"live": {"api-dev.acme.com": ["1.1.1.1"]}, "wildcard": None, "checked": len(c)})
    assert P.enrich_permutations(g) == 1
    apex = next(e for e in g.nodes.values() if e.value == "acme.com")
    assert "api-dev.acme.com" in apex.observed["hidden_hosts"]["live"]


def test_bucket_names_from_domain():
    out = P.bucket_names("shop.acme.co.uk")
    assert "acme" in out and "acme-backup" in out and "shop-acme-co-uk" in out
    assert all(3 <= len(n) <= 63 for n in out)


def test_bucket_state_reads_provider_answers(monkeypatch):
    def fetch(url, timeout, **kw):
        if "s3.amazonaws" in url:
            return 200, {}, "<ListBucketResult><Contents/></ListBucketResult>"
        if "storage.googleapis" in url:
            return 403, {}, "AccessDenied"
        return 0, {}, ""
    monkeypatch.setattr(P, "_fetch", fetch)
    assert P._bucket_state("s3", "acme", 8) == "listable"
    assert P._bucket_state("gcs", "acme", 8) == "exists"
    assert P._bucket_state("azure", "acme", 8) is None          # no such account


def test_enrich_buckets_marks_listable(monkeypatch):
    g = Graph()
    g.add(Entity("domain", "acme.com", 0))
    monkeypatch.setattr(P, "_gate", lambda *a, **k: True)
    monkeypatch.setattr(P, "bucket_names", lambda d: ["acme"])
    monkeypatch.setattr(P, "_bucket_state", lambda prov, n, t: "listable" if prov == "s3" else None)
    assert P.enrich_buckets(g) == 1
    apex = next(e for e in g.nodes.values() if e.value == "acme.com")
    assert apex.evidence["bucket_listable"] is True
    assert apex.observed["buckets"] == [{"provider": "s3", "bucket": "acme", "state": "listable"}]


def test_both_registered_as_gated_probe_units():
    from argus import policy, research
    units = {n: (t, tier) for n, t, tier in research._UNITS}
    assert units["enrich_permutations"] == ("dns_enumeration", "probe")
    assert units["enrich_buckets"] == ("bucket_probe", "probe")
    assert policy._TECHNIQUES["dns_enumeration"][0] and policy._TECHNIQUES["bucket_probe"][0]
