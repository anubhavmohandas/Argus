"""Provider manifest + coverage map: self-documenting, and it can't drift.

Providers declare the predicates they establish next to their own code; the
coverage map is derived from that manifest and the engine's live vocabulary.
So "which predicates still have no evidence source" is answered by the code,
not a hand-maintained table.

    python3 test_coverage.py
"""
from argus import engine, providers


def test_manifest_declares_http_probe():
    assert providers.PROVIDES["http_probe"] == (
        "internet_facing", "technology", "authentication_required",
        "security_headers_missing", "insecure_cookie", "clickjacking",
        "subdomain_takeover", "known_vulnerable_service")


def test_coverage_maps_every_predicate_once():
    cov = providers.coverage()
    assert set(cov) == set(engine._PREDICATES), "coverage must span exactly the vocabulary"
    # what the HTTP probe fills
    assert cov["technology"] == "http_probe"
    assert cov["internet_facing"] == "http_probe"
    assert cov["authentication_required"] == "http_probe"
    # what discovery establishes from the name/graph
    assert cov["publicly_discoverable"] == "discovery"
    assert cov["name_suggests_admin"] == "discovery"
    # the version-gated KEV provider fills these
    assert cov["public_exploit"] == "kev"
    assert cov["known_exploited"] == "kev"
    # the certificate analyzer (Analysis-class provider) fills this
    assert cov["certificate_reused"] == "cert_analysis"
    # the path-based probe fills the last gap
    assert cov["has_admin_interface"] == "admin_probe"
    # the service-version CVE predicate has THREE owners, all listed (not hidden):
    # the HTTP probe's JS-library match, the TCP port scan's banner match, and
    # the live NVD lookup
    assert cov["known_vulnerable_service"] == "http_probe, port_scan, nvd"
    # web-exposure predicates: two come free from the base HTTP probe, one from
    # the path-based exposure probe (owasp_scanner patterns as evidence)
    assert cov["security_headers_missing"] == "http_probe"
    assert cov["insecure_cookie"] == "http_probe"
    assert cov["exposed_sensitive_file"] == "exposure_probe"
    # the path-traversal probe (another active path probe on the --probe-paths tier)
    assert cov["path_traversal"] == "traversal_probe"
    # the three PortSwigger web-class probes: clickjacking rides the base HTTP
    # probe (header-only), CORS its own base-tier GET, GraphQL the active tier
    assert cov["clickjacking"] == "http_probe"
    assert cov["cors_misconfig"] == "cors_probe"
    assert cov["graphql_introspection"] == "graphql_probe"
    # subdomain takeover: a body fingerprint from the base HTTP probe (zero extra requests)
    assert cov["subdomain_takeover"] == "http_probe"
    # open redirect + reflected XSS/SSTI: active param-injection probes (--probe-paths)
    assert cov["open_redirect"] == "redirect_probe"
    assert cov["reflected_xss"] == "injection_probe"
    assert cov["ssti"] == "injection_probe"
    # email spoofing: DMARC analysis over DoH (DNS-only, no target engagement)
    assert cov["email_spoofable"] == "email_spoof"
    # DNS zone transfer and public cloud buckets (gated --probe tier)
    assert cov["zone_transfer_open"] == "zone_transfer"
    assert cov["bucket_listable"] == "bucket_probe"
    assert all(cov.values()), f"uncovered: {[p for p, v in cov.items() if not v]}"


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"  PASS {name}")
    print("all coverage checks passed")
