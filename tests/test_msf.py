"""The Metasploit hand-off: maps observed evidence to module names, never fires."""

from argus import msf
from argus.pivot import Entity, Graph


def graph_with(host, observed=None, evidence=None):
    g = Graph()
    e = Entity("domain", host, 0)
    e.observed = observed or {}
    e.evidence = evidence or {}
    g.add(e)
    return g


def test_cve_maps_to_module_first():
    g = graph_with("h.acme.com", {"cves": [{"id": "CVE-2024-23897", "port": 8080}]})
    (s,) = msf.suggest(g)
    assert s.ref.module == "auxiliary/scanner/http/jenkins_command" and s.port == 8080


def test_service_matches_catalog_and_unmatched_is_noted():
    g = graph_with("h.acme.com", {"services": [
        {"product": "vsftpd", "version": "2.3.4", "port": 21},
        {"product": "nginx", "version": "1.25", "port": 443}]})
    out = msf.suggest(g)
    byref = {s.evidence: s for s in out}
    assert byref["vsftpd 2.3.4"].ref.module == "exploit/unix/ftp/vsftpd_234_backdoor"
    assert byref["nginx 1.25"].ref is None            # observed, no module invented


def test_admin_interface_becomes_a_login_suggestion():
    g = graph_with("admin.acme.com", evidence={"has_admin_interface": True})
    (s,) = msf.suggest(g)
    assert s.ref.module == "auxiliary/scanner/http/http_login"


def test_nothing_is_guessed_from_a_bare_host():
    assert msf.suggest(graph_with("acme.com")) == []


def test_script_runs_check_and_never_fires():
    g = graph_with("h.acme.com", {"services": [{"product": "jenkins", "version": "2.4", "port": 8080}]})
    rc = msf.resource_script("acme.com", msf.suggest(g))
    assert "check" in rc
    # every exploit/run directive is commented out
    for line in rc.splitlines():
        stripped = line.strip()
        if stripped.startswith(("exploit", "run")):
            raise AssertionError(f"uncommented fire directive: {line!r}")
    assert "# exploit" in rc and "fire manually" in rc
    assert "authorised" in rc


def test_script_sets_target_and_port():
    g = graph_with("h.acme.com", {"services": [{"product": "jenkins", "version": "2.4", "port": 8080}]})
    rc = msf.resource_script("acme.com", msf.suggest(g))
    assert "set RHOSTS h.acme.com" in rc and "set RPORT 8080" in rc


def test_empty_script_is_honest():
    rc = msf.resource_script("acme.com", [])
    assert "Nothing actionable" in rc
    assert not any(l.strip().startswith("use ") for l in rc.splitlines())


def test_module_catalog_references_only_real_module_paths():
    # every catalog entry is a path of the shape metasploit uses, no payloads/code
    for ref in list(msf._BY_PRODUCT.values()) + list(msf._BY_CVE.values()):
        assert ref.module.startswith(("auxiliary/", "exploit/", "post/"))
        assert " " not in ref.module
