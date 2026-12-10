"""More passive sight of a domain, none of it touching the target.

hosts          hostnames under the domain from several independent public
               sources at once; each source is reported on its own and the
               merged set feeds the pivot graph. One source down never hides
               the others, and a name seen by several sources is stronger.
tenant         the organisation's Microsoft cloud identity: tenant id, cloud
               region, whether sign-in is managed in the cloud or federated
               to the organisation's own login server (and which).
leaked_logins  computers infected with info-stealers that held logins to the
               domain: how many employees and users, how recent, and the login
               URLs captured. Those URLs are surface an attacker already has.
"""

from __future__ import annotations

import concurrent.futures
import os
import re
import urllib.parse

from .core import HIGH, INFO, LOW, MEDIUM, Finding, http_get, http_json, module, q


def under(name: str, domain: str) -> bool:
    name = name.lower().rstrip(".")
    return name == domain or name.endswith("." + domain)


def _clean(names, domain: str) -> set:
    out = set()
    for n in names:
        n = str(n).strip().lower().lstrip("*.").rstrip(".")
        if n and "@" not in n and " " not in n and under(n, domain):
            out.add(n)
    return out


# Each source: domain -> set of names. They raise nothing; failure is an empty
# set plus a reason, so the module can say which sources answered.

def _certspotter(domain: str):
    data = http_json(f"https://api.certspotter.com/v1/issuances?domain={q(domain)}"
                     "&include_subdomains=true&expand=dns_names", timeout=25.0)
    if not isinstance(data, list):
        return None, "no answer"
    return _clean((n for row in data for n in row.get("dns_names") or []), domain), ""


def _hackertarget(domain: str):
    status, body = http_get(f"https://api.hackertarget.com/hostsearch/?q={q(domain)}", timeout=20.0)
    if status != 200 or not body or body.lower().startswith(("error", "api count exceeded")):
        return None, (body or f"HTTP {status}")[:80]
    return _clean((line.split(",", 1)[0] for line in body.splitlines()), domain), ""


_RAPID_ROW = re.compile(r"<td>\s*([A-Za-z0-9_.-]+)\s*</td>")


def _rapiddns(domain: str):
    status, body = http_get(f"https://rapiddns.io/subdomain/{q(domain)}?full=1", timeout=25.0)
    if status != 200 or not body:
        return None, f"HTTP {status}"
    return _clean(_RAPID_ROW.findall(body), domain), ""


def _anubis(domain: str):
    data = http_json(f"https://anubisdb.com/anubis/subdomains/{q(domain)}", timeout=20.0)
    if not isinstance(data, list):
        return None, "no answer"
    return _clean(data, domain), ""


def _otx(domain: str):
    key = os.environ.get("OTX_API_KEY", "").strip()
    if not key:
        return None, "skipped: OTX_API_KEY not set"
    import json
    import urllib.request
    req = urllib.request.Request(
        f"https://otx.alienvault.com/api/v1/indicators/domain/{q(domain)}/passive_dns",
        headers={"X-OTX-API-KEY": key, "User-Agent": "argus"})
    try:
        with urllib.request.urlopen(req, timeout=25) as r:  # noqa: S310
            data = json.loads(r.read().decode("utf-8", "replace"))
    except Exception as e:
        return None, type(e).__name__
    return _clean((row.get("hostname") for row in data.get("passive_dns") or []), domain), ""


SOURCES = {
    "certspotter": _certspotter,
    "hackertarget": _hackertarget,
    "rapiddns": _rapiddns,
    "anubis": _anubis,
    "otx": _otx,
}


@module("hosts", kind="domain", help="Passive hostnames from several public sources at once (certspotter, hackertarget, rapiddns, anubis, otx)")
def hosts(domain: str):
    seen: dict[str, set] = {}
    status: dict[str, str] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(SOURCES)) as pool:
        futs = {pool.submit(fn, domain): name for name, fn in SOURCES.items()}
        for f in concurrent.futures.as_completed(futs):
            name = futs[f]
            try:
                names, why = f.result()
            except Exception as e:      # a source bug must not end the module
                names, why = None, type(e).__name__
            if names is None:
                status[name] = why or "failed"
                continue
            status[name] = f"{len(names)} names"
            for n in names:
                seen.setdefault(n, set()).add(name)

    answered = [s for s, v in status.items() if v.endswith("names")]
    if not seen:
        yield Finding("hosts", domain, "no hostnames from any passive source", INFO,
                      data={"sources": status}, source=",".join(SOURCES))
        return
    corroborated = sorted(n for n, s in seen.items() if len(s) > 1)
    yield Finding(
        "hosts", domain,
        f"{len(seen)} hostname(s) from {len(answered)} source(s), {len(corroborated)} seen by more than one",
        LOW, source=",".join(answered),
        data={"subdomains": sorted(seen), "corroborated": corroborated,
              "by_source": {n: sorted(s) for n, s in sorted(seen.items())}, "sources": status})


# ── tenant ─────────────────────────────────────────────────────────────────

_TENANT_ID = re.compile(r"login\.microsoftonline\.[a-z.]+/([0-9a-f-]{36})/", re.I)


def tenant_facts(openid: dict | None, realm: dict | None) -> dict:
    facts: dict = {}
    if isinstance(openid, dict) and openid.get("token_endpoint"):
        m = _TENANT_ID.search(openid["token_endpoint"])
        if m:
            facts["tenant_id"] = m.group(1)
        facts["region"] = openid.get("tenant_region_scope")
        facts["cloud"] = openid.get("cloud_instance_name")
    if isinstance(realm, dict) and realm.get("NameSpaceType") not in (None, "Unknown"):
        facts["sign_in"] = realm.get("NameSpaceType")              # Managed | Federated
        facts["brand"] = realm.get("FederationBrandName")
        auth = realm.get("AuthURL")
        if auth:
            facts["federation_login"] = auth
            facts["federation_host"] = urllib.parse.urlsplit(auth).hostname
    return facts


@module("tenant", kind="domain", help="Microsoft cloud tenant of the domain: id, region, managed or federated sign-in and the login server")
def tenant(domain: str):
    openid = http_json(f"https://login.microsoftonline.com/{q(domain)}/v2.0/.well-known/openid-configuration")
    realm = http_json(f"https://login.microsoftonline.com/getuserrealm.srf?login={q('probe@' + domain)}&json=1")
    facts = tenant_facts(openid, realm)
    if not facts.get("tenant_id") and not facts.get("sign_in"):
        yield Finding("tenant", domain, "no Microsoft cloud tenant for this domain", INFO, source="login.microsoftonline.com")
        return
    title = f"Microsoft tenant {facts.get('tenant_id', '?')}"
    if facts.get("sign_in") == "Federated":
        title += f", sign-in federated to {facts.get('federation_host')}"
    elif facts.get("sign_in"):
        title += ", cloud-managed sign-in"
    data = dict(facts)
    host = facts.get("federation_host")
    if host and under(host, domain):
        data["subdomains"] = [host]          # the login server is surface too
    yield Finding("tenant", domain, title, LOW if facts.get("sign_in") == "Federated" else INFO,
                  data=data, source="login.microsoftonline.com")


# ── leaked logins ──────────────────────────────────────────────────────────

def stealer_facts(doc: dict | None, domain: str) -> dict:
    d = doc if isinstance(doc, dict) else {}
    data = d.get("data") or {}
    stats = d.get("stats") or {}

    def urls(key, fallback):
        rows = [(u.get("url"), u.get("occurrence")) for u in data.get(key) or [] if isinstance(u, dict)]
        if not rows:
            rows = [(u, None) for u in stats.get(fallback) or []]
        return [{"url": u, "seen": n} for u, n in rows if u][:30]

    emp, usr = urls("employees_urls", "employees_urls"), urls("clients_urls", "clients_urls")
    hosts = sorted({urllib.parse.urlsplit(r["url"]).hostname or "" for r in emp + usr} - {""})
    return {
        "employees": d.get("employees") or 0, "users": d.get("users") or 0,
        "third_parties": d.get("third_parties") or 0,
        "last_employee": d.get("last_employee_compromised"), "last_user": d.get("last_user_compromised"),
        "employee_login_urls": emp, "user_login_urls": usr,
        "subdomains": [h for h in hosts if under(h, domain)],
    }


@module("leaked_logins", kind="domain", help="Info-stealer infections holding logins to the domain, and the login URLs captured")
def leaked_logins(domain: str):
    doc = http_json("https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain=" + q(domain),
                    timeout=20.0)
    if doc is None:
        yield Finding("leaked_logins", domain, "infostealer index did not answer", INFO, source="hudsonrock")
        return
    f = stealer_facts(doc, domain)
    if not (f["employees"] or f["users"]):
        yield Finding("leaked_logins", domain, "no info-stealer infections recorded for this domain", INFO,
                      data=f, source="hudsonrock")
        return
    sev = HIGH if f["employees"] else MEDIUM
    yield Finding("leaked_logins", domain,
                  f"{f['employees']} employee and {f['users']} user computer(s) infected with stealers held logins to this domain",
                  sev, data=f, source="hudsonrock")
