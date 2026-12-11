"""Hand recon findings to Metasploit as a resource script, so the operator
confirms and fires from msfconsole — Argus never does.

What this is: a mapping from what Argus observed (a service and version, a
known CVE, an exposed admin surface) to the name of an existing public
Metasploit module, written into a `.rc` file that sets RHOSTS/RPORT and runs
the module's own non-intrusive `check`. The `exploit`/`run` line is written
commented out, with the host named, so firing is a deliberate manual step the
operator takes against a target they are authorised on.

What this is NOT: Argus writes no exploit code, no payloads, and never runs a
module. It references modules that already ship with Metasploit by name only.
A suggestion is made only for evidence Argus actually collected; nothing is
guessed from a hostname alone.

The catalog is small and honest. A found service with no catalog entry is
listed as an unmatched note, not a fabricated module.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass(frozen=True)
class ModuleRef:
    module: str                 # the public MSF module path
    has_check: bool             # does the module implement `check` (safe verification)?
    note: str = ""
    options: tuple = ()         # extra (key, value) options to set


# product (lowercased, substring of the observed product string) -> module.
# `check`-capable modules are preferred: `check` verifies the flaw without
# exploiting it, which is exactly the "confirm it, then decide" step.
_BY_PRODUCT: dict[str, ModuleRef] = {
    "jenkins": ModuleRef("auxiliary/scanner/http/jenkins_command", True,
                         "Jenkins — unauth checks; CVE-2024-23897 file read is exploit/multi/http/jenkins_cli_deserialize"),
    "gitlab": ModuleRef("auxiliary/scanner/http/gitlab_user_enum", True, "GitLab — user enumeration"),
    "confluence": ModuleRef("auxiliary/scanner/http/confluence_widget_connector", True, "Atlassian Confluence"),
    "exchange": ModuleRef("auxiliary/scanner/http/exchange_proxylogon", True, "MS Exchange — ProxyLogon class"),
    "vsftpd": ModuleRef("exploit/unix/ftp/vsftpd_234_backdoor", True, "vsftpd 2.3.4 backdoor"),
    "openssh": ModuleRef("auxiliary/scanner/ssh/ssh_enumusers", True, "OpenSSH — username enumeration"),
    "samba": ModuleRef("auxiliary/scanner/smb/smb_version", True, "Samba — version + usermap_script era"),
    "apache tomcat": ModuleRef("auxiliary/scanner/http/tomcat_mgr_login", True, "Tomcat manager default creds"),
    "elasticsearch": ModuleRef("auxiliary/scanner/elasticsearch/indices_enum", True, "Elasticsearch — open index enum"),
    "mongodb": ModuleRef("auxiliary/scanner/mongodb/mongodb_login", True, "MongoDB — unauthenticated access"),
    "redis": ModuleRef("auxiliary/scanner/redis/redis_server", True, "Redis — unauthenticated access"),
    "rdp": ModuleRef("auxiliary/scanner/rdp/rdp_scanner", True, "RDP — exposure / BlueKeep-era check"),
    "smtp": ModuleRef("auxiliary/scanner/smtp/smtp_enum", True, "SMTP — user enumeration"),
}

# A CVE Argus already attached (from KEV/NVD) -> a module that targets it.
_BY_CVE: dict[str, ModuleRef] = {
    "cve-2024-23897": ModuleRef("auxiliary/scanner/http/jenkins_command", True,
                                "Jenkins CLI arbitrary file read"),
    "cve-2011-2523": ModuleRef("exploit/unix/ftp/vsftpd_234_backdoor", True, "vsftpd 2.3.4 backdoor"),
}


@dataclass
class Suggestion:
    host: str
    port: Optional[int]
    reason: str
    ref: Optional[ModuleRef]          # None = observed, but no catalog module
    evidence: str = ""

    def as_dict(self) -> dict:
        d = {"host": self.host, "port": self.port, "reason": self.reason, "evidence": self.evidence}
        if self.ref:
            d.update(module=self.ref.module, has_check=self.ref.has_check)
        return d


def _match_product(product: str) -> Optional[ModuleRef]:
    p = (product or "").lower()
    for key, ref in _BY_PRODUCT.items():
        if key in p:
            return ref
    return None


def suggest(graph) -> list:
    """Suggestions from a pivot graph's observed evidence. Deterministic, and
    only from facts already collected: CVEs first (most specific), then matched
    services, then exposed admin surfaces, then unmatched open services."""
    out: list[Suggestion] = []
    seen: set = set()

    for e in graph.nodes.values():
        obs = getattr(e, "observed", {}) or {}
        host = e.value

        # 1. CVEs Argus already attached
        for cve in obs.get("cves", []) or []:
            cid = str(cve.get("id", cve) if isinstance(cve, dict) else cve).lower()
            ref = _BY_CVE.get(cid)
            port = cve.get("port") if isinstance(cve, dict) else None
            if ref and (host, ref.module, port) not in seen:
                seen.add((host, ref.module, port))
                out.append(Suggestion(host, port, f"observed {cid.upper()}", ref, evidence=cid))

        # 2. services from the port scan
        for svc in obs.get("services", []) or []:
            product = f"{svc.get('product', '')} {svc.get('version', '')}".strip()
            port = svc.get("port")
            ref = _match_product(svc.get("product", ""))
            key = (host, ref.module if ref else "?", port)
            if key in seen:
                continue
            seen.add(key)
            if ref:
                out.append(Suggestion(host, port, f"service {product or svc.get('name', '?')}", ref, evidence=product))
            else:
                out.append(Suggestion(host, port, f"open service {product or svc.get('name', '?')} (no catalog module)",
                                      None, evidence=product))

        # 3. exposed admin interface (from the path probe)
        if e.evidence.get("has_admin_interface") and (host, "admin") not in seen:
            seen.add((host, "admin"))
            ref = ModuleRef("auxiliary/scanner/http/http_login", True, "brute/triage the discovered admin login")
            out.append(Suggestion(host, obs.get("admin_port"), "exposed admin interface", ref,
                                  evidence="has_admin_interface"))

    return out


def resource_script(seed: str, suggestions: list, authorized: bool = False) -> str:
    """The msfconsole resource (.rc) text. `check` runs for every module;
    `exploit` is always commented out and labelled, so firing is manual."""
    lines = [
        f"# Metasploit resource script generated by Argus for: {seed}",
        "#",
        "# Argus observed the facts below and matched them to EXISTING public",
        "# Metasploit modules. It did not run anything. Each module's own `check`",
        "# (safe verification) is enabled; the `exploit`/`run` line is commented",
        "# out on purpose.",
        "#",
        "# Before you uncomment anything: confirm this target is in scope and you",
        "# are authorised to test it. Firing is your decision, not the tool's.",
        "",
        "workspace -a argus_{}".format(_slug(seed)),
    ]
    matched = [s for s in suggestions if s.ref]
    unmatched = [s for s in suggestions if not s.ref]

    for s in matched:
        lines.append("")
        lines.append(f"# {s.host}{':' + str(s.port) if s.port else ''}  —  {s.reason}")
        if s.ref.note:
            lines.append(f"#   {s.ref.note}")
        lines.append(f"use {s.ref.module}")
        lines.append(f"set RHOSTS {s.host}")
        if s.port:
            lines.append(f"set RPORT {s.port}")
        for k, v in s.ref.options:
            lines.append(f"set {k} {v}")
        if s.ref.has_check:
            lines.append("check          # safe verification only")
        else:
            lines.append("#   this module has no check; verify manually before any exploit")
        lines.append(f"# exploit       # <- fire manually, authorised targets only ({s.host})")

    if unmatched:
        lines.append("")
        lines.append("# Observed, no catalog module — triage by hand:")
        for s in unmatched:
            lines.append(f"#   {s.host}{':' + str(s.port) if s.port else ''}  {s.reason}")

    if not matched and not unmatched:
        lines.append("")
        lines.append("# Nothing actionable observed. Run an active tier first (--probe / --scan).")
    return "\n".join(lines) + "\n"


def _slug(seed: str) -> str:
    return "".join(c if c.isalnum() else "_" for c in seed)[:40]
