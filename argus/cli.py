"""Argus CLI. `pivot` is the headline command; `run`/`all` expose raw modules."""
from __future__ import annotations

import argparse
import itertools
import json
import os
import sys
import threading
from pathlib import Path

from . import core, feedback, policy, providers, scope as scope_mod, store
from .core import MODULES, run_module, run_all, sort_by_severity
from .pivot import pivot, dossier, report_markdown, Budget, classify
from .engine import investigate

_SEV_COLOR = {
    core.CRITICAL: "\033[1;31m", core.HIGH: "\033[31m", core.MEDIUM: "\033[33m",
    core.LOW: "\033[36m", core.INFO: "\033[90m",
}
_RESET = "\033[0m"


def _color_enabled() -> bool:
    """ANSI only when it'll render: a real terminal, NO_COLOR unset, and on
    Windows 10+ after enabling virtual-terminal processing. Keeps output clean
    when piped/redirected and on legacy consoles — same behavior every OS."""
    if os.environ.get("NO_COLOR") is not None or not sys.stdout.isatty():
        return False
    if sys.platform == "win32":
        try:
            import ctypes
            k = ctypes.windll.kernel32
            h = k.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
            mode = ctypes.c_uint32()
            if not k.GetConsoleMode(h, ctypes.byref(mode)):
                return False
            k.SetConsoleMode(h, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
        except Exception:
            return False
    return True


_COLOR = _color_enabled()


# --- banner ---------------------------------------------------------------
# ANSI Shadow "ARGUS", coloured with a magenta->cyan vertical gradient using
# 24-bit truecolor. Hardcoded art keeps the tool dependency-free (no figlet).
# Everything degrades to plain text when colour is off (NO_COLOR / piped /
# legacy console), so the same code is safe in a script or a redirect.
_BANNER_ART = [
    " █████╗ ██████╗  ██████╗ ██╗   ██╗███████╗",
    "██╔══██╗██╔══██╗██╔════╝ ██║   ██║██╔════╝",
    "███████║██████╔╝██║  ███╗██║   ██║███████╗",
    "██╔══██║██╔══██╗██║   ██║██║   ██║╚════██║",
    "██║  ██║██║  ██║╚██████╔╝╚██████╔╝███████║",
    "╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚══════╝",
]
_TAGLINE = "autonomous correlation recon engine"
_AUTHOR = "ANUBHAV MOHANDAS"
_GRAD_START, _GRAD_END = (255, 0, 153), (0, 224, 255)   # magenta -> cyan


def _mix(a, z, t):
    """Linear-interpolate two RGB tuples at position t (0..1)."""
    return tuple(round(x + (y - x) * t) for x, y in zip(a, z))


def _grad_text(text: str, start, end, bold: bool = True) -> str:
    """Paint each character along a horizontal start->end gradient (truecolor).
    Returns the text untouched when colour is off — same string, no escapes."""
    if not _COLOR or not text:
        return text
    n = max(len(text) - 1, 1)
    b = "1;" if bold else ""
    out = []
    for i, ch in enumerate(text):
        r, g, bl = _mix(start, end, i / n)
        out.append(f"\033[{b}38;2;{r};{g};{bl}m{ch}")
    return "".join(out) + _RESET


def banner() -> str:
    """The ARGUS wordmark + author credit — magenta→cyan throughout: the letters
    fade top-to-bottom, the rule and the name fade left-to-right. Plain when
    colour is off (NO_COLOR / piped / legacy console)."""
    art = _BANNER_ART
    w = len(art[0])
    rule_plain = "─" * w
    if not _COLOR:
        return (f"{chr(10).join(art)}\n\n{rule_plain}\n  {_TAGLINE}\n"
                f"  ✦ crafted by  {_AUTHOR}\n{rule_plain}")
    lines = []
    for i, line in enumerate(art):
        r, g, b = _mix(_GRAD_START, _GRAD_END, i / (len(art) - 1))
        lines.append(f"\033[1;38;2;{r};{g};{b}m{line}{_RESET}")
    rule = _grad_text(rule_plain, _GRAD_START, _GRAD_END, bold=False)
    tagline = f"\033[3;38;2;130;205;235m  {_TAGLINE}{_RESET}"          # soft cyan, italic
    author = (f"\033[2;38;2;150;150;150m  ✦ crafted by  {_RESET}"     # dim label
              + _grad_text(_AUTHOR, _GRAD_START, _GRAD_END))          # name in the gradient
    return "\n".join([*lines, rule, tagline, author, rule])


# --- interactive menu -----------------------------------------------------
# Menu choice -> the pivot flags for that engagement level. The heavy lifting
# is NOT reimplemented here: the menu builds an argv and re-enters main(), so
# there is exactly one pivot code path whether you use flags or the menu.
_MODES = {
    "1": ("Passive", "public sources only — never touches the target", []),
    "2": ("Active", "+ probe hosts + live NVD CVEs & write-ups", ["--probe", "--cve"]),
    "3": ("Active+", "+ request admin & sensitive paths (.git/.env)", ["--probe-paths", "--cve"]),
    "4": ("Full scan", "+ TCP port scan, service versions & live CVEs (loudest)", ["--probe-paths", "--scan", "--cve"]),
}
# green → red: the colour itself tells you how loud the level is (safe → loudest)
_MODE_COLOR = {"1": "38;2;80;220;120", "2": "38;2;230;200;60",
               "3": "38;5;208", "4": "38;2;235;70;70"}


def _confirm_active() -> bool:
    """Active modes connect to the target's own servers — a real authorization
    boundary, so it is an explicit, defaulted-to-no confirmation, never assumed."""
    warn = "\n  ⚠  ACTIVE mode connects to the target's OWN servers."
    print(f"\033[33m{warn}\033[0m" if _COLOR else warn)
    print("     Only run this on assets you own or are authorized to test.")
    return input("     Proceed? [y/N]: ").strip().lower() in ("y", "yes")


def _ask(prompt: str, default: str = "") -> str:
    """Prompt with an inline default shown in [brackets]; empty input keeps it."""
    hint = f" [{default}]" if default else ""
    return input(f"  {prompt}{hint}: ").strip() or default


def _yes(prompt: str, default: str = "n") -> bool:
    return _ask(prompt, default).lower() in ("y", "yes")


def _pivot_flow():
    """Interactive pivot: seed, engagement level, then every option (all defaulted).
    Builds the argv only — main() runs the one real pivot path. None = cancel."""
    seed = input("\n  Seed (domain / ip / email / username / phone): ").strip()
    if not seed:
        print("  no seed given.")
        return None
    print("\n  Engagement level:")
    for key, (label, desc, _) in _MODES.items():
        tag = "  (safe default)" if key == "1" else ""
        head = f"[{key}] {label:<9}"
        if _COLOR:
            head = f"\033[1;{_MODE_COLOR[key]}m{head}{_RESET}"
        print(f"   {head} {desc}{tag}")
    choice = _ask("Mode 1-4", "1")
    if choice not in _MODES:
        print("  not a valid choice — staying passive.")
        choice = "1"
    flags = list(_MODES[choice][2])
    argv = ["pivot", seed]
    if _yes("Customise options (depth/max/deep/ports/scope/rate/report/memory/json)?"):
        argv += ["--depth", _ask("Pivot depth", "2"),
                 "--max", _ask("Max entities", "40"),
                 "--deep", _ask("Re-pivot into N subdomains", "0")]
        if choice == "4":
            ports = _ask("Ports (blank = common service ports)")
            if ports:
                argv += ["--ports", ports]
        scope_file = _ask("Scope file (blank = none)")
        if scope_file:
            argv += ["--scope", scope_file]
        if flags:   # rate only bites the active tiers that actually send requests
            rate = _ask("Max HTTP requests/sec (blank = unlimited)")
            if rate:
                argv += ["--rate", rate]
        report = _ask("Write Markdown report to (blank = none)")
        if report:
            argv += ["--report", report]
        if not _yes("Save to investigation memory?", "y"):
            argv.append("--no-memory")
        if _yes("JSON output?"):
            argv.append("--json")
    if flags and not _confirm_active():
        print("  cancelled — nothing sent to the target.")
        return None
    return argv + flags


def _module_flow():
    """Interactive `run`: pick one module by number, give it a target."""
    names = sorted(MODULES)
    print("\n  Modules:")
    for i, name in enumerate(names, 1):
        print(f"   [{i:>2}] {name:<11} {MODULES[name].help}")
    pick = _ask("Module number", "1")
    if not pick.isdigit() or not 1 <= int(pick) <= len(names):
        print("  not a valid choice.")
        return None
    name = names[int(pick) - 1]
    target = input(f"  Target for {name}: ").strip()
    if not target:
        print("  no target given.")
        return None
    return ["run", name, target] + (["--json"] if _yes("JSON output?") else [])


def _all_flow():
    """Interactive `all`: one target, every module that fits it."""
    target = input("\n  Target (every fitting module runs): ").strip()
    if not target:
        print("  no target given.")
        return None
    return ["all", target] + (["--json"] if _yes("JSON output?") else [])


# Every CLI capability, reachable from the menu. Each flow returns an argv (or
# None to cancel); the menu re-enters main() with it, so there is exactly one
# code path whether Argus is driven by flags or by menu.
_ACTIONS = {
    "1": ("Pivot", "autonomous correlation from one seed (the headline)", _pivot_flow),
    "2": ("Run module", "one recon module against one target", _module_flow),
    "3": ("Run all", "every module that fits a target", _all_flow),
    "4": ("Modules", "list the available recon modules", lambda: ["modules"]),
    "5": ("Coverage", "which engine predicates have an evidence provider", lambda: ["coverage"]),
}


def interactive() -> int:
    """The 'main menu': banner + action picker exposing every capability. Bare
    `argus` on a terminal lands here; scripts (no TTY) get --help so nothing hangs."""
    if _COLOR:  # only when attached to a real terminal
        print("\033[2J\033[3J\033[H", end="")  # clear screen + scrollback, cursor home
    print(banner())
    try:
        print("\n  What do you want to do?")
        for key, (label, desc, _) in _ACTIONS.items():
            print(f"   [{key}] {label:<11} {desc}")
        action = _ask("Choose 1-5", "1")
        entry = _ACTIONS.get(action)
        if entry is None:
            print("  not a valid choice — bye.")
            return 0
        argv = entry[2]()
        if argv is None:
            print("  cancelled.")
            return 0
    except (EOFError, KeyboardInterrupt):
        print("\n  cancelled.")
        return 0
    print()
    return main(argv)


# What each module is doing + which ones are slow, so the pivot loop never looks
# frozen. Printed to stderr (like every other [argus] status line) so --json stays clean.
_STEP_LABEL = {
    "rdap": "registrar / RDAP", "dns": "DNS records (A/AAAA/MX/NS/TXT)",
    "subdomains": "subdomains via crt.sh — slow, up to ~25s", "ip": "IP geo / ASN",
    "wayback": "archived-URL hosts via Wayback CDX — slow, up to ~25s",
    "username": "social-profile enumeration", "phone": "phone intel",
    "hosts": "hostnames from several passive sources — slow, up to ~25s",
    "tenant": "Microsoft cloud tenant / sign-in", "leaked_logins": "info-stealer exposure of the domain",
}


_SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"   # braille cycle — reads as motion without needing color


def _progress(mod_name: str, value: str):
    """Live per-module status during a pivot — kills the 'nothing is happening'
    feel while a slow crt.sh/RDAP fetch blocks (crt.sh alone can take ~25s).
    Returns a done() the engine calls when the module finishes, which stops the
    animation. Animates only on a real terminal; piped/JSON runs get one static
    stderr line so machine output stays clean."""
    label = _STEP_LABEL.get(mod_name, mod_name)
    msg = f"{mod_name:<10} {value}  · {label}"
    if not sys.stderr.isatty():
        print(f"  → {msg}", file=sys.stderr, flush=True)
        return lambda: None
    stop = threading.Event()
    dim, reset = ("\033[90m", _RESET) if _COLOR else ("", "")

    def spin():
        for frame in itertools.cycle(_SPIN):
            sys.stderr.write(f"\r{dim}  {frame} {msg}{reset}\033[K")
            sys.stderr.flush()
            if stop.wait(0.08):
                break
        sys.stderr.write("\r\033[K")   # erase the line so the dossier prints clean
        sys.stderr.flush()

    t = threading.Thread(target=spin, daemon=True)
    t.start()
    return lambda: (stop.set(), t.join())


def _print_findings(findings, as_json: bool):
    if as_json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
        return
    if not findings:
        print("  (no findings)")
        return
    for f in sort_by_severity(findings):
        c = _SEV_COLOR.get(f.severity, "") if _COLOR else ""
        r = _RESET if _COLOR else ""
        print(f"  {c}[{f.severity:<8}]{r} {f.module:<11} {f.title}")
        for k, v in (f.data or {}).items():
            if v:
                print(f"      {k}: {v}")


def run_one(seed, pol, budget, *, on_step=None, probe=False, probe_paths=False,
            scan=False, ports=None, cve=False, program=None, campaign=None,
            rate=None, max_requests=None, orch=None, scope=None):
    """Execute ONE seed end-to-end: passive discovery → optional ACTIVE evidence
    (orchestrated) → reasoning → policy filtering. The single-target primitive both
    `pivot` and `program` call, so there is exactly one execution path.

    Passive discovery is direct and campaign-free. Every target-touching capability
    goes through `research.run_active` → the Orchestrator → `can_test` (first lock) →
    worker → provider `_gate` (second lock): no active probe reaches a host without
    orchestrator authorization. Active tiers REQUIRE an engagement context — `campaign`
    is used when given (program/--policy), else a seed-scoped ephemeral one is created
    so Quick Pivot stays fast but never runs fail-open. Returns (graph, result,
    suppressed)."""
    from . import research
    print(f"[argus] seed {seed!r} classified as: {classify(seed)}", file=sys.stderr)
    g = pivot(seed, budget, on_step=on_step)
    tiers = research.tiers_for(probe, probe_paths, scan)
    if tiers:
        if campaign is None:   # Quick Pivot without a program: bound, seed-scoped context
            sc = scope or (pol.scope if pol else None)
            campaign = research.ephemeral_campaign(
                seed, sc, rate=rate, max_requests=max_requests)
            print(f"[argus] no program given — created seed-scoped campaign {campaign.id} "
                  f"for active work (fail-closed outside {seed!r})", file=sys.stderr)
        orch = research.run_active(campaign, g, tiers=tiers, ports=ports, cve=cve, orch=orch)
        p = orch.progress()
        print(f"[argus] orchestrated active mapping: {p['completed']} task(s) executed, "
              f"{p['denied']} denied, {p['approval_required']} need approval "
              f"(campaign {campaign.id})", file=sys.stderr)
    result = investigate(g)   # discovery -> reasoning: the one result object
    suppressed = []
    if pol:   # program policy: suppress findings it declared non-reportable / out of scope
        result, suppressed = pol.filter(result)
        if suppressed:
            names = ", ".join(sorted({c.rule for c in suppressed}))
            print(f"[argus] policy suppressed {len(suppressed)} non-reportable finding(s): {names}",
                  file=sys.stderr)
    # historical feedback: nudge rank by past researcher verdicts (never confidence).
    result = feedback.annotate(result, program=program or seed)
    return g, result, suppressed


def _concrete_hosts(pol):
    """The program's queue: concrete in-scope hosts to seed, tier-sorted. A wildcard
    (`*.x`) does NOT authorize the apex `x`, and a CIDR/range is not a host — neither
    is expanded. `action == "none"` never enters. Deduped, stable; tier ascending
    (tier1 = highest priority first, un-tiered last). Returns (queue, skipped_count)."""
    seen, out, skipped = set(), [], 0
    for a in pol.assets:
        if not a.network or a.action == "none":
            continue
        host = a.pattern.strip().lower().rstrip(".")
        net = scope_mod._as_net(host)
        if not host or host.startswith("*.") or (net is not None and net.num_addresses > 1):
            skipped += 1                       # wildcard or range: not a single concrete host
            continue
        if not pol.scope.allows(host) or host in seen:
            continue                           # defensive: only queue what the policy allows
        seen.add(host)
        out.append(a)
    out.sort(key=lambda a: (a.tier is None, a.tier or 0))   # tier1 first, un-tiered last
    return out, skipped


def _queue_line(a):
    return f"  {('tier' + str(a.tier)) if a.tier else 'tier-':<6} {a.action:<8} {a.pattern}"


def _terse(row):
    """One compact line for a projection row: scalar key=val pairs only (lists/dicts
    are the --json view's job), id first, trimmed so a wide payload stays legible."""
    if not isinstance(row, dict):
        return str(row)
    items = [k for k in row if not isinstance(row[k], (list, dict))]
    items.sort(key=lambda k: k != "id")                 # id leads when present
    return " ".join(f"{k}={row[k]}" for k in items)[:200]


def _show(obj, as_json):
    """Print a read-only knowledge projection. --json is the exact server payload;
    the default is a generic compact summary (no per-view formatter to maintain)."""
    if as_json:
        print(json.dumps(obj, indent=2))
        return
    if isinstance(obj, list):
        print(f"({len(obj)} item{'s' * (len(obj) != 1)})")
        for row in obj:
            print("  " + _terse(row))
        return
    for k, v in obj.items():
        if isinstance(v, list):
            print(f"{k}: {len(v)} item{'s' * (len(v) != 1)}")
            for row in v:
                print("  " + _terse(row))
        elif isinstance(v, dict):
            print(f"{k}: " + ", ".join(f"{kk}={vv}" for kk, vv in v.items()))
        else:
            print(f"{k}: {v}")


def _cmd_campaign(args):
    """The differential-testing pipeline as a terminal flow. Imports the pipeline modules
    lazily so the recon-only commands don't pay for them. Safe by default: a cross-account
    diff against a non-researcher-owned object is parked (prints 'not executed'), never run."""
    from . import (campaign as cmod, differential as dmod, finding as fmod,
                   identity as imod, orchestrator as omod, report as rmod, reproduce as rep)

    verb = getattr(args, "verb", None)
    if verb == "new":
        text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text()
        print(cmod.create(text, name=args.name).id)
        return 0
    if verb == "list" and not args.campaign:
        for cid in cmod.listing():
            print(cid)
        return 0
    if verb is None:
        print("usage: argus campaign {new|identity|diff|report|list|show|validate}", file=sys.stderr)
        return 2

    try:
        c = cmod.load(args.campaign)
    except OSError:
        print(f"error: no campaign {args.campaign!r} (argus campaign list)", file=sys.stderr)
        return 2

    if verb == "identity":
        try:
            ident = imod.register(c, imod.Identity(
                name=args.name, role=args.role, researcher_owned=args.owned, credential_ref=args.cred))
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        print(f"registered {ident.name} (researcher_owned={ident.researcher_owned}, "
              f"cred={args.cred or 'none'})")
        return 0

    if verb == "list":
        rows = fmod.findings(c)
        if not rows:
            print("(no findings yet)")
        for d in rows:
            flag = "reportable" if d["reportable"] else "SUPPRESSED"
            print(f"{d['id']}  {d['state']:<18} {flag:<11} {d['technique']}  {d['host']}")
        return 0

    if verb == "report":
        try:
            print(rmod.render(rmod.generate(c, args.finding)))
        except KeyError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        return 0

    if verb == "show":
        # CLI parity with the coordinator's read-only GET projections — same functions,
        # same payloads. Every view is a derivation over the traffic store: it touches no
        # target and stores nothing. Imported lazily so the recon-only verbs don't pay for them.
        from . import (coverage as cov, dedupe as dd, matrix as mx, priority as pri,
                       program_response as pr, proposal as prop, resource as rsrc, traffic as tr)
        views = {
            "matrix": lambda: mx.build(c),
            "resources": lambda: rsrc.resources(c),
            "coverage": lambda: cov.build(c),
            "priority": lambda: pri.rank(c),
            "intel": lambda: pri.intel(c),
            "proposals": lambda: prop.proposals(c),
            "clusters": lambda: dd.clusters(c),
            "triage": lambda: {"responses": pr.responses(c),
                               "priority_signal": pr.priority_signal(c)},
            "endpoints": lambda: tr.endpoints(c),
        }
        _show(views[args.view](), args.json)
        return 0

    if verb == "validate":
        # Run the earned lifecycle transitions the finding's evidence supports, stopping at
        # the first unearned gate. Deterministic derivations only — never executes a request.
        if fmod._get(c, args.finding) is None:
            print(f"error: no finding {args.finding!r}", file=sys.stderr)
            return 2
        f, stopped = fmod.validate(c, args.finding)
        flag = "reportable" if f.reportable else "SUPPRESSED"
        print(f"{f.id}  reached {f.state}  ({flag})")
        if stopped:
            print(f"  stopped: {stopped}")
        return 0

    if verb == "diff":
        technique = "differential_same_account" if args.same else "differential_cross_account"
        base_id, mut_id = imod.get(c, args.baseline), imod.get(c, args.mutation)
        if base_id is None or mut_id is None:
            print("error: unknown identity — register it with 'argus campaign identity' first",
                  file=sys.stderr)
            return 2
        owner = imod.get(c, args.owner) if args.owner else base_id
        # Route the active differential through the Orchestrator, not straight to the
        # runner: the parent Task is gated by can_test (DENY/approval park it here) and
        # the whole run executes under this campaign's bound ExecutionContext. The runner's
        # own per-request can_test remains as the independent second gate (defence-in-depth).
        vspec = lambda who: {"identity": who.name, "method": args.method, "path": args.path,
                             "resource": args.resource, "owner": owner.name}
        orch = omod.Orchestrator(c)
        task = orch.propose(omod.Task(
            campaign_id=c.id, technique=technique, host=args.host, hypothesis="cli differential",
            account=owner, spec={"baseline": vspec(base_id), "mutation": vspec(mut_id)}))
        if task.state in ("DENIED", "APPROVAL_REQUIRED"):
            print(f"experiment -: {task.verdict} → not executed")
            print(f"  not executed: {task.verdict_reason}")
            return 0
        orch.run()                                  # steps the queued task through the worker
        if task.state != "EVALUATED" or not task.experiment_id:
            print(f"experiment -: {task.verdict} → {task.state.lower()}")
            return 0
        exp = next(e for e in c.experiments() if e["id"] == task.experiment_id)
        classification = exp.get("classification", "")
        print(f"experiment {task.experiment_id}: {task.verdict} → {classification or 'inconclusive'}")
        if classification not in ("suspicious", "vulnerable"):
            return 0
        mk = lambda who: dmod.Variant(who, method=args.method, path=args.path,
                                      resource=args.resource, owner=owner)
        f = fmod.promote(c, exp)
        print(f"  finding {f.id} ({f.state}, {'reportable' if f.reportable else 'SUPPRESSED'})")
        if args.trials > 0:
            rr = rep.verify(c, technique, args.host, mk(base_id), mk(mut_id),
                            trials=args.trials, finding_id=f.id)
            hits = sum(1 for x in rr.classifications if x == "suspicious")
            print(f"  reproduce {hits}/{len(rr.classifications)} → "
                  f"{'REPRODUCED' if rr.reproduced else 'flaky'} ({fmod._get(c, f.id).state})")
        return 0

    print("usage: argus campaign {new|identity|diff|report|list|show|validate}", file=sys.stderr)
    return 2


def main(argv=None):
    """Console entrypoint. Wraps the real dispatch so a Ctrl-C during a slow
    pivot prints one clean line instead of a socket-level traceback. interactive()
    re-enters through here, so the guard covers menu-driven runs too."""
    try:
        return _run(argv)
    except KeyboardInterrupt:
        print("\n  interrupted.", file=sys.stderr)
        return 130


def _run(argv=None):
    p = argparse.ArgumentParser(prog="argus", description="Autonomous correlation recon engine.")
    sub = p.add_subparsers(dest="cmd")

    pv = sub.add_parser("pivot", help="Autonomous multi-source correlation from one seed")
    pv.add_argument("seed", help="domain / ip / username / phone / email")
    pv.add_argument("--depth", type=int, default=2, help="max pivot depth (default 2)")
    pv.add_argument("--max", type=int, default=40, dest="max_entities", help="max entities (default 40)")
    pv.add_argument("--deep", type=int, default=0, help="re-pivot into N discovered subdomains (default 0)")
    pv.add_argument("--probe", action="store_true",
                    help="ACTIVE: connect to discovered hosts to establish evidence (off by default)")
    pv.add_argument("--probe-paths", action="store_true",
                    help="ACTIVE, louder: also request administrative + sensitive-file paths (~9 requests/host). Implies --probe")
    pv.add_argument("--scan", action="store_true",
                    help="ACTIVE, loudest: TCP-connect scan discovered hosts for open ports + service versions, then match a CVE catalog")
    pv.add_argument("--ports", default=None,
                    help="port spec for --scan, e.g. '1-1024' or '22,80,443' (default: common service ports)")
    pv.add_argument("--cve", action="store_true",
                    help="look up observed service versions against NVD live and attach the real CVEs + reference write-ups (needs --probe or --scan to have observed a version; set NVD_API_KEY to lift rate limits)")
    pv.add_argument("--policy", default=None, metavar="FILE",
                    help="compile a pasted bug-bounty program page into the engagement policy: scope + rate + "
                         "non-reportable exclusions + objectives (supersedes --scope/--rate)")
    pv.add_argument("--scope", default=None, metavar="FILE",
                    help="engagement-scope file (in/out-of-scope allowlist); no active probe touches a host outside it")
    pv.add_argument("--rate", type=float, default=None, metavar="N",
                    help="politeness: cap outbound HTTP probe requests to N per second (default: unlimited)")
    pv.add_argument("--max-requests", type=int, default=None, dest="max_requests", metavar="N",
                    help="politeness: hard cap on total outbound HTTP probe requests for the run")
    pv.add_argument("--report", default=None, metavar="PATH",
                    help="also write a bug-bounty-ready Markdown report to PATH")
    pv.add_argument("--msf", default=None, metavar="PATH",
                    help="also write a Metasploit resource script (.rc) of modules matching what was observed; "
                         "every module runs its safe `check`, the exploit line is left commented for you to fire manually")
    pv.add_argument("--no-memory", action="store_true", help="don't save this run or compare against past ones")
    pv.add_argument("--json", action="store_true")

    rn = sub.add_parser("run", help="Run one module against a target")
    rn.add_argument("module", choices=sorted(MODULES))
    rn.add_argument("target")
    rn.add_argument("--json", action="store_true")

    al = sub.add_parser("all", help="Run every module that fits the target")
    al.add_argument("target")
    al.add_argument("--json", action="store_true")

    fb = sub.add_parser("feedback", help="Record a researcher verdict on a past finding (append-only; nudges future ranking)")
    fb.add_argument("rule", help="rule id the finding came from, e.g. exposed_secret")
    fb.add_argument("target", help="the host/entity the finding was about")
    fb.add_argument("verdict", help=f"one of {', '.join(feedback.VERDICTS)} (or tp/fp/dup)")
    fb.add_argument("--program", default="", help="engagement key the verdict belongs to (use the pivot seed for now)")
    fb.add_argument("--note", default="", help="free-text note for the report trail")

    po = sub.add_parser("policy", help="Compile a pasted bug-bounty program page and print the engagement contract")
    # `inspect` is the only verb today; optional so `argus policy FILE` also works.
    po.add_argument("verb", nargs="?", choices=["inspect"], default="inspect",
                    help="inspect: print the compiled contract (default)")
    po.add_argument("file", help="text file containing the pasted program page ('-' = read stdin)")
    po.add_argument("--all", action="store_true", help="print every entry instead of the first 12 per list")
    po.add_argument("--json", action="store_true", help="emit the compiled contract as JSON (structured, for the web UI / piping)")

    pg = sub.add_parser("program", help="Compile a program page, then pivot every concrete in-scope host in tier order under one shared request budget")
    pg.add_argument("file", help="text file containing the pasted program page")
    pg.add_argument("--depth", type=int, default=2, help="max pivot depth per host (default 2)")
    pg.add_argument("--max", type=int, default=40, dest="max_entities", help="max entities per host (default 40)")
    pg.add_argument("--deep", type=int, default=0, help="re-pivot into N discovered subdomains per host (default 0)")
    pg.add_argument("--probe", action="store_true", help="ACTIVE: execute the queue and probe discovered hosts (off = dry-run queue only)")
    pg.add_argument("--probe-paths", action="store_true", help="ACTIVE, louder: also request admin + sensitive-file paths. Implies --probe")
    pg.add_argument("--scan", action="store_true", help="ACTIVE, loudest: TCP-connect port scan + CVE match")
    pg.add_argument("--ports", default=None, help="port spec for --scan, e.g. '1-1024' or '22,80,443'")
    pg.add_argument("--cve", action="store_true", help="live NVD lookup over observed versions")
    pg.add_argument("--rate", type=float, default=None, metavar="N", help="override the program's probe rate (req/sec)")
    pg.add_argument("--max-requests", type=int, default=None, dest="max_requests", metavar="N",
                    help="ONE shared hard cap on total outbound requests for the WHOLE run (not per host)")
    pg.add_argument("--report", default=None, metavar="PATH", help="write a combined Markdown report (all hosts) to PATH")
    pg.add_argument("--no-memory", action="store_true", help="don't save these runs to investigation memory")
    pg.add_argument("--json", action="store_true")

    sub.add_parser("modules", help="List available modules")
    sub.add_parser("coverage", help="Which engine predicates have an evidence provider (the roadmap)")

    # The authorized differential-testing pipeline: campaign → identity → differential →
    # finding → reproduce → report. Every active request is gated by EngagementPolicy.
    cp = sub.add_parser("campaign", help="Run the authorized differential-testing pipeline")
    cps = cp.add_subparsers(dest="verb")
    cnew = cps.add_parser("new", help="Create a campaign from a pasted program page ('-' = stdin)")
    cnew.add_argument("file"); cnew.add_argument("--name", default="")
    cid = cps.add_parser("identity", help="Register an authorized test identity")
    cid.add_argument("campaign"); cid.add_argument("name"); cid.add_argument("--role", default="")
    cid.add_argument("--owned", action="store_true",
                     help="researcher-owned authorized test account (required for auto cross-account)")
    cid.add_argument("--cred", default="", metavar="ENV_VAR",
                     help="ENV VAR NAME holding the secret — never the secret itself")
    cd = cps.add_parser("diff", help="Run one gated differential (baseline vs ONE controlled mutation)")
    cd.add_argument("campaign"); cd.add_argument("host")
    cd.add_argument("--baseline", required=True, metavar="IDENTITY")
    cd.add_argument("--mutation", required=True, metavar="IDENTITY")
    cd.add_argument("--path", default="/"); cd.add_argument("--method", default="GET")
    cd.add_argument("--resource", default="")
    cd.add_argument("--owner", default="", metavar="IDENTITY",
                    help="identity that OWNS the targeted object (defaults to baseline)")
    cd.add_argument("--same", action="store_true", help="same-account differential (default: cross-account)")
    cd.add_argument("--trials", type=int, default=0,
                    help="if suspicious, reproduce N extra times and advance the finding")
    crp = cps.add_parser("report", help="Render a finding's report as markdown")
    crp.add_argument("campaign"); crp.add_argument("finding")
    cls = cps.add_parser("list", help="List campaigns, or one campaign's findings")
    cls.add_argument("campaign", nargs="?")
    csh = cps.add_parser("show", help="Print a read-only knowledge projection (CLI parity with the web GET routes)")
    csh.add_argument("campaign")
    csh.add_argument("view", choices=["matrix", "resources", "coverage", "priority",
                                      "intel", "proposals", "clusters", "triage", "endpoints"])
    csh.add_argument("--json", action="store_true", help="exact server payload (default: compact summary)")
    cvd = cps.add_parser("validate", help="Run the earned lifecycle transitions a finding's evidence supports")
    cvd.add_argument("campaign"); cvd.add_argument("finding")

    args = p.parse_args(argv)

    if args.cmd == "campaign":
        return _cmd_campaign(args)

    if args.cmd == "modules":
        for name, m in sorted(MODULES.items()):
            print(f"  {name:<12} [{m.kind:<9}] {m.help}")
        return 0

    if args.cmd == "policy":
        try:
            text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text()
        except OSError as e:
            print(f"error: cannot read policy file {args.file!r}: {e}", file=sys.stderr)
            return 2
        pol = policy.compile(text)
        if args.json:
            print(json.dumps(pol.to_dict()))
        else:
            print(pol.summary(limit=0 if args.all else 12))
        return 0

    if args.cmd == "program":
        try:
            pol = policy.compile(Path(args.file).read_text())
        except OSError as e:
            print(f"error: cannot read program file {args.file!r}: {e}", file=sys.stderr)
            return 2
        queue, skipped = _concrete_hosts(pol)
        print(f"[argus] program compiled from {args.file!r}: {len(queue)} concrete host(s) queued, "
              f"{skipped} wildcard/range skipped", file=sys.stderr)
        for a in queue:
            print(_queue_line(a), file=sys.stderr)
        if not queue:
            print("[argus] nothing to run — no concrete in-scope host in this program", file=sys.stderr)
            return 0

        active = args.probe or args.probe_paths or args.scan
        if not active:   # dry run: show the queue, touch nothing
            print("[argus] dry run — add --probe / --probe-paths / --scan to execute the queue", file=sys.stderr)
            return 0

        # The program IS one campaign: frozen policy, one durable task table, ONE shared
        # orchestrator so rate + request budget are shared across every host (not reset
        # per host). CLI --rate/--max-requests override the program's own caps.
        from . import campaign as cmod, orchestrator as omod
        camp = cmod.create(Path(args.file).read_text(), name=args.file)
        if args.max_requests is not None:
            camp.policy.max_requests = args.max_requests
        if args.rate is not None:
            camp.policy.rate_per_sec = args.rate
        orch = omod.Orchestrator(camp)
        for h in camp.policy.unfilled_headers():
            print(f"[argus] WARNING: required header still a placeholder — {h}", file=sys.stderr)
        print(f"[argus] campaign {camp.id} — active work is orchestrator-gated", file=sys.stderr)
        try:
            ports = providers.parse_ports(args.ports) if (args.scan and args.ports) else None
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        budget = Budget(max_depth=args.depth, max_entities=args.max_entities,
                        expand_subdomains=args.deep)

        runs, failed = [], []
        for a in queue:
            th = orch._exec_context().throttle
            if th.remaining is not None and th.remaining <= 0:
                print(f"[argus] shared request budget exhausted — stopping before {a.pattern}", file=sys.stderr)
                break
            print(f"\n[argus] ── {a.pattern}  ({('tier' + str(a.tier)) if a.tier else 'tier-'} {a.action}) ──",
                  file=sys.stderr)
            try:
                g, result, _ = run_one(a.pattern, pol, budget, on_step=_progress,
                                       probe=args.probe, probe_paths=args.probe_paths,
                                       scan=args.scan, ports=ports, cve=args.cve,
                                       program=a.pattern, campaign=camp, orch=orch)
            except Exception as e:   # one bad host must not kill the program run
                print(f"[argus] {a.pattern} failed: {e} — continuing", file=sys.stderr)
                failed.append((a.pattern, str(e)))
                continue
            if not args.no_memory:
                store.save(a.pattern, g)
            runs.append((a.pattern, g, result))

        print(f"\n[argus] program complete: {len(runs)} host(s) probed, {len(failed)} failed", file=sys.stderr)
        if args.report:
            try:
                Path(args.report).write_text(
                    "\n\n---\n\n".join(report_markdown(h, g, r) for h, g, r in runs))
                print(f"[argus] combined report written to {args.report}", file=sys.stderr)
            except OSError as e:
                print(f"error: cannot write report {args.report!r}: {e}", file=sys.stderr)
                return 2
        if args.json:
            print(json.dumps([{"seed": h, "graph": g.to_dict(), "investigation": r.to_dict()}
                              for h, g, r in runs], indent=2))
        else:
            for h, g, r in runs:
                print(f"\n{'━' * 60}\n {h}\n{'━' * 60}")
                print(dossier(g, r))
        return 0

    if args.cmd == "coverage":
        for pred, prov in providers.coverage().items():
            print(f"  {pred:<28} {prov or '— NO PROVIDER'}")
        return 0

    if args.cmd == "pivot":
        # Engagement context for ACTIVE work (orchestrator-gated). --policy is a full
        # program (one campaign); --scope is an allowlist (seed-scoped campaign honouring
        # it); bare Quick Pivot scopes to the seed. Passive discovery needs none of this.
        pol, campaign, scope = None, None, None
        providers.reset_engagement()   # a menu-driven second run inherits no prior globals
        if args.policy:
            try:
                prog_text = Path(args.policy).read_text()
            except OSError as e:
                print(f"error: cannot read policy file {args.policy!r}: {e}", file=sys.stderr)
                return 2
            pol = policy.compile(prog_text)
            from . import campaign as cmod
            campaign = cmod.create(prog_text, name=args.policy)
            print(f"[argus] engagement policy compiled from {args.policy!r} — campaign {campaign.id}",
                  file=sys.stderr)
            for ln in pol.summary().splitlines():
                print(f"        {ln}", file=sys.stderr)
        elif args.scope:
            try:
                scope = scope_mod.load(args.scope)
            except ValueError as e:
                print(f"error: {e}", file=sys.stderr)
                return 2
            print(f"[argus] scope loaded from {args.scope!r} — active probes limited to in-scope hosts", file=sys.stderr)
        try:
            ports = providers.parse_ports(args.ports) if (args.scan and args.ports) else None
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        past = [] if args.no_memory else store.history(args.seed)
        budget = Budget(max_depth=args.depth, max_entities=args.max_entities,
                        expand_subdomains=args.deep)
        g, result, _ = run_one(args.seed, pol, budget, on_step=_progress,
                               probe=args.probe, probe_paths=args.probe_paths,
                               scan=args.scan, ports=ports, cve=args.cve, program=args.seed,
                               campaign=campaign, scope=scope,
                               rate=args.rate, max_requests=args.max_requests)
        if past:  # investigation memory — "I've seen this before"
            print("[argus] seen before —", file=sys.stderr)
            for line in store.memory_block(past, g).splitlines():
                print(f"        {line}", file=sys.stderr)
        if not args.no_memory:
            store.save(args.seed, g)   # memory stores evidence; conclusions are re-derivable
        if args.report:
            try:
                Path(args.report).write_text(report_markdown(args.seed, g, result))
                print(f"[argus] report written to {args.report}", file=sys.stderr)
            except OSError as e:
                print(f"error: cannot write report {args.report!r}: {e}", file=sys.stderr)
                return 2
        if args.msf:
            from . import msf as msf_mod
            suggestions = msf_mod.suggest(g)
            try:
                Path(args.msf).write_text(msf_mod.resource_script(args.seed, suggestions))
            except OSError as e:
                print(f"error: cannot write msf script {args.msf!r}: {e}", file=sys.stderr)
                return 2
            n = sum(1 for x in suggestions if x.ref)
            print(f"[argus] metasploit resource written to {args.msf} — {n} module(s); "
                  f"every exploit line is commented, fire manually on authorised targets", file=sys.stderr)
        if args.json:
            print(json.dumps({"graph": g.to_dict(), "investigation": result.to_dict()}, indent=2))
        else:
            print(dossier(g, result))
        return 0

    if args.cmd == "run":
        try:
            _print_findings(run_module(args.module, args.target), args.json)
        except (KeyError, ValueError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        return 0

    if args.cmd == "all":
        _print_findings(run_all(args.target), args.json)
        return 0

    if args.cmd == "feedback":
        try:
            p_out = feedback.record(args.rule, args.target, args.verdict,
                                    program=args.program, note=args.note)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        prog = f" [{args.program}]" if args.program else ""
        print(f"[argus] recorded {args.verdict} on {args.rule} @ {args.target}{prog} → {p_out}", file=sys.stderr)
        return 0

    # No subcommand: on a real terminal, open the interactive menu; piped or
    # scripted (no TTY), print help so nothing ever blocks on input().
    if args.cmd is None and sys.stdin.isatty() and sys.stdout.isatty():
        return interactive()
    p.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
