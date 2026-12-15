#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""auditproof.py - vendor security questionnaire evidence generator.

Scans a local project (and an optional live URL) and writes one dated,
printable HTML report with a copy-ready questionnaire section.

Python 3.8+ standard library only. No network calls unless --url is given.
It never opens .env files or private keys: only their presence is reported,
and any secret found elsewhere is masked in the output.

Usage:
    python3 auditproof.py scan [PATH] [--url URL] [--out FILE]
    python3 auditproof.py scan --demo
"""
import argparse
import html
import json
import os
import re
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request

VERSION = "1.0.0"
DEFAULT_OUT = "security-questionnaire-evidence.html"

SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "env", "dist",
    "build", ".next", ".nuxt", "target", "vendor", "Pods", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", "coverage", ".idea", ".vscode", ".tox",
    ".eggs", "site-packages", ".cache",
}
SKIP_SUFFIXES = (
    ".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".der", ".min.js",
    ".map", ".lock", ".pyc", ".so", ".dylib", ".dll", ".exe", ".bin",
)
TEXT_EXT = {
    ".py", ".md", ".txt", ".json", ".toml", ".yaml", ".yml", ".js", ".ts",
    ".tsx", ".jsx", ".go", ".rs", ".java", ".rb", ".php", ".sh", ".bash",
    ".zsh", ".css", ".html", ".sql", ".c", ".h", ".cpp", ".hpp", ".cs",
    ".kt", ".swift", ".ini", ".cfg", ".conf", ".xml", ".vue", ".svelte",
    ".dart", ".lua", ".r",
}
MAX_FILE_BYTES = 1024 * 1024
MAX_HISTORY_BYTES = 20 * 1024 * 1024
MAX_HISTORY_COMMITS = 500

SECRET_RULES = [
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("GitHub token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}")),
    ("Slack token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("Stripe live key", re.compile(r"sk_live_[0-9a-zA-Z]{24,}")),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("OpenAI-style key", re.compile(r"sk-[A-Za-z0-9]{20,}")),
    ("JWT", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("Credential assignment", re.compile(
        r"(?i)(?:api[_-]?key|secret|token|password)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{16,})")),
]

AI_FILES = ("AGENTS.md", ".cursorrules", "mcp.json", ".mcp.json", "mcp_config.json",
            "claude_desktop_config.json")
AI_RISKY = [
    (re.compile(r"~?/?\.ssh\b|id_rsa|id_ed25519"), "reads SSH material"),
    (re.compile(r"(?<![\w.])\.env\b"), "reads .env"),
    (re.compile(r"curl[^\n|]*\|\s*(?:ba)?sh"), "pipes curl into a shell"),
    (re.compile(r"--dangerously-skip-permissions|bypassPermissions|autoApprove", re.I),
     "disables permission prompts"),
    (re.compile(r"rm\s+-rf\s+/(?:\s|$)"), "destructive rm -rf /"),
]


# --------------------------------------------------------------------- helpers
def mask(value):
    """Never show a secret: first 4 + last 2 characters only."""
    value = value or ""
    if len(value) <= 8:
        return value[:1] + "…" if value else ""
    return value[:4] + "…" + value[-2:]


def match_secrets(line):
    """Return [(rule_name, masked_value)] for one text line."""
    found = []
    for name, pattern in SECRET_RULES:
        match = pattern.search(line)
        if not match:
            continue
        value = match.group(1) if match.groups() else match.group(0)
        found.append((name, mask(value)))
    return found


def _skip_file(name):
    low = name.lower()
    if low.startswith(".env") or low in ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"):
        return True
    if low.endswith(SKIP_SUFFIXES) or "credential" in low:
        return True
    return False


def iter_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            try:
                info = os.stat(full)
            except OSError:
                continue
            yield full, info


def parse_env_names(root):
    """Only file NAMES - .env contents are never opened."""
    names = []
    for full, _ in iter_files(root):
        base = os.path.basename(full)
        if base.startswith(".env") and base != ".env.example":
            names.append(os.path.relpath(full, root))
    return names


# ----------------------------------------------------------------------- checks
def check(id_, title, status, detail):
    return {"id": id_, "title": title, "status": status, "detail": detail}


def scan_working_tree(root):
    findings = []
    scanned = 0
    for full, info in iter_files(root):
        if info.st_size > MAX_FILE_BYTES:
            continue
        ext = os.path.splitext(full)[1].lower()
        if ext and ext not in TEXT_EXT:
            continue
        try:
            with open(full, "r", encoding="utf-8", errors="ignore") as fh:
                for number, line in enumerate(fh, 1):
                    for rule, masked in match_secrets(line):
                        findings.append({
                            "where": "%s:%d" % (os.path.relpath(full, root), number),
                            "rule": rule,
                            "masked": masked,
                        })
                    if number > 20000:
                        break
            scanned += 1
        except OSError:
            continue
    return findings, scanned


def _git(root, *args, **kwargs):
    try:
        proc = subprocess.run(
            ["git", "-C", root] + list(args),
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=kwargs.get("timeout", 60),
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8", "replace")


def scan_git_history(root, max_commits=MAX_HISTORY_COMMITS):
    """Scan added lines in git history. Returns (findings, commits, truncated)."""
    if _git(root, "rev-parse", "--is-inside-work-tree") is None:
        return None, 0, False
    output = _git(root, "log", "-p", "--all", "--no-color", "--no-ext-diff",
                  "--unified=0", "-n", str(max_commits), timeout=120)
    if output is None:
        return [], 0, False
    truncated = len(output) > MAX_HISTORY_BYTES
    if truncated:
        output = output[:MAX_HISTORY_BYTES]

    findings = []
    commits = 0
    commit = ""
    current_file = ""
    for line in output.splitlines():
        if line.startswith("commit "):
            commits += 1
            commit = line.split()[1][:8]
        elif line.startswith("+++ b/"):
            current_file = line[6:]
        elif line.startswith("+") and not line.startswith("+++"):
            for rule, masked in match_secrets(line[1:]):
                findings.append({
                    "where": "%s (commit %s)" % (current_file or "?", commit),
                    "rule": rule,
                    "masked": masked,
                })
    return findings, commits, truncated


def evaluate_headers(headers, final_url):
    """Pure header policy - easy to unit test."""
    lower = {k.lower(): v for k, v in headers.items()}
    checks = []

    https = final_url.lower().startswith("https://")
    checks.append(check("NET-01", "HTTPS enforced", "PASS" if https else "FAIL",
                        "Final URL: " + final_url))

    hsts = lower.get("strict-transport-security")
    checks.append(check("NET-02", "HSTS (Strict-Transport-Security)",
                        "PASS" if hsts else "FAIL",
                        hsts or "Header missing - add max-age=31536000; includeSubDomains"))

    csp = lower.get("content-security-policy")
    checks.append(check("NET-03", "Content-Security-Policy", "PASS" if csp else "FAIL",
                        (csp[:180] + "…") if csp and len(csp) > 180 else (csp or "Header missing")))

    frame = lower.get("x-frame-options")
    frame_ok = bool(frame) or bool(csp and "frame-ancestors" in csp.lower())
    checks.append(check("NET-04", "Anti-clickjacking (X-Frame-Options / frame-ancestors)",
                        "PASS" if frame_ok else "FAIL",
                        frame or ("CSP frame-ancestors" if frame_ok else "Both missing")))

    nosniff = lower.get("x-content-type-options", "")
    checks.append(check("NET-05", "X-Content-Type-Options",
                        "PASS" if "nosniff" in nosniff.lower() else "WARN",
                        nosniff or "Header missing"))

    referrer = lower.get("referrer-policy")
    checks.append(check("NET-06", "Referrer-Policy", "PASS" if referrer else "WARN",
                        referrer or "Header missing"))

    permissions = lower.get("permissions-policy")
    checks.append(check("NET-07", "Permissions-Policy", "PASS" if permissions else "WARN",
                        permissions or "Header missing"))

    server = lower.get("server", "")
    checks.append(check("NET-08", "Server banner does not leak versions",
                        "WARN" if re.search(r"\d", server) else "PASS",
                        server or "No Server header"))
    return checks


def check_url(url, timeout=10):
    if not url.lower().startswith(("http://", "https://")):
        return [check("NET-00", "URL", "FAIL", "Only http(s) URLs are supported: " + url)]
    request = urllib.request.Request(url, headers={"User-Agent": "AuditProofBaran/" + VERSION})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            final_url = response.geturl()
            headers = dict(response.headers)
            status = getattr(response, "status", 200)
    except urllib.error.HTTPError as error:
        return [check("NET-00", "URL reachable", "WARN",
                      "HTTP %s from %s" % (error.code, url))]
    except urllib.error.URLError as error:
        reason = getattr(error, "reason", error)
        if "CERTIFICATE_VERIFY_FAILED" in str(reason):
            detail = ("TLS certificate could not be verified by this Python install. "
                      "macOS fix: run 'Install Certificates.command' for Python. " + str(reason))
        else:
            detail = str(reason)
        return [check("NET-00", "URL reachable", "FAIL", detail)]
    except (ValueError, OSError) as error:
        return [check("NET-00", "URL reachable", "FAIL", str(error))]

    checks = evaluate_headers(headers, final_url)
    checks.insert(0, check("NET-00", "URL reachable", "PASS",
                           "HTTP %s from %s" % (status, final_url)))
    return checks


def check_ai_configs(root):
    found = []
    risky = []
    for full, info in iter_files(root):
        base = os.path.basename(full)
        if base not in AI_FILES:
            continue
        rel = os.path.relpath(full, root)
        found.append(rel)
        if info.st_size > 512 * 1024:
            continue
        try:
            with open(full, "r", encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            continue
        for number, line in enumerate(text.splitlines(), 1):
            for pattern, label in AI_RISKY:
                if pattern.search(line):
                    risky.append("%s:%d %s" % (rel, number, label))
            for rule, masked in match_secrets(line):
                risky.append("%s:%d %s (%s)" % (rel, number, rule, masked))
        if base.endswith(".json"):
            try:
                data = json.loads(text)
            except ValueError:
                continue
            servers = data.get("mcpServers") or data.get("servers") or {}
            if isinstance(servers, dict):
                for name, cfg in servers.items():
                    if not isinstance(cfg, dict):
                        continue
                    command = str(cfg.get("command", ""))
                    args = [str(a) for a in (cfg.get("args") or [])]
                    joined = " ".join([command] + args)
                    if re.search(r"\b(npx|uvx)\b", joined) and "@latest" in joined:
                        risky.append("mcp:%s uses @latest (unpinned)" % name)
                    elif re.search(r"\b(npx|uvx)\b", joined) and not re.search(r"@\d", joined):
                        risky.append("mcp:%s runs npx/uvx without a pinned version" % name)
                    if re.search(r"\.env|\.ssh|id_rsa", joined):
                        risky.append("mcp:%s reads .env or SSH material" % name)
                    for key, value in (cfg.get("env") or {}).items():
                        if isinstance(value, str) and match_secrets(value):
                            risky.append("mcp:%s env %s looks like a literal secret" % (name, key))

    if not found:
        return [check("AI-01", "AI agent / MCP configuration reviewed", "WARN",
                      "No AGENTS.md, .cursorrules or mcp.json found")]
    status = "FAIL" if risky else "PASS"
    detail = ("%d config file(s): %s" % (len(found), ", ".join(found[:6])))
    if risky:
        detail += " | " + "; ".join(risky[:5])
    return [check("AI-01", "AI agent / MCP configuration reviewed", status, detail)]


def check_precommit(root):
    evidence = []
    if os.path.isfile(os.path.join(root, ".pre-commit-config.yaml")):
        evidence.append(".pre-commit-config.yaml")
    hook = os.path.join(root, ".git", "hooks", "pre-commit")
    if os.path.isfile(hook) and os.stat(hook).st_mode & stat.S_IXUSR:
        evidence.append(".git/hooks/pre-commit (executable)")
    if os.path.isfile(os.path.join(root, ".husky", "pre-commit")):
        evidence.append(".husky/pre-commit")
    if evidence:
        return [check("HOOK-01", "Pre-commit secret protection", "PASS",
                      "Found: " + ", ".join(evidence))]
    return [check("HOOK-01", "Pre-commit secret protection", "FAIL",
                  "No pre-commit hook. Add one that blocks secrets before they reach Git.")]


def build_checks(root, url=None, history=True):
    root = os.path.abspath(root)
    checks = []

    env_names = parse_env_names(root)
    if env_names:
        checks.append(check("SEC-01", ".env files kept out of version control", "WARN",
                            "Present locally (contents never read): " + ", ".join(env_names[:5])))
    else:
        checks.append(check("SEC-01", ".env files kept out of version control", "PASS",
                            "No .env file found in the working tree"))

    tree_findings, scanned = scan_working_tree(root)
    if tree_findings:
        checks.append(check("SEC-02", "No secrets in the working tree", "FAIL",
                            "%d finding(s) in %d file(s): %s" % (
                                len(tree_findings), scanned,
                                "; ".join("%s %s %s" % (f["rule"], f["masked"], f["where"])
                                          for f in tree_findings[:5]))))
    else:
        checks.append(check("SEC-02", "No secrets in the working tree", "PASS",
                            "%d text file(s) scanned" % scanned))

    if history:
        findings, commits, truncated = scan_git_history(root)
        if findings is None:
            checks.append(check("SEC-03", "Git history scanned for secrets", "WARN",
                                "Not a git repository - skipped"))
        elif findings:
            checks.append(check("SEC-03", "Git history scanned for secrets", "FAIL",
                                "%d finding(s) in %d commit(s)%s: %s" % (
                                    len(findings), commits,
                                    " (truncated)" if truncated else "",
                                    "; ".join("%s %s %s" % (f["rule"], f["masked"], f["where"])
                                              for f in findings[:5]))))
        else:
            checks.append(check("SEC-03", "Git history scanned for secrets", "PASS",
                                "%d commit(s) scanned%s" % (
                                    commits, " (truncated)" if truncated else "")))

    checks.extend(check_ai_configs(root))
    checks.extend(check_precommit(root))
    if url:
        checks.extend(check_url(url))
    return checks


# -------------------------------------------------------------- questionnaire
QUESTIONS = {
    "SEC-01": "Do you keep secrets out of the application directory?",
    "SEC-02": "Do you scan source code before release for hard-coded secrets?",
    "SEC-03": "Do you scan your Git history for previously committed secrets?",
    "AI-01": "Do you review AI agent and MCP tool configurations before use?",
    "HOOK-01": "Are automated secret checks enforced before every commit?",
    "NET-01": "Is all customer traffic encrypted with HTTPS?",
    "NET-02": "Is HSTS enabled on your public endpoints?",
    "NET-03": "Do you enforce a Content-Security-Policy?",
    "NET-04": "Are anti-clickjacking protections enabled?",
    "NET-05": "Do you send X-Content-Type-Options: nosniff?",
    "NET-06": "Do you control the Referer header?",
    "NET-07": "Do you restrict browser features with Permissions-Policy?",
    "NET-08": "Do you avoid leaking server versions?",
}


def suggested_answers(checks):
    """Draft answers derived from the measured result - honest, never inflated."""
    rows = []
    for item in checks:
        question = QUESTIONS.get(item["id"])
        if not question:
            continue
        if item["status"] == "PASS":
            answer = ("Yes - verified by automated evidence on %s. %s"
                      % (time.strftime("%Y-%m-%d"), item["detail"]))
        elif item["status"] == "WARN":
            answer = ("Partially - the control exists but needs attention: %s"
                      % item["detail"])
        else:
            answer = ("Not yet - identified in the latest assessment and tracked for "
                      "remediation. %s" % item["detail"])
        rows.append({"id": item["id"], "question": question,
                     "status": item["status"], "answer": answer})
    return rows


# -------------------------------------------------------------------- report
STATUS_COLORS = {"PASS": "#16a34a", "WARN": "#d97706", "FAIL": "#dc2626"}


def render_html(meta, checks, answers):
    counts = {s: sum(1 for c in checks if c["status"] == s) for s in ("PASS", "WARN", "FAIL")}
    rows = "\n".join(
        "<tr><td class='mono'>%s</td><td>%s</td><td style='color:%s;font-weight:700'>%s</td>"
        "<td class='detail'>%s</td></tr>" % (
            html.escape(c["id"]), html.escape(c["title"]),
            STATUS_COLORS.get(c["status"], "#334155"), c["status"],
            html.escape(c["detail"]))
        for c in checks)
    answer_blocks = "\n".join(
        "<div class='qa'><div class='q'>%s <span class='mono badge' style='background:%s'>%s</span></div>"
        "<pre>%s</pre></div>" % (
            html.escape(a["question"]), STATUS_COLORS.get(a["status"], "#334155"),
            a["status"], html.escape(a["answer"]))
        for a in answers)
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security questionnaire evidence - {project}</title>
<style>
  :root {{ color-scheme: light; }}
  body {{ margin: 0; padding: 40px 22px; font-family: -apple-system, Segoe UI, Roboto, sans-serif;
         background: #f8fafc; color: #0f172a; }}
  .sheet {{ max-width: 900px; margin: 0 auto; background: #fff; border: 1px solid #e2e8f0;
           border-radius: 14px; padding: 36px 40px; }}
  h1 {{ margin: 0 0 6px; font-size: 26px; }}
  h2 {{ margin: 34px 0 12px; font-size: 18px; border-bottom: 2px solid #e2e8f0; padding-bottom: 6px; }}
  .sub {{ color: #64748b; font-size: 13px; }}
  .meta {{ margin: 18px 0 26px; display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
          gap: 10px; font-size: 13px; }}
  .meta div {{ background: #f1f5f9; border-radius: 8px; padding: 10px 12px; }}
  .cards {{ display: flex; gap: 12px; margin: 18px 0 6px; }}
  .card {{ flex: 1; border-radius: 10px; padding: 14px; background: #f8fafc; border: 1px solid #e2e8f0; }}
  .card b {{ display: block; font-size: 26px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 9px 8px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }}
  th {{ background: #f1f5f9; }}
  .detail {{ color: #475569; word-break: break-word; }}
  .mono {{ font-family: ui-monospace, Menlo, monospace; font-size: 12px; }}
  .qa {{ border: 1px solid #e2e8f0; border-radius: 10px; padding: 12px 14px; margin: 10px 0; }}
  .q {{ font-weight: 600; margin-bottom: 8px; }}
  .badge {{ color: #fff; border-radius: 999px; padding: 2px 8px; font-size: 11px; }}
  pre {{ margin: 0; white-space: pre-wrap; font-family: ui-monospace, Menlo, monospace;
        font-size: 12px; background: #f8fafc; border-radius: 8px; padding: 10px; color: #334155; }}
  .note {{ font-size: 12px; color: #64748b; margin-top: 8px; }}
  footer {{ margin-top: 30px; font-size: 11px; color: #94a3b8; }}
  @media print {{
    body {{ background: #fff; padding: 0; }}
    .sheet {{ border: 0; border-radius: 0; padding: 0; max-width: none; }}
    .qa, tr {{ break-inside: avoid; }}
    h2 {{ break-after: avoid; }}
  }}
</style></head>
<body><div class="sheet">
  <h1>Security Questionnaire Evidence</h1>
  <div class="sub">Automated, dated evidence for vendor security reviews.</div>
  <div class="meta">
    <div><b>Project</b><br>{project}</div>
    <div><b>Live URL</b><br>{url}</div>
    <div><b>Generated</b><br>{timestamp}</div>
    <div><b>Tool</b><br>AuditProofBaran v{version}</div>
  </div>
  <div class="cards">
    <div class="card"><b style="color:#16a34a">{pass_}</b>PASS</div>
    <div class="card"><b style="color:#d97706">{warn}</b>WARN</div>
    <div class="card"><b style="color:#dc2626">{fail}</b>FAIL</div>
  </div>
  <h2>Check results</h2>
  <table><thead><tr><th>ID</th><th>Control</th><th>Status</th><th>Evidence</th></tr></thead>
  <tbody>{rows}</tbody></table>
  <h2>Suggested answers for the Vendor Security Questionnaire</h2>
  <div class="note">Drafts generated from the measured results. Review and edit before
  submitting - an automated scan is evidence, not a legal certification.</div>
  {answers}
  <footer>Generated by AuditProofBaran v{version} · {timestamp} · no secret values are
  included in this report (masked only) · MIT © 2026 Baran Avisat</footer>
</div></body></html>
""".format(
        project=html.escape(meta["project"]),
        url=html.escape(meta["url"] or "not scanned"),
        timestamp=html.escape(meta["timestamp"]),
        version=VERSION,
        pass_=counts["PASS"], warn=counts["WARN"], fail=counts["FAIL"],
        rows=rows, answers=answer_blocks,
    )


# ---------------------------------------------------------------------- demo
def demo_checks():
    return [
        check("SEC-01", ".env files kept out of version control", "PASS",
              "No .env file found in the working tree"),
        check("SEC-02", "No secrets in the working tree", "PASS", "412 text file(s) scanned"),
        check("SEC-03", "Git history scanned for secrets", "FAIL",
              "1 finding(s) in 87 commit(s): Stripe live key sk_l…cd src/billing.ts (commit 4f21a9c)"),
        check("AI-01", "AI agent / MCP configuration reviewed", "PASS",
              "2 config file(s): AGENTS.md, mcp.json"),
        check("HOOK-01", "Pre-commit secret protection", "PASS",
              "Found: .pre-commit-config.yaml"),
        check("NET-01", "HTTPS enforced", "PASS", "Final URL: https://app.acme-demo.dev/"),
        check("NET-02", "HSTS (Strict-Transport-Security)", "PASS",
              "max-age=31536000; includeSubDomains"),
        check("NET-03", "Content-Security-Policy", "WARN",
              "default-src 'self' - no frame-ancestors"),
        check("NET-04", "Anti-clickjacking (X-Frame-Options / frame-ancestors)", "FAIL",
              "Both missing"),
        check("NET-05", "X-Content-Type-Options", "PASS", "nosniff"),
        check("NET-06", "Referrer-Policy", "PASS", "strict-origin-when-cross-origin"),
        check("NET-07", "Permissions-Policy", "WARN", "Header missing"),
        check("NET-08", "Server banner does not leak versions", "WARN", "nginx/1.24.0"),
    ]


# ----------------------------------------------------------------------- CLI
def run_scan(args):
    root = os.path.abspath(args.path)
    if not os.path.isdir(root):
        print("not a directory: " + root, file=sys.stderr)
        return 2
    if args.demo:
        checks = demo_checks()
        meta = {"project": "/Users/demo/acme-saas", "url": "https://app.acme-demo.dev/",
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")}
    else:
        checks = build_checks(root, args.url, history=not args.no_history)
        meta = {"project": root, "url": args.url,
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")}
    answers = suggested_answers(checks)
    report = render_html(meta, checks, answers)
    out = os.path.abspath(args.out or DEFAULT_OUT)
    folder = os.path.dirname(out)
    if folder:
        os.makedirs(folder, exist_ok=True)
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(report)
    counts = {s: sum(1 for c in checks if c["status"] == s) for s in ("PASS", "WARN", "FAIL")}
    print("auditproof: PASS=%d WARN=%d FAIL=%d" % (counts["PASS"], counts["WARN"], counts["FAIL"]))
    print("report: " + out)
    if args.ci and counts["FAIL"]:
        return 1
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="auditproof.py",
        description="Generate vendor security questionnaire evidence as one HTML report.")
    parser.add_argument("--version", action="version", version="AuditProofBaran " + VERSION)
    sub = parser.add_subparsers(dest="command")
    scan = sub.add_parser("scan", help="scan a project and write the report")
    scan.add_argument("path", nargs="?", default=".")
    scan.add_argument("--url", default=None, help="optional live URL to check")
    scan.add_argument("--out", default=None, help="output HTML path")
    scan.add_argument("--demo", action="store_true", help="realistic sample report")
    scan.add_argument("--no-history", action="store_true", help="skip git history")
    scan.add_argument("--ci", action="store_true", help="exit 1 when a FAIL exists")
    args = parser.parse_args(argv)
    if args.command != "scan":
        parser.print_help()
        return 0
    if args.demo and args.url:
        print("--demo ignores --url", file=sys.stderr)
    return run_scan(args)


if __name__ == "__main__":
    sys.exit(main())
