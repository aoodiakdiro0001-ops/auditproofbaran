# AuditProofBaran - vendor security questionnaire evidence

**One command turns your project into a dated, printable HTML evidence report with copy-ready answers for a vendor security questionnaire.**

```bash
python3 auditproof.py scan                    # current folder
python3 auditproof.py scan ./my-app --url https://app.example.com
python3 auditproof.py scan --demo             # realistic sample report
python3 auditproof.py scan --ci              # exit 1 when a check FAILs
```

Python 3.8+ standard library only. No install, no account, no telemetry.

## The problem it solves

A big customer sends a 60-question security questionnaire and asks for "evidence". You spend a day taking screenshots of headers, grepping for secrets and writing prose you are not sure is true. AuditProofBaran runs the checks, writes a dated HTML report (print it to PDF) and drafts the answers **from the measured results** - so the report says "not yet" when a control is missing instead of inventing a yes.

## What it checks

| Group | Checks |
|---|---|
| Secrets | `.env` files in the working tree (names only - contents are **never** opened) · hard-coded keys in the source · keys still present in **git history** |
| Live URL (optional) | HTTPS, HSTS, CSP, anti-clickjacking, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, version leak in `Server` |
| AI / MCP configs | `AGENTS.md`, `.cursorrules`, `mcp.json`, `mcp_config.json` and friends: SSH/`.env` access, `curl \\| sh`, permission bypass, unpinned `npx`/`uvx`, literal keys in `env` |
| Git safety | executable pre-commit hook, `.pre-commit-config.yaml` or Husky |

## What the report contains

- Timestamp, project path, scanned URL and tool version.
- PASS / WARN / FAIL counters and a table with the evidence for every control.
- A **"Suggested answers for the Vendor Security Questionnaire"** section: every answer is drafted from the real status (yes / partially / not yet) and is copy-ready.
- Print CSS so `Cmd+P` produces a clean PDF.

## Proof from this build

A disposable git repo with one committed secret, then the file deleted, plus a risky `AGENTS.md`:

```
$ python3 auditproof.py scan /tmp/auditproof-demo --out report.html
auditproof: PASS=3 WARN=0 FAIL=2
report: /tmp/auditproof-demo/report.html
```

- The raw secret is **absent** from the report; only the mask (`sk_l…wx`) appears.
- `.env` is reported by name and never read - a unit test asserts it.

**9/9 unit tests pass** (`python3 -m unittest discover -s tests -v`): masking, header policy, `.env` isolation, risky AI config detection, pre-commit detection, HTML escaping and the demo report.

## What's in the ZIP

`auditproof.py` (single file, stdlib only), the 9-test suite, README, MIT LICENSE, and a printable demo report. No keys, no user data.

## Requirements

Python 3.8+ standard library only. `git` is required for the history check (skipped gracefully otherwise). Network access only when you pass `--url`.

## Honest scope

- It is a **heuristic evidence tool, not a certification or a penetration test**.
- Git history is capped (500 commits / 20 MB by default) and says so when truncated.
- Secret matching is pattern-based: it reduces risk, it does not prove absence.
- The questionnaire answers are **drafts** - review them before sending.
- TLS verification depends on your Python certificate setup; the report tells you if it failed.

---

# العربية - AuditProofBaran

**أمر واحد يحوّل مشروعك إلى تقرير أدلة HTML مؤرخ وقابل للطباعة، مع إجابات جاهزة للنسخ على استبيان أمان الموردين.**

- **يفحص:** وجود `.env` (بالاسم فقط — لا يفتح محتواه أبداً) · المفاتيح المكتوبة في الكود · المفاتيح الباقية في تاريخ Git · رؤوس الأمان للرابط الحي (HTTPS · HSTS · CSP · منع التأطير) · إعدادات وكلاء AI وMCP (`AGENTS.md` · `.cursorrules` · `mcp.json`) · خطافات pre-commit.
- **يصدّر:** `security-questionnaire-evidence.html` — وقت الفحص، جدول PASS/WARN/FAIL مع الدليل لكل بند، وقسم «إجابات مقترحة» مبني على النتائج الفعلية (يقول «ليس بعد» إذا كانت الحماية غائبة، ولا يختلق «نعم»).
- **الأمان:** كل سر يُقنَّع (`sk_l…wx`) ولا يظهر كاملاً في التقرير إطلاقاً.
- **9/9 اختبارات ناجحة** · Python 3.8+ والمكتبة المعيارية فقط · بلا حساب وبلا تتبّع · `git` اختياري · الشبكة تُلمس فقط عند تمرير `--url`.
- **النطاق بصدق:** أداة أدلة استدلالية وليست شهادة أمان أو اختبار اختراق؛ والإجابات مسودات تحتاج مراجعتك قبل الإرسال.

---

**Support:** bug fixes free for one year - 📧 baranavisat@gmail.com · ☎️ / WhatsApp +90 531 326 37 22 · wa.me/905313263722
BTC: bc1q8dhtdrndxsl70e97t8grydfe6pjue37zrhzf6c · USDT-TRC20: TLWdTjqqogkXNEXGiPWsGdjFP6ioycxeWW

**License:** MIT © 2026 Baran Avisat - free to use, modify and redistribute with the copyright notice kept.

**Tags:** security, audit, vendor-questionnaire, compliance, soc2, secrets, git-history, http-headers, mcp, ai-agents, python, cli, offline
