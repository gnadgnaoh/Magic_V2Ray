#!/usr/bin/env python3
"""Autonomous AI fixer for gnadgnaoh/Magic_V2Ray upstream syncs (Hybrid Safe mode).

Uses hunk-by-hunk resolution per file so even 10,000-line files (main.js, helper.js)
resolve in a few seconds without HTTP timeouts or accidental truncation.

Secrets (OpenAI-compatible chat/completions):
  AI_API_KEY, AI_API_URL, AI_MODEL (comma-separated fallback models supported).

Safety rule:
  Writes `.git/ai-mode` = "pr" if ANY sensitive root-network file is conflicted or edited
  (tproxy.c, routing.c, bpf.c, iface.c, xray.c, ipt.c, netlink.c), otherwise "direct".

Exit codes:
  0 = conflicts resolved & JS/i18n/xray-smoke verification passed
  1 = AI ran but could not fix
  2 = AI secrets are not configured (caller falls back to opening an Issue)
"""

import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path.cwd().resolve()
MAX_ROUNDS = int(os.environ.get("AI_MAX_ROUNDS", "3"))
TIMEOUT = int(os.environ.get("AI_HTTP_TIMEOUT", "180"))
EFFORT = os.environ.get("AI_REASONING_EFFORT", "medium").strip()

SENSITIVE_FILES = {
    "native/jni/service/tproxy.c",
    "native/jni/service/routing.c",
    "native/jni/service/bpf.c",
    "native/jni/service/iface.c",
    "native/jni/service/xray.c",
    "native/jni/service/ipt.c",
    "native/jni/service/netlink.c",
}

HUNK_RE = re.compile(
    r"^<{7}[^\n]*\n(.*?)^={7}\n(.*?)^>{7}[^\n]*\n?",
    flags=re.MULTILINE | re.DOTALL,
)

SYSTEM_HUNK = """You are a senior engineer maintaining the personal fork gnadgnaoh/Magic_V2Ray (branch personal).
Customizations to PRESERVE:
- Split lazy-loaded i18n: English ONLY in app/src/main/assets/webroot/i18n.js; other languages live in app/src/main/assets/webroot/i18n/{zh,zh-tw,vi,ru}.js. For i18n.js conflicts, always keep HEAD's split structure and only merge new English keys.
- Flat Xray-core outbound settings schema (no legacy settings.vnext or settings.servers).
- Custom TPROXY engine (native/jni/service/tproxy.c, rootEngine === "tproxy").
- MV_XRAY_UID=9999 and MV_XRAY_BPF_GID=999909999.
- Kernel sysctl tuning (BBR+fq, PLPMTUD, ECN, QUIC buffers), RFC 5482 tcpUserTimeout, RFC 8767 serveStale, screen-off zero-wakeup OomGuard/TrafficMeter.

For EACH numbered conflict hunk below, produce the exact merged replacement text (without any conflict markers).
Return ONLY valid JSON:
{"summary": "short summary", "cannot_fix": false, "resolutions": [{"index": 0, "replacement": "..."}]}"""

SYSTEM_FIX = """You are a senior engineer maintaining gnadgnaoh/Magic_V2Ray (branch personal).
Fix the reported verification error cleanly. Keep all personal customizations (flat Xray-core settings, TPROXY, split i18n, MV_XRAY_UID=9999).
Return ONLY valid JSON:
{"summary": "short summary", "cannot_fix": false, "edits": [{"path": "relative/path", "content": "full updated file content"}]}
Never edit files inside .github/. If unsafe, set cannot_fix=true."""


def run(cmd):
    return subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True)


def conflict_files():
    r = run(["git", "diff", "--name-only", "--diff-filter=U"])
    return [line.strip() for line in r.stdout.splitlines() if line.strip()]


def verify(xray_bin):
    cm = run(["git", "grep", "-n", "-E", r"^(<<<<<<<|=======|>>>>>>>)", "--", "app/", "native/", "docs/"])
    if cm.returncode == 0 and cm.stdout.strip():
        return False, "Leftover conflict markers:\n" + cm.stdout[:6000]
    js_files = []
    for pat in ("app/src/main/assets/webroot/*.js", "app/src/main/assets/webroot/i18n/*.js"):
        js_files.extend(str(p.relative_to(ROOT)) for p in sorted(ROOT.glob(pat)))
    for jf in js_files:
        r = run(["node", "--check", jf])
        if r.returncode != 0:
            return False, f"node --check {jf} failed:\n" + (r.stdout + "\n" + r.stderr)[-4000:]
    ci18n = run(["node", ".github/scripts/check-i18n.js"])
    if ci18n.returncode != 0:
        return False, "check-i18n.js failed:\n" + (ci18n.stdout + "\n" + ci18n.stderr)[-4000:]
    if xray_bin and Path(xray_bin).is_file():
        sm = run(["node", ".github/scripts/test-helper-xray.js", xray_bin])
        if sm.returncode != 0:
            return False, "test-helper-xray.js failed:\n" + (sm.stdout + "\n" + sm.stderr)[-6000:]
    return True, "ok"


def call_ai(system_prompt, user_prompt, url, key, models):
    dropped = set()
    last_err = None
    for model in models:
        for attempt in range(4):
            payload = {
                "model": model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "response_format": {"type": "json_object"},
            }
            if EFFORT and "reasoning_effort" not in dropped:
                payload["reasoning_effort"] = EFFORT
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                method="POST",
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
            )
            try:
                with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                    data = json.load(resp)
                return json.loads(data["choices"][0]["message"]["content"])
            except urllib.error.HTTPError as e:
                body = e.read().decode("utf-8", errors="replace")[:300]
                last_err = f"{model}: HTTP {e.code} {body}"
                if e.code == 400 and "reasoning_effort" not in dropped:
                    dropped.add("reasoning_effort")
                    continue
                if e.code in (429, 500, 502, 503, 504) and attempt < 3:
                    wait = 5 * (2 ** attempt)
                    print(f"  transient HTTP {e.code}, retrying in {wait}s...")
                    time.sleep(wait)
                    continue
                break
            except Exception as e:
                last_err = f"{model}: {e}"
                if attempt < 2:
                    time.sleep(5 * (2 ** attempt))
                    continue
                break
    raise RuntimeError(last_err or "all AI models failed")


def safe_write(rel_path, content):
    rel = rel_path.replace("\\", "/").lstrip("/")
    if rel.startswith(".github/") or ".." in rel.split("/"):
        return False
    target = (ROOT / rel).resolve()
    if not str(target).startswith(str(ROOT) + os.sep):
        return False
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "w", encoding="utf-8", newline="\n") as f:
        f.write(content.replace("\r\n", "\n"))
    return True


def resolve_file_hunks(rel_path, url, key, models):
    # Special fast-path: keep HEAD's split i18n.js cleanly without giant diff
    if rel_path == "app/src/main/assets/webroot/i18n.js":
        run(["git", "checkout", "--ours", "--", rel_path])
        run(["git", "add", rel_path])
        return "Kept split English-only i18n.js structure"

    fp = ROOT / rel_path
    if not fp.is_file():
        return None
    text = fp.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    matches = list(HUNK_RE.finditer(text))
    if not matches:
        run(["git", "add", rel_path])
        return "No conflict markers found"

    lines_total = text.splitlines(keepends=True)
    hunks_payload = []
    for i, m in enumerate(matches):
        before = text[:m.start()].splitlines()[-15:]
        after = text[m.end():].splitlines()[:15]
        hunks_payload.append(
            f"### Hunk {i}\n"
            f"Context before:\n```\n" + "\n".join(before) + "\n```\n"
            f"HEAD (ours):\n```\n{m.group(1)}```\n"
            f"UPSTREAM (theirs):\n```\n{m.group(2)}```\n"
            f"Context after:\n```\n" + "\n".join(after) + "\n```\n"
        )

    # Batch hunks in groups of at most 5 so each request stays tiny and fast
    repl_map = {}
    summary_parts = []
    for start in range(0, len(hunks_payload), 5):
        chunk = hunks_payload[start:start + 5]
        prompt = f"File: `{rel_path}` ({len(lines_total)} lines total)\n\n" + "\n".join(chunk)
        res = call_ai(SYSTEM_HUNK, prompt, url, key, models)
        if res.get("cannot_fix"):
            raise RuntimeError(f"AI cannot_fix on {rel_path}: {res.get('summary', '')}")
        if res.get("summary"):
            summary_parts.append(res["summary"])
        for item in res.get("resolutions") or []:
            idx = item.get("index")
            rep = item.get("replacement")
            if isinstance(idx, int) and isinstance(rep, str):
                repl_map[idx] = rep

    parts = []
    cursor = 0
    for i, m in enumerate(matches):
        parts.append(text[cursor:m.start()])
        if i not in repl_map:
            raise RuntimeError(f"AI omitted resolution for hunk {i} in {rel_path}")
        rep = repl_map[i].replace("\r\n", "\n")
        if rep and not rep.endswith("\n"):
            rep += "\n"
        parts.append(rep)
        cursor = m.end()
    parts.append(text[cursor:])
    merged = "".join(parts)
    if not safe_write(rel_path, merged):
        raise RuntimeError(f"Refused unsafe write: {rel_path}")
    run(["git", "add", rel_path])
    return "; ".join(summary_parts) or f"Resolved {len(matches)} hunk(s)"


def main():
    xray_bin = sys.argv[1] if len(sys.argv) > 1 else ""
    key = os.environ.get("AI_API_KEY", "").strip()
    url = os.environ.get("AI_API_URL", "").strip()
    model_raw = os.environ.get("AI_MODEL", "").strip()
    if not (key and url and model_raw):
        print("AI fixer disabled: AI_API_KEY, AI_API_URL, or AI_MODEL not configured.")
        return 2
    models = [m.strip() for m in model_raw.split(",") if m.strip()]

    touched = set()
    summaries = []

    # Phase 1: resolve every conflicted file hunk-by-hunk
    conflicts = conflict_files()
    for rel in conflicts:
        touched.add(rel)
        print(f"AI resolving hunks in {rel}...")
        try:
            s = resolve_file_hunks(rel, url, key, models)
            print(f"  -> {s}")
            summaries.append(f"- `{rel}`: {s}")
        except Exception as e:
            print(f"AI hunk resolution failed for {rel}: {e}")
            return 1

    # Phase 2: verify and heal any remaining syntax / i18n / xray -test errors
    for rnd in range(1, MAX_ROUNDS + 1):
        ok, err_text = verify(xray_bin)
        if ok and not conflict_files():
            break
        targets = []
        for m in re.finditer(r"(app/src/main/assets/webroot/[A-Za-z0-9_./-]+\.js)", err_text):
            p = m.group(1)
            if p not in targets and (ROOT / p).is_file():
                targets.append(p)
        if not targets and "test-helper-xray.js" in err_text:
            targets.append("app/src/main/assets/webroot/helper.js")
        if not targets:
            print("Verification failed with no editable target:\n" + err_text[:3000])
            return 1

        fp = ROOT / targets[0]
        txt = fp.read_text(encoding="utf-8", errors="replace")
        if len(txt) > 150000:
            print(f"File too large for full-file AI fix: {targets[0]}")
            return 1
        prompt = f"Round {rnd}/{MAX_ROUNDS}.\nError:\n{err_text}\n\n=== FILE: {targets[0]} ===\n{txt}\n"
        print(f"AI error-fix round {rnd}/{MAX_ROUNDS}: {targets[0]}")
        try:
            res = call_ai(SYSTEM_FIX, prompt, url, key, models)
        except Exception as e:
            print(f"AI call failed: {e}")
            return 1
        if res.get("cannot_fix"):
            print("AI reported cannot_fix:", res.get("summary", ""))
            return 1
        edits = res.get("edits") or []
        if not edits:
            print("AI returned no edits:", res.get("summary", ""))
            return 1
        for ed in edits:
            p = ed.get("path", "").replace("\\", "/")
            c = ed.get("content")
            if p and isinstance(c, str) and safe_write(p, c):
                run(["git", "add", p])
                touched.add(p)
        summaries.append(f"- Round {rnd} fix: {res.get('summary', 'updated')}")

    ok, err_text = verify(xray_bin)
    if not ok or conflict_files():
        print("Verification still failing after AI heal:\n" + err_text[:3000])
        return 1

    mode = "pr" if (touched & SENSITIVE_FILES) else "direct"
    (ROOT / ".git" / "ai-mode").write_text(mode + "\n", encoding="utf-8")
    report = (
        f"## AI Heal Summary (mode: `{mode}`)\n\n"
        + ("\n".join(summaries) if summaries else "- Clean merge verified.")
        + "\n\n### Touched files\n"
        + "\n".join(f"- `{p}`" for p in sorted(touched))
        + "\n"
    )
    (ROOT / ".git" / "ai-report.md").write_text(report, encoding="utf-8")
    print(f"AI heal passed (mode={mode}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
