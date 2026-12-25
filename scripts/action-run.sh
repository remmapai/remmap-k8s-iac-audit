#!/usr/bin/env bash
# GitHub Action runner for remmap-k8s-iac-audit.
set -uo pipefail

path="${KIA_PATH:-.}"
kind="${KIA_KIND:-auto}"
fail_on="${KIA_FAIL_ON:-error}"
sarif="${KIA_SARIF:-}"

case "$fail_on" in
  error|warning|info|none) ;;
  *) echo "remmap-k8s-iac-audit action: fail-on must be error, warning, info or none" >&2; exit 1 ;;
esac

case "$kind" in
  auto|k8s|helm|terraform) ;;
  *) echo "remmap-k8s-iac-audit action: kind must be auto, k8s, helm or terraform" >&2; exit 1 ;;
esac

remmap-k8s-iac-audit audit "$path" --kind "$kind" --fail-on "$fail_on" --format text
code=$?

json_report="$(mktemp)"
remmap-k8s-iac-audit audit "$path" --kind "$kind" --format json --output "$json_report" >/dev/null 2>&1 || true

if [ -n "$sarif" ]; then
  remmap-k8s-iac-audit audit "$path" --kind "$kind" --format sarif --output "$sarif" >/dev/null 2>&1 || true
fi

set_out() { if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "$1=$2" >> "$GITHUB_OUTPUT"; fi; }
set_out exit-code "$code"
if [ -n "$sarif" ] && [ -s "$sarif" ]; then set_out sarif-file "$sarif"; else set_out sarif-file ""; fi

if [ -s "$json_report" ]; then
  python - "$json_report" <<'PY'
import json, os, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    data = {"findings": [], "summary": {}}
s = data.get("summary", {})
out = os.environ.get("GITHUB_OUTPUT")
if out:
    with open(out, "a", encoding="utf-8") as fh:
        fh.write(f"findings={s.get('findings', len(data.get('findings', [])))}\n")
        fh.write(f"errors={s.get('error', 0)}\n")
        fh.write(f"warnings={s.get('warning', 0)}\n")
        fh.write(f"infos={s.get('info', 0)}\n")
summary = os.environ.get("GITHUB_STEP_SUMMARY")
if summary:
    with open(summary, "a", encoding="utf-8") as fh:
        fh.write("### remmap-k8s-iac-audit\n\n")
        fh.write(f"{s.get('findings', 0)} finding(s): errors: {s.get('error', 0)}, warnings: {s.get('warning', 0)}, info: {s.get('info', 0)}\n\n")
        for f in data.get("findings", [])[:50]:
            loc = f["path"] + (f":{f['line']}" if f.get("line") else "")
            fh.write(f"- **{f['severity']}** {f['rule_id']} `{loc}`: {f['message']}\n")
PY
fi
rm -f "$json_report"
exit "$code"
