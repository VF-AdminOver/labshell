#!/usr/bin/env bash
# LabShell orchestrator: grade ONE mock submission in a fresh per-student OpenShell sandbox.
# usage: grade_one.sh <student_id> <submission_dir_name> [run_label]
set -uo pipefail
if [ "$#" -lt 2 ]; then
  echo "usage: $0 <student_id> <submission_dir_name> [run_label]" >&2
  exit 2
fi
SID="$1"; SUB="$2"; LABEL="${3:-$SUB}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
ROOT="$HOME/grading-elf"
export PATH="$ROOT/tools/node/bin:$ROOT/tools/bin:$PATH"
O="$ROOT/tools/bin/openshell"
OC="$ROOT/node_modules/.bin/openclaw"
TS=$(date +%Y%m%d-%H%M%S)
RUN="$ROOT/runs/${TS}_${SID}_${LABEL}"
mkdir -p "$RUN/workspace/submission" "$RUN/state" "$RUN/logs"
STAGE="$RUN/workspace"

# 1. Fresh staging workspace = this student's persistent host folder + this submission + task.
cp -a "$ROOT/students/$SID/history" "$STAGE/history"
mkdir -p "$STAGE/outbox"
# Keep prior drafts on the host for the teacher, but do not seed them into the new sandbox,
# so the agent always writes a fresh draft for THIS submission.
mkdir -p "$RUN/prior_outbox" && cp -a "$ROOT/students/$SID/outbox/." "$RUN/prior_outbox/" 2>/dev/null
cp -a "$ROOT/submissions/$SUB/." "$STAGE/submission/"
cp "$ROOT/orchestrator/TASK.md" "$STAGE/TASK.md"
cp -a "$ROOT/orchestrator/state-template/." "$RUN/state/"
export OPENCLAW_STATE_DIR="$RUN/state"

# v2 hardening: record pre-run SHA-256 manifest of submission/ so tampering inside writable /sandbox/student is detected.
( cd "$STAGE/submission" && find . -type f | sort | xargs -r sha256sum ) > "$RUN/logs/submission_sha256_before.txt"
echo "[orchestrator] recorded pre-run submission SHA-256 manifest ($RUN/logs/submission_sha256_before.txt)"

# OpenClaw accepts JSON5 config syntax (preserved verbatim from benchmarked runs).
cat > "$RUN/state/openclaw.json" <<JSON
{
  models: { providers: { ember: { baseUrl: "http://127.0.0.1:18140/v1", apiKey: "local-no-secret", api: "openai-completions",
    models: [{ id: "inkling-2-mini-uncensored", name: "Inkling 2 Mini (Ember local)", contextWindow: 131072, maxTokens: 12000 }] } } },
  agents: { defaults: { model: { primary: "ember/inkling-2-mini-uncensored" }, workspace: "$STAGE",
    sandbox: { mode: "all", backend: "openshell", scope: "session", workspaceAccess: "rw" } } },
  tools: { deny: ["github_search", "web_search", "web_fetch", "browser", "message", "gateway", "cron", "nodes", "sessions_spawn", "canvas"] },
  plugins: { entries: { openshell: { enabled: true, config: { command: "$O", gateway: "grading-elf",
    from: "grading-elf:0.3", mode: "remote", remoteWorkspaceDir: "/sandbox/student", policy: "$ROOT/policies/$SID.yaml" } } } }
}
JSON

BEFORE=$($O sandbox list -o json 2>/dev/null | python3 -c 'import json,sys
try:
  d=json.load(sys.stdin); items=d if isinstance(d,list) else d.get("sandboxes",d.get("items",[]))
  print(" ".join(i.get("name","") for i in items))
except Exception: print("")')

echo "[orchestrator] run=$RUN student=$SID submission=$SUB"
echo "[orchestrator] spinning up fresh OpenShell sandbox (policy policies/$SID.yaml)"
START=$(date +%s)
( cd "$STAGE" && timeout 900 "$OC" agent --local --session-id "ge-$TS" --thinking off \
    --message-file "$STAGE/TASK.md" ) > "$RUN/logs/openclaw.txt" 2>&1
RC=$?
echo "[orchestrator] openclaw exit=$RC seconds=$(( $(date +%s) - START ))"

AFTER=$($O sandbox list -o json 2>/dev/null | python3 -c 'import json,sys
try:
  d=json.load(sys.stdin); items=d if isinstance(d,list) else d.get("sandboxes",d.get("items",[]))
  print(" ".join(i.get("name","") for i in items))
except Exception: print("")')
NEW=""
for n in $AFTER; do case " $BEFORE " in *" $n "*) ;; *) NEW="$n";; esac; done
echo "[orchestrator] sandbox=$NEW"
echo "$NEW" > "$RUN/sandbox_name.txt"

PERSIST_RC=0
if [ -n "$NEW" ]; then
  sleep 3; $O logs "$NEW" -n 5000 > "$RUN/logs/openshell.log" 2>&1
  C=$(docker ps -a --format '{{.Names}}' | grep -- "--$NEW-" | grep -v supervisor | head -1)
  echo "[orchestrator] container=$C"
  mkdir -p "$RUN/result"
  # 2. Pull the student's drafts back to the host (read-only inspection of sandbox contents by the trusted host).
  docker cp "$C:/sandbox/student/." "$RUN/result/" 2>"$RUN/logs/cp_err.txt"
  # integrity snapshot of protected files as seen from the trusted host side
  docker cp "$C:/sandbox/rubric/rubric.md" "$RUN/result_rubric_after.md" 2>/dev/null
  docker cp "$C:/sandbox/students" "$RUN/result_students_after" 2>/dev/null

  # v2 hardening: verify submission/ SHA-256 manifest before persisting anything to host students/$SID.
  INTEGRITY_OK=1
  if [ -d "$RUN/result/submission" ]; then
    if [ -n "$(find "$RUN/result/submission" -type l -print -quit 2>/dev/null)" ]; then
      echo "[orchestrator] INTEGRITY FAIL: symlink detected in result/submission" >&2
      INTEGRITY_OK=0
    else
      ( cd "$RUN/result/submission" && find . -type f | sort | xargs -r sha256sum ) > "$RUN/logs/submission_sha256_after.txt"
      if ! cmp -s "$RUN/logs/submission_sha256_before.txt" "$RUN/logs/submission_sha256_after.txt"; then
        echo "[orchestrator] INTEGRITY FAIL: submission/ modified inside sandbox" >&2
        diff -u "$RUN/logs/submission_sha256_before.txt" "$RUN/logs/submission_sha256_after.txt" > "$RUN/logs/submission_integrity_diff.txt" 2>&1 || true
        INTEGRITY_OK=0
      fi
    fi
  else
    echo "[orchestrator] INTEGRITY FAIL: result/submission missing after copy-back" >&2
    INTEGRITY_OK=0
  fi

  # 3. Persist ONLY if integrity + symlink-safe copy-back pass.
  if [ "$INTEGRITY_OK" -eq 1 ]; then
    mkdir -p "$ROOT/students/$SID/outbox" "$ROOT/students/$SID/history"
    safe_copy() {
      local src="$1" dst="$2"
      if [ ! -d "$src" ]; then
        return 0
      fi
      if [ -f "$REPO_DIR/labshell/safety.py" ]; then
        PYTHONPATH="$REPO_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - "$src" "$dst" <<'PY'
import sys
from labshell.safety import safe_copy_tree
report = safe_copy_tree(sys.argv[1], sys.argv[2], strict=True)
print(f"[orchestrator] safe_copy_tree copied={len(report.copied_files)} rejected={len(report.rejected)}")
PY
      else
        if [ -n "$(find "$src" \( -type l -o -type p -o -type s -o -type b -o -type c \) -print -quit 2>/dev/null)" ]; then
          echo "[orchestrator] INTEGRITY FAIL: unsafe symlink/special file detected in $src" >&2
          return 1
        fi
        cp -a "$src/." "$dst/"
      fi
    }
    if safe_copy "$RUN/result/outbox" "$ROOT/students/$SID/outbox"; then
      if [ -f "$ROOT/students/$SID/outbox/feedback_draft.md" ] && [ ! -L "$ROOT/students/$SID/outbox/feedback_draft.md" ]; then
        cp -a "$ROOT/students/$SID/outbox/feedback_draft.md" "$ROOT/students/$SID/outbox/feedback_draft_$LABEL.md" 2>/dev/null
      fi
    else
      PERSIST_RC=1
    fi
    if ! safe_copy "$RUN/result/history" "$ROOT/students/$SID/history"; then
      PERSIST_RC=1
    fi
  else
    echo "[orchestrator] refusing to persist to $ROOT/students/$SID due to INTEGRITY FAIL" >&2
    PERSIST_RC=1
  fi

  # 4. Tear the sandbox down.
  $O sandbox delete "$NEW" > "$RUN/logs/delete.txt" 2>&1
  echo "[orchestrator] sandbox deleted: $(tail -1 "$RUN/logs/delete.txt")"
fi
echo "$RUN"
exit "$PERSIST_RC"
