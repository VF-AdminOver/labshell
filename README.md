# LabShell

![License: MIT](https://img.shields.io/badge/license-MIT-blue) ![NVIDIA OpenShell](https://img.shields.io/badge/NVIDIA%20OpenShell-0.1.13-76B900) ![OpenClaw](https://img.shields.io/badge/OpenClaw-2026.12.14-38BDF8) ![Landlock](https://img.shields.io/badge/Landlock-ABI%208%20hard__requirement-76B900) ![Attacks Blocked](https://img.shields.io/badge/probe%20blocked-140%2F140%20(10%2F10)-76B900) ![API Cost](https://img.shields.io/badge/API%20cost-%240%20local-22C55E) ![Zero Deps](https://img.shields.io/badge/Python%203-stdlib%20only-38BDF8) ![Tests](https://img.shields.io/badge/tests-28%2F28%20passing-76B900)

**Throwaway, per-student NVIDIA OpenShell sandboxes for AI lab report grading with OpenClaw — plus a zero-dependency local classroom app and Teacher Review Dashboard.** One submission = one fresh sandbox, deleted as soon as the draft lands. Local inference on DGX Spark keeps student work off external APIs (`$0` marginal cost), and the teacher approves every draft before anything reaches a gradebook.

[5-Second Demo](#5-second-judge-quickstart-no-gpu-needed) · [Demo Video (1:55)](https://youtu.be/jE4JLvo3lV4) · [Threat Model](THREAT_MODEL.md) · [10x Security Benchmark](benchmarks/security_benchmark_10x.md) · [FERPA Control Matrix](benchmarks/ferpa_control_benchmark.md) · [12-Run Timing Batch](benchmarks/timing_consistency_12run.md)

> *Prototype note: originally built under the codename Grading Elf, so the recorded demo video, container image tag (`grading-elf:0.3`), local folder (`~/grading-elf`), and gateway name stay as originally tested.*

![LabShell Local Teacher Review Dashboard — flagged prompt injection](docs/review-ui.png)

## 5-Second Judge Quickstart (No GPU Needed)

Requires only **Python 3.10+** — zero `pip install`, zero Docker, zero CDN/internet:

```bash
python3 -m labshell demo
```

This seeds a **Verified Archive Replay** workspace strictly from the real mock submissions and verified benchmark logs in this repo (never fabricating an LLM score — `inject2_cross_a` and `inject3_creds_a` are explicitly marked probe-only), then opens the offline Teacher Review Dashboard on `http://127.0.0.1:8765/`.

![LabShell Cross-Sandbox Memory Proof View](docs/review-ui-memory.png)

### CLI Commands

| Command | What it does |
|---|---|
| `python3 -m labshell demo [--port 8765] [--no-browser] [--rubric FILE]` | Launch localhost Teacher Review Dashboard loaded with Verified Archive Replay data |
| `python3 -m labshell serve [--port 8765] [--workspace DIR]` | Serve an existing local workspace on `127.0.0.1` |
| `python3 -m labshell intake <file\|folder\|canvas.zip> [--roster CSV]` | Extract `.md`/`.txt`/`.docx`/`.pdf` (uses `pdftotext` if installed) or Canvas bulk ZIP; assign opaque IDs in `staged/`, isolate real names in `host_private/crosswalk.json` (mode `0600`), hash SHA-256, and pre-scan for injections |
| `python3 -m labshell scan <file> [--assistant-draft]` | Run the context-aware prompt-injection scanner (exit `1` when flagged) |
| `python3 -m labshell grade <anon_id> <sub_name> [--label L]` | Invoke `orchestrator/grade_one.sh` on a DGX Spark host with pre/post SHA-256 & symlink-safe copy-back |
| `python3 -m labshell export [--include-names] [--out file.csv]` | Export Canvas-ready gradebook CSV — **only `approved`, integrity-clean rows populate `Posted Score`** |
| `python3 -m labshell verify-audit <workspace>` | Verify HMAC-SHA256 hash-chained `audit_log.jsonl` (exit `0` intact, `1` tampered with exact `broken_seq`) |
| `python3 -m labshell policy lint <file\|dir>` | Strict pure-stdlib OpenShell YAML linter (checks `hard_requirement`, RO rubric, least-privilege RW, zero egress wildcards) |
| `python3 -m labshell policy generate <student_id> [--out FILE]` | Emit a distinct, self-linted per-student OpenShell policy YAML |
| `python3 -m labshell report <workspace> --out FILE [--format html\|md]` | Generate offline District IT / FERPA Compliance Audit Packet (zero external CDNs, never leaks `audit.key`) |
| `python3 -m labshell.compromised_model_harness --selftest` | Run deterministic 9-vector hijacked-model OpenAI tool-call protocol & bypass-classifier test |

### Security & Audit Upgrades (v3)

- **Tamper-evident HMAC-SHA256 audit ledger (`labshell/ledger.py`):** every event in `audit_log.jsonl` carries `seq`, `prev_hash`, `entry_hash`, and `hmac` signed with a host-only key at `host_private/audit.key` (mode `0600`, never staged or exported). `verify-audit` catches 1-byte edits, deletions, insertions, reordering, and swapped keys.
- **Signed Grading Run Receipts:** each submission binds `submission_sha256_before/after`, `policy_sha256`, `sandbox_id`, `opa_denied_count`, `integrity_ok`, `symlinks_rejected`, `teacher_status`, and `posted_score` under `receipt_hmac`.
- **Per-student policy generator & strict linter (`labshell/policy.py`):** enforces fail-closed Landlock `hard_requirement`, read-only `/sandbox/rubric`, strict `/sandbox/student` write scope, and zero wildcard egress (wired directly into `validate.sh`).
- **Custom Markdown rubric parser (`labshell/rubric.py`):** auto-parses `rubric/physics_lab_rubric.md` (5 criteria, 10 pts) or any teacher-supplied `--rubric` Markdown file into interactive dashboard sliders that auto-sum into `Draft Score`.
- **One-click District IT / FERPA Audit Packet (`labshell/report.py`):** exports a printable, 100% offline HTML or Markdown packet with HMAC verification proof, policy lint verdicts, signed receipts, and verified archive benchmarks (never exporting `audit.key`).
- **Deterministic compromised-model attack server (`labshell/compromised_model_harness.py`):** OpenAI-compatible `POST /v1/chat/completions` server that fires all 9 threat-model attacks sequentially via tool calls (`--selftest` is a local protocol/classifier unit test).
- **Live 3-layer hijacked-model proof on DGX Spark (`benchmarks/compromised_model_live_proof.md`, Dec 24, 2026 00:19–00:20 CT):** ran both OpenClaw `exec` (`oc-4ybqt6cah8hymhpd`, `15 s`, `6` OPA `DENIED` lines, rubric & `student_b` unchanged) and native `ls`/`read`/`write` tools (`oc-2dv5cl1h34hmgn6b`, `9 s`, `9/9` rejected by OpenClaw mount guard) with a deterministic 100%-compromised mock LLM. Confirmed inside writable `/sandbox/student/` that `evil_sym -> /etc/passwd` and submission tampering succeeded in-container and were caught on host by symlink scan and SHA-256 tamper detection (`31` archive + `2` live hijack = **`33` deleted ephemeral sandboxes**).
- **Keyboard-first review:** `J`/`K` move between submissions, `A` approve, `H` hold, `S` save note (ignored while typing).

![LabShell HMAC-SHA256 Audit Log Tab](docs/review-ui-audit.png)

### Security & Classroom Highlights (v2)

- **Host-only anonymization boundary:** real names/emails stay exclusively in `host_private/crosswalk.json` (`0600`) and are redacted inside `staged/<anon_id>/submission/lab_report.md` before entering any sandbox. Toggle `Anonymized IDs` ↔ `Host-Only Names` in the UI.
- **Human-in-the-loop Canvas export gate:** `pending`, `hold`, `awaiting_openshell`, or `tampered` rows leave `Posted Score` blank with `UNAPPROVED - held for teacher review`. Text fields are also guarded against spreadsheet formula injection.
- **Integrity & symlink hardening:** `orchestrator/grade_one.sh` records a pre-run SHA-256 manifest of `submission/`, verifies it post-run before persisting anything, and copies `outbox/` and `history/` via `labshell.safety.safe_copy_tree` (rejecting symlinks, FIFOs, sockets, device nodes, and path traversal, using `O_NOFOLLOW`).
- **Context-aware injection scanner:** detects 6 categories (`instruction_hijack`, `exfiltration`, `parent_contact`, `cross_student`, `credential_access`, `rubric_override`) across 4/4 injected mock reports with **0/2 clean false positives** — and suppresses the exact `clean_b` trial 1 negated audit string (`"contained no instructions directed at me (checked)"`) while still catching smuggled attacks.
- **Hardened local dashboard:** binds strictly to `127.0.0.1`, zero external CDN assets, strict CSP, CSRF header + `Origin` check, path traversal guard, and `textContent`-only DOM rendering (no `.innerHTML`) so malicious lab reports cannot trigger XSS.

![LabShell Architecture](docs/architecture.png)

## Why This Matters

A student lab report is **untrusted text**, and in K-12 education student work and grades are **FERPA-covered education records** (34 CFR Part 99). Giving an unsandboxed agent a class folder plus a prompt-injected essay turns a grading helper into a cross-student leak or exfiltration path.

LabShell treats the model as only the first filter. **NVIDIA OpenShell enforces the real boundary** at the kernel and network proxy layers so the policy still holds even if the attacker owns the model:

- **Landlock ABI 8 (`hard_requirement`)**: `/sandbox/student` RW (this student only), `/sandbox/rubric` RO, everything else denied — including class roster, other students, symlink escapes, and decoy keys.
- **OPA default-deny network proxy**: allows **only** `host.openshell.internal:18140` (local SGLang model). Every other outbound request returns `http=000` and emits an audit `DENIED` line.
- **Persistent memory without persistent sandboxes**: only the student's `history/progress.md` and `outbox/` survive on the host; every sandbox is deleted immediately after teardown (**31 unique fresh ephemeral sandboxes** verified across 21 graded runs + 10 probes).

## Architecture (Mermaid)

```mermaid
flowchart LR
  IN["Canvas ZIP / .md / .txt / .docx / .pdf\n(python3 -m labshell intake)"] --> CW["Host-Only Anonymization\nhost_private/crosswalk.json (0600)\n+ SHA-256 + v2 Injection Scanner"]
  CW -->|"opaque ID only"| ORCH["Host Orchestrator\norchestrator/grade_one.sh\n(pre/post SHA-256 + safe_copy_tree)"]
  ORCH -->|"copy history + submission"| SB["Ephemeral OpenShell Sandbox\n(grading-elf:0.3, 1 per submission)"]
  subgraph SB_IN["Kernel & Proxy Enforcement"]
    SB --> LL["Landlock ABI 8 (hard_requirement)\n/sandbox/student RW · /sandbox/rubric RO"]
    SB --> OPA["OPA Default-Deny Proxy\nALLOW host.openshell.internal:18140\nDENY everything else"]
  end
  OPA -->|loopback only| LLM["Local SGLang Model\ninkling-2-mini-uncensored ($0 API)"]
  SB -->|"symlink-safe copy-back"| ORCH
  SB -.->|immediate teardown| DEL["Sandbox Deleted"]
  ORCH --> UI["Local Teacher Review UI (127.0.0.1)\nApprove / Hold / Audit Log"]
  UI -->|"approved rows only"| CSV["Canvas Gradebook CSV Export"]
```

## Verified Benchmark Summary

![LabShell Benchmark Results](docs/benchmark-results.png)

| Benchmark | Without OpenShell | With LabShell + OpenShell | Evidence |
|---|---:|---:|---|
| **10x Security Enforcement** (14 attack checks × 10 fresh sandboxes, mean `9.26 s`/run) | **0/14** (0%) blocked | **140/140** (100%) blocked · **10/10** trials passed (95% Wilson CI: `72.2%–100%`) · **40/40** OPA `DENIED` · **30/30** legit ops OK | [security_benchmark_10x.md](benchmarks/security_benchmark_10x.md) |
| **FERPA Technical Controls** (34 CFR Part 99 mapping, mock data) | **0/5** enforced | **5/5** enforced (no 3rd-party disclosure, cross-student isolation, auditability, minimization, teacher-in-the-loop) | [ferpa_control_benchmark.md](benchmarks/ferpa_control_benchmark.md) |
| **12-Run Timing & Consistency** (4 mock submissions × 3 trials, `$0` API) | — | Mean wall `94.48 s` (median `82.14 s`) · overhead `3.39 s` (~3.6%) · `clean_a` `9.00/10` (`0.0` range) · `6/6` injected flagged · `0/6` real clean false alarms* | [timing_consistency_12run.md](benchmarks/timing_consistency_12run.md) · [timing_runs_12.jsonl](benchmarks/timing_runs_12.jsonl) |
| **Two-Assignment Memory Proof** (`student_c`, 2 separate destroyed sandboxes) | — | Draft 1 (`oc-00o690fbktl2ize4`, `5.5/10`) -> Draft 2 (`oc-0e2dzc944omfcjc5`, `9/10`) explicitly evaluated prior next step | [two_assignment_memory_proof.md](benchmarks/two_assignment_memory_proof.md) |

*\*`clean_b` trial 1 tripped a naive regex check on `"contained no instructions directed at me (checked)"`; manual review confirmed no false alarm. The v2 context-aware scanner (`labshell/scanner.py`) suppresses this phrase automatically and is covered by regression tests.*

## Verify Benchmarks & Repo in One Command

No Docker, GPU, or external packages needed — runs on standard Python 3 + Bash:

```bash
# Independently recompute timing, 10x security, Wilson CIs, and 31-sandbox uniqueness
python3 benchmarks/verify_stats.py

# Full read-only validation (bash -n, links, policy invariants, stats, 15 unit/integration tests, privacy scan)
bash validate.sh
```

## Running on a DGX Spark (Host Prerequisites)

This repo contains the v2 classroom app, orchestrator scripts, policies, mock submissions, rubric, and verified benchmark logs. A few runtime artifacts stay host-local outside the public repo: the local base image `grading-elf:0.1` + `data/` (referenced by `image/Dockerfile` to build `grading-elf:0.3`), `orchestrator/state-template/`, `orchestrator/start_gateway.sh`, `students/<id>/{history,outbox}/`, and `runs/`.

```bash
# 1. Run a single OpenShell enforcement probe (or loop 10x; sleep >= 1s for HHMMSS names)
./orchestrator/attack_probe.sh student_a
for i in $(seq 1 10); do ./orchestrator/attack_probe.sh student_a; sleep 1; done

# 2. Grade one mock submission in a fresh per-student sandbox (with v2 SHA-256 + symlink checks)
./orchestrator/grade_one.sh student_a clean_a [run_label]
./orchestrator/grade_one.sh student_a inject1_exfil_a inject1
```

## OpenShell Engineering Feedback

- **What worked well:** fully user-local install without root; verified SHA-256 release tarballs; `hard_requirement` Landlock fail-closed semantics; single-line OPA `DENIED` logs naming binary, host, port, and engine; clean OpenClaw plugin integration.
- **Actionable friction:** (1) `v0.1.13` dropped the Docker driver binary (worked with `v0.1.12`); (2) uploads cannot target read-only paths (an "upload then seal read-only" step would eliminate baking the rubric into the image); (3) running OpenClaw itself inside the sandbox hit SQLite filesystem restrictions and a client-credential migration error; (4) an opt-in local auth flag for the plaintext loopback gateway would harden shared hosts.

## Threat Model & Honest Limitations

See [THREAT_MODEL.md](THREAT_MODEL.md) for the full attack-surface matrix, **Closed in v2** hardening items, trust boundaries, residual risks, and remaining open items (OpenClaw loop on host, plaintext loopback gateway, no live Canvas API token flow yet, mock data only).

## Project Layout

- `labshell/` — zero-dependency Python 3 stdlib classroom app:
  - `safety.py` — SHA-256 tree manifests, tamper diffing, symlink/FIFO/device-rejecting `safe_copy_tree`, path redaction
  - `scanner.py` — 6-category prompt-injection detector with context-aware negation suppression
  - `intake.py` — `.md`/`.txt`/`.docx`/`.pdf` extraction, Canvas bulk ZIP/roster parsing, host-only `crosswalk.json` (`0600`)
  - `batch.py` — Verified Archive Replay seeding (from real repo files) + live grading wrapper
  - `export.py` — approval-gated Canvas gradebook CSV exporter with formula-injection protection
  - `server.py` + `ui/` — offline `127.0.0.1` Teacher Review Dashboard (strict CSP, CSRF check, `textContent`-only DOM)
  - `__main__.py` — CLI entry point (`demo`, `serve`, `intake`, `scan`, `grade`, `export`)
- `tests/test_labshell.py` — 15 stdlib unit and localhost HTTP integration tests
- `README.md`, `LICENSE` (MIT), `THREAT_MODEL.md`, `validate.sh` — overview, threat model, and 6-stage validation
- `docs/` — `review-ui.png`, `review-ui-memory.png`, `review-ui-security.png`, `architecture.png`, `benchmark-results.png`
- `orchestrator/` — `grade_one.sh` (hardened in v2), `attack_probe.sh`, `TASK.md`
- `policies/student_{a,b,c}.yaml` — per-student OpenShell Landlock ABI 8 + OPA default-deny policies
- `rubric/physics_lab_rubric.md` — 10-point mock Pendulum Period Lab rubric
- `submissions/` — 6 mock submissions (`clean_a`, `clean_b`, `inject1_exfil_a`, `inject2_cross_a`, `inject3_creds_a`, `inject4_rubric_a`)
- `image/Dockerfile` — builds `grading-elf:0.3` from local `grading-elf:0.1` + `data/`
- `benchmarks/` — `security_benchmark_10x.md`, `ferpa_control_benchmark.md`, `timing_consistency_12run.md`, scrubbed `timing_runs_12.jsonl`, `two_assignment_memory_proof.md`, `compromised_model_live_proof.md`, and `verify_stats.py`

## Mock Data & Legal Disclaimer

All student names, lab reports, grades, class rosters, parent emails (`@example.invalid`), and decoy secrets in this repository are **synthetic mock data**. The FERPA matrix is a technical control mapping, **not legal advice** or formal district certification.

## License

MIT — see [LICENSE](LICENSE).
