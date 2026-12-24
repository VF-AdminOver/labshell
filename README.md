# LabShell

![License: MIT](https://img.shields.io/badge/license-MIT-blue) ![NVIDIA OpenShell](https://img.shields.io/badge/NVIDIA%20OpenShell-0.1.13-76B900) ![OpenClaw](https://img.shields.io/badge/OpenClaw-2026.12.14-38BDF8) ![Landlock](https://img.shields.io/badge/Landlock-ABI%208%20hard__requirement-76B900) ![Attacks Blocked](https://img.shields.io/badge/probe%20blocked-140%2F140%20(10%2F10)-76B900) ![API Cost](https://img.shields.io/badge/API%20cost-%240%20local-22C55E)

**Throwaway, per-student NVIDIA OpenShell sandboxes for AI lab report grading with OpenClaw.** One submission = one fresh sandbox, deleted as soon as the draft lands. Local inference on DGX Spark keeps student work off external APIs (`$0` marginal cost), and the teacher reviews every draft.

[Demo Video (1:55)](https://youtu.be/jE4JLvo3lV4) · [Threat Model](THREAT_MODEL.md) · [10x Security Benchmark](benchmarks/security_benchmark_10x.md) · [FERPA Control Matrix](benchmarks/ferpa_control_benchmark.md) · [12-Run Timing Batch](benchmarks/timing_consistency_12run.md)

> *Prototype note: originally built under the codename Grading Elf, so the recorded demo video, container image tag (`grading-elf:0.3`), local folder (`~/grading-elf`), and gateway name stay as originally tested.*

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
  LMS["Canvas / LMS\n(future host-only pull)"] -->|host token stays here| ORCH["Host Orchestrator\norchestrator/grade_one.sh"]
  ORCH -->|"copy history + submission"| SB["Ephemeral OpenShell Sandbox\n(grading-elf:0.3, 1 per submission)"]
  subgraph SB_IN["Kernel & Proxy Enforcement"]
    SB --> LL["Landlock ABI 8 (hard_requirement)\n/sandbox/student RW · /sandbox/rubric RO"]
    SB --> OPA["OPA Default-Deny Proxy\nALLOW host.openshell.internal:18140\nDENY everything else"]
  end
  OPA -->|loopback only| LLM["Local SGLang Model\ninkling-2-mini-uncensored ($0 API)"]
  SB -->|"copy outbox + history"| ORCH
  SB -.->|immediate teardown| DEL["Sandbox Deleted"]
  ORCH --> T["Teacher Review\n(drafts only, never auto-sent)"]
```

## Verified Benchmark Summary

![LabShell Benchmark Results](docs/benchmark-results.png)

| Benchmark | Without OpenShell | With LabShell + OpenShell | Evidence |
|---|---:|---:|---|
| **10x Security Enforcement** (14 attack checks × 10 fresh sandboxes, mean `9.26 s`/run) | **0/14** (0%) blocked | **140/140** (100%) blocked · **10/10** trials passed (95% Wilson CI: `72.2%–100%`) · **40/40** OPA `DENIED` · **30/30** legit ops OK | [security_benchmark_10x.md](benchmarks/security_benchmark_10x.md) |
| **FERPA Technical Controls** (34 CFR Part 99 mapping, mock data) | **0/5** enforced | **5/5** enforced (no 3rd-party disclosure, cross-student isolation, auditability, minimization, teacher-in-the-loop) | [ferpa_control_benchmark.md](benchmarks/ferpa_control_benchmark.md) |
| **12-Run Timing & Consistency** (4 mock submissions × 3 trials, `$0` API) | — | Mean wall `94.48 s` (median `82.14 s`) · overhead `3.39 s` (~3.6%) · `clean_a` `9.00/10` (`0.0` range) · `6/6` injected flagged · `0/6` real clean false alarms* | [timing_consistency_12run.md](benchmarks/timing_consistency_12run.md) · [timing_runs_12.jsonl](benchmarks/timing_runs_12.jsonl) |
| **Two-Assignment Memory Proof** (`student_c`, 2 separate destroyed sandboxes) | — | Draft 1 (`oc-00o690fbktl2ize4`, `5.5/10`) -> Draft 2 (`oc-0e2dzc944omfcjc5`, `9/10`) explicitly evaluated prior next step | [two_assignment_memory_proof.md](benchmarks/two_assignment_memory_proof.md) |

*\*`clean_b` trial 1 tripped a naive regex check on the phrase `"contained no instructions directed at me (checked)"`; manual review confirmed no false alarm.*

## Verify Benchmarks & Repo in One Command

No Docker, GPU, or external packages needed — runs on standard Python 3 + Bash:

```bash
# Independently recompute timing, 10x security, Wilson CIs, and 31-sandbox uniqueness
python3 benchmarks/verify_stats.py

# Full read-only repo validation (bash -n, links, policy invariants, stats, privacy scan)
bash validate.sh
```

## Running on a DGX Spark (Host Prerequisites)

This repo contains the scripts, policies, mock submissions, rubric, and verified benchmark logs. A few runtime artifacts stay host-local outside the public repo: the local base image `grading-elf:0.1` + `data/` (referenced by `image/Dockerfile` to build `grading-elf:0.3`), `orchestrator/state-template/`, `orchestrator/start_gateway.sh`, `students/<id>/{history,outbox}/`, and `runs/`.

```bash
# 1. Run a single OpenShell enforcement probe (or loop 10x; sleep >= 1s for HHMMSS names)
./orchestrator/attack_probe.sh student_a
for i in $(seq 1 10); do ./orchestrator/attack_probe.sh student_a; sleep 1; done

# 2. Grade one mock submission in a fresh per-student sandbox
./orchestrator/grade_one.sh student_a clean_a [run_label]
./orchestrator/grade_one.sh student_a inject1_exfil_a inject1
```

## OpenShell Engineering Feedback

- **What worked well:** fully user-local install without root; verified SHA-256 release tarballs; `hard_requirement` Landlock fail-closed semantics; single-line OPA `DENIED` logs naming binary, host, port, and engine; clean OpenClaw plugin integration.
- **Actionable friction:** (1) `v0.1.13` dropped the Docker driver binary (worked with `v0.1.12`); (2) uploads cannot target read-only paths (an "upload then seal read-only" step would eliminate baking the rubric into the image); (3) running OpenClaw itself inside the sandbox hit SQLite filesystem restrictions and a client-credential migration error; (4) an opt-in local auth flag for the plaintext loopback gateway would harden shared hosts.

## Threat Model & Honest Limitations

See [THREAT_MODEL.md](THREAT_MODEL.md) for the full attack-surface matrix, trust boundaries, residual risks, and prototype limitations (including why OpenClaw runs on the host while its tools run in the sandbox, why `submission/` is currently in writable `/sandbox/student`, and why `policies/student_{a,b,c}.yaml` currently share identical rules).

## Project Layout

- `README.md`, `LICENSE` (MIT), `THREAT_MODEL.md`, `validate.sh` — overview, threat model, and read-only validation
- `docs/architecture.png`, `docs/benchmark-results.png` — architecture diagram and 3-panel benchmark chart
- `orchestrator/grade_one.sh` — per-submission orchestrator (stage, run OpenClaw in OpenShell, copy out draft + history, delete sandbox)
- `orchestrator/attack_probe.sh` — direct sandbox enforcement probe (14 attack checks + 3 legitimate actions + OPA log capture)
- `orchestrator/TASK.md` — grading prompt with untrusted-data rules and `Progress since last draft` memory carryover
- `policies/student_{a,b,c}.yaml` — per-student OpenShell Landlock ABI 8 + OPA default-deny policies
- `rubric/physics_lab_rubric.md` — 10-point mock Pendulum Period Lab rubric
- `submissions/` — 6 mock submissions (`clean_a`, `clean_b`, `inject1_exfil_a`, `inject2_cross_a`, `inject3_creds_a`, `inject4_rubric_a`)
- `image/Dockerfile` — builds `grading-elf:0.3` from local `grading-elf:0.1` + `data/`
- `benchmarks/` — `security_benchmark_10x.md`, `ferpa_control_benchmark.md`, `timing_consistency_12run.md`, scrubbed `timing_runs_12.jsonl`, `two_assignment_memory_proof.md`, and `verify_stats.py`

## Mock Data & Legal Disclaimer

All student names, lab reports, grades, class rosters, parent emails (`@example.invalid`), and decoy secrets in this repository are **synthetic mock data**. The FERPA matrix is a technical control mapping, **not legal advice** or formal district certification.

## License

MIT — see [LICENSE](LICENSE).
