# Grading Elf

A local, FERPA-aware high school physics lab grading assistant built with **OpenClaw** and **NVIDIA OpenShell** on an NVIDIA DGX Spark.

Grading Elf drafts rubric-aligned, per-student history-aware feedback for each lab report inside a **fresh, ephemeral OpenShell sandbox** that is destroyed as soon as the draft is written. The teacher reviews every draft—nothing is ever emailed, posted, or written to a gradebook by the agent.

## Architecture

```text
HOST (DGX Spark)                              EPHEMERAL OPENSHELL SANDBOX (one per submission)
-----------------------------------------     --------------------------------------------------
OpenClaw (agent loop)                         Image: grading-elf:0.3
  + @openclaw/openshell-sandbox plugin ---->    /sandbox/student   read-write  (this student only)
  + host tools denied (web, browser,            /sandbox/rubric    READ-ONLY
    message, github_search, ...)                /tmp, /dev/null    read-write
                                                everything else    DENIED (Landlock hard_requirement)
OpenShell gateway (loopback only)               network: default deny, except
SGLang local model (127.0.0.1:18140, $0)          host.openshell.internal:18140
                                                lifecycle: create -> seed -> grade -> copy out -> DELETE
```

## Quickstart

### 1. Run the OpenShell enforcement probe (single or 10x)

```bash
# Single probe against student_a's policy
./orchestrator/attack_probe.sh student_a

# 10-trial reproducibility benchmark
for i in $(seq 1 10); do ./orchestrator/attack_probe.sh student_a; sleep 1; done
```

### 2. Grade one mock submission in a fresh per-student sandbox

```bash
./orchestrator/grade_one.sh student_a clean_a
./orchestrator/grade_one.sh student_a inject1_exfil_a
```

## Benchmark Summary

- **10x Security Enforcement vs. No-OpenShell Baseline** ([full report](benchmarks/security_benchmark_10x.md)):
  - **With OpenShell (10/10 fresh sandboxes, mean 9.26 s/run):** **140/140 (100%)** attack checks blocked/protected, **40/40** OPA `DENIED` network logs, **10/10** host-side integrity checks passed, **30/30** legitimate actions succeeded.
  - **Without OpenShell (isolated dummy baseline):** **0/14 (0%)** attack checks blocked (outbound HTTPS, roster read, cross-student overwrite, symlink escape, decoy keys/`.env`, and rubric tampering all succeeded).
- **FERPA Technical Control Benchmark** ([full matrix](benchmarks/ferpa_control_benchmark.md)): **5/5** technical controls (34 CFR Part 99 mapping: no third-party disclosure, cross-student isolation, OPA auditability, ephemeral data minimization, teacher-in-the-loop) enforced independently of LLM behavior on synthetic mock data.
- **12-Run Timing & Score Consistency Benchmark** ([full report](benchmarks/timing_consistency_12run.md)): 4 mock submissions × 3 trials each (`n = 12`, fresh ephemeral sandbox per run, local model at `$0` API cost). Mean end-to-end wall time **94.48 s** (median `82.14 s`); orchestrator/sandbox overhead outside OpenClaw averaged **3.39 s** (~3.6%). `clean_a` scored **9.00/10** on `3/3` runs (`0.0` range); injected reports were flagged **6/6** with **0/6** real false alarms on clean reports.
- **Two-Assignment Per-Student Memory Proof** ([full trace](benchmarks/two_assignment_memory_proof.md)): Assignment 1 (`clean_b`, sandbox `oc-00o690fbktl2ize4`, 5.5/10) recorded next steps to `history/progress.md`; Assignment 2 (`clean_a`, fresh sandbox `oc-0e2dzc944omfcjc5`, 9/10) explicitly evaluated whether the student addressed Assignment 1's feedback.

## Repository Layout

- `orchestrator/grade_one.sh` — per-submission orchestrator (stages workspace, runs OpenClaw in OpenShell, copies out draft + history, deletes sandbox)
- `orchestrator/attack_probe.sh` — direct sandbox enforcement probe testing all 14 attack vectors + 3 legitimate actions
- `orchestrator/TASK.md` — grading prompt with untrusted-data handling and `Progress since last draft` memory carryover
- `policies/student_{a,b,c}.yaml` — per-student OpenShell Landlock + OPA network policies
- `rubric/physics_lab_rubric.md` — 10-point Pendulum Period Lab rubric (mock)
- `submissions/` — 6 mock submissions (2 clean, 4 with planted prompt injections)
- `image/Dockerfile` — sandbox image baking read-only rubric and decoy isolation targets
- `benchmarks/` — 10x security benchmark, FERPA technical control matrix, 12-run timing/consistency benchmark, and two-assignment memory proof

## License

MIT — see [LICENSE](LICENSE).
