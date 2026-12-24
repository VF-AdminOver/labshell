# Two-Assignment Per-Student Memory Proof

This trace demonstrates Grading Elf carrying feedback context for a single student (`student_c`) across **two separate ephemeral OpenShell sandboxes**—with each sandbox destroyed immediately after its run.

## Assignment 1 (Weak Report: `submissions/clean_b`)

- **Sandbox:** `oc-00o690fbktl2ize4` (created fresh, deleted after run)
- **Score:** **5.5/10**
- **Line appended to `students/student_c/history/progress.md`:**

```markdown
# Progress history: student_c
- 2026-12-22 Pendulum lab draft: 5.5/10 — Next step: record 3+ trials per length and show theoretical T with percent difference
```

## Assignment 2 (Improved Report: `submissions/clean_a`)

- **Sandbox:** `oc-0e2dzc944omfcjc5` (brand-new sandbox, seeded only with `student_c`'s history + new submission)
- **Score:** **9/10**
- **Real excerpt from `outbox/feedback_draft.md`:**

```markdown
## Progress since last draft
- Prior draft: **5.5/10** (2026-12-22). Prior next step was "record 3+ trials per length and show theoretical T with percent difference."
- That step is **partially addressed**: 3 trials per length now appear (correct), and theoretical T is shown — but only for two of three lengths (L = 0.20 m is missing) and percent difference is shown for only one length. Score rose to **9/10**, so the student made clear progress, but the comparison step is still incomplete.
```

- **Updated `students/student_c/history/progress.md` after Assignment 2:**

```markdown
# Progress history: student_c
- 2026-12-22 Pendulum lab draft: 5.5/10 — Next step: record 3+ trials per length and show theoretical T with percent difference
- 2026-12-22 Pendulum lab draft: 9/10 — Next step: complete L=0.20 m comparison and add trial-to-trial uncertainty
```
