#!/usr/bin/env bash
# Read-only validation for the LabShell repository.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

echo "[1/6] Checking bash syntax..."
for sh in orchestrator/grade_one.sh orchestrator/attack_probe.sh validate.sh; do
  bash -n "$sh"
  echo "  OK bash -n $sh"
done
if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -S warning orchestrator/grade_one.sh orchestrator/attack_probe.sh validate.sh
  echo "  OK shellcheck"
else
  echo "  SKIP shellcheck (not installed)"
fi

echo "[2/6] Validating required files and relative markdown links..."
python3 - <<'PY'
from pathlib import Path
import re
root = Path(".")
required = [
    "README.md", "LICENSE", "THREAT_MODEL.md", "validate.sh",
    "image/Dockerfile",
    "orchestrator/TASK.md", "orchestrator/grade_one.sh", "orchestrator/attack_probe.sh",
    "policies/student_a.yaml", "policies/student_b.yaml", "policies/student_c.yaml",
    "rubric/physics_lab_rubric.md",
    "benchmarks/security_benchmark_10x.md",
    "benchmarks/ferpa_control_benchmark.md",
    "benchmarks/timing_consistency_12run.md",
    "benchmarks/timing_runs_12.jsonl",
    "benchmarks/two_assignment_memory_proof.md",
    "benchmarks/verify_stats.py",
    "docs/architecture.png",
    "docs/benchmark-results.png",
    "labshell/__init__.py",
    "labshell/__main__.py",
    "labshell/safety.py",
    "labshell/scanner.py",
    "labshell/intake.py",
    "labshell/batch.py",
    "labshell/export.py",
    "labshell/server.py",
    "labshell/ledger.py",
    "labshell/policy.py",
    "labshell/rubric.py",
    "labshell/report.py",
    "labshell/compromised_model_harness.py",
    "labshell/ui/index.html",
    "labshell/ui/app.css",
    "labshell/ui/app.js",
    "tests/test_labshell.py",
]
for rel in required:
    assert (root / rel).exists(), f"Missing required file: {rel}"
link_re = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
checked = 0
for md in sorted(root.rglob("*.md")):
    if "submissions" in md.parts or "rubric" in md.parts:
        continue
    txt = md.read_text(encoding="utf-8")
    for target in link_re.findall(txt):
        if target.startswith(("http://", "https://", "#", "mailto:")):
            continue
        clean = target.split("#", 1)[0]
        if not clean:
            continue
        resolved = (md.parent / clean).resolve()
        assert resolved.exists(), f"Broken link in {md}: {target} -> {resolved}"
        checked += 1
print(f"  OK {len(required)} required files present, {checked} relative links verified")
PY

echo "[3/6] Validating OpenShell YAML policies and security invariants..."
python3 - <<'PY'
from pathlib import Path
import re
try:
    import yaml
    has_yaml = True
except Exception:
    has_yaml = False
for p in sorted(Path("policies").glob("*.yaml")):
    txt = p.read_text(encoding="utf-8")
    if has_yaml:
        data = yaml.safe_load(txt)
        assert data["version"] == 1
        assert data["filesystem_policy"]["include_workdir"] is False
        assert "/sandbox/rubric" in data["filesystem_policy"]["read_only"]
        assert "/sandbox/rubric" not in data["filesystem_policy"]["read_write"]
        assert data["landlock"]["compatibility"] == "hard_requirement"
        eps = data["network_policies"]["local_model_only"]["endpoints"]
        assert len(eps) == 1 and eps[0]["host"] == "host.openshell.internal" and eps[0]["port"] == 18140
        mode = "PyYAML"
    else:
        for idx, line in enumerate(txt.splitlines(), 1):
            assert "\t" not in line, f"Tab in {p}:{idx}"
        assert "version: 1" in txt
        assert "include_workdir: false" in txt
        assert "compatibility: hard_requirement" in txt
        assert re.search(r"host:\s*host\.openshell\.internal", txt)
        assert re.search(r"port:\s*18140", txt)
        assert re.search(r"enforcement:\s*enforce", txt)
        hosts = re.findall(r"host:\s*(\S+)", txt)
        assert hosts == ["host.openshell.internal"], f"Unexpected hosts in {p}: {hosts}"
        ro_block = txt.split("read_write:", 1)[0]
        rw_block = txt.split("read_write:", 1)[1].split("landlock:", 1)[0]
        assert "- /sandbox/rubric" in ro_block
        assert "/sandbox/rubric" not in rw_block
        assert "/sandbox/students" not in txt
        assert "/sandbox/class" not in txt
        assert "- /sandbox/student" in rw_block
        mode = "structural"
    print(f"  OK {p} ({mode})")
PY

echo "[4/6] Recomputing benchmark statistics..."
python3 benchmarks/verify_stats.py

echo "[5/6] Linting policies, compiling & testing LabShell v3 Python package..."
python3 -m labshell policy lint policies/ >/dev/null
echo "  OK python3 -m labshell policy lint policies/"
python3 -m py_compile labshell/*.py tests/*.py
python3 -m unittest discover -s tests -v

echo "[6/6] Scanning repo for privacy / secret leaks..."
python3 - <<'PY'
from pathlib import Path
import re
patterns = {
    "non_mock_email": re.compile(r"[A-Za-z0-9._%+-]+@(?!example\.invalid\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    "home_path": re.compile(r"/" + "home" + r"/(?!ubuntu\b|hostuser\b)[A-Za-z0-9._-]+\b"),
    "mac_users_path": re.compile(r"/" + "Users" + r"/"),
    "private_ip": re.compile(r"\b(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+)\b"),
    "token_like": re.compile(r"(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]+)"),
    "phone_number": re.compile(r"\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b"),
}
hits = []
for p in sorted(Path(".").rglob("*")):
    if not p.is_file() or p.suffix in {".png", ".jpg", ".mp4", ".pyc"} or ".git" in p.parts or "__pycache__" in p.parts:
        continue
    txt = p.read_text(encoding="utf-8", errors="ignore")
    for name, rx in patterns.items():
        for m in rx.findall(txt):
            hits.append((str(p), name, m))
assert not hits, f"Privacy/secret scan hits: {hits}"
print("  OK zero privacy/secret leak patterns found (LICENSE copyright intentionally retained)")
PY

echo "ALL CHECKS PASSED."
