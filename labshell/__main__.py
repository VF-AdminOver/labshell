"""Command-line interface for LabShell v3 (python3 -m labshell ...)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import webbrowser

from . import REPO_ROOT, __version__
from .batch import default_workspace_dir, register_ingested_records, run_live_grade, seed_demo_workspace
from .export import build_canvas_csv
from .intake import IntakeStore
from .ledger import key_path_for, ledger_path_for, verify_chain
from .policy import generate_student_policy, lint_policy_path
from .report import build_audit_packet
from .safety import redact_path
from .scanner import scan_file
from .server import create_server


def _cmd_demo(args: argparse.Namespace) -> int:
    ws = Path(args.workspace) if args.workspace else default_workspace_dir()
    state = seed_demo_workspace(
        ws,
        repo_root=REPO_ROOT,
        force=not args.keep_state,
        rubric_path=args.rubric,
    )
    srv = create_server(ws, port=args.port, host="127.0.0.1")
    port = srv.server_address[1]
    url = f"http://127.0.0.1:{port}/"
    print(f"LabShell v{__version__} — Verified Archive Replay (MOCK DATA)")
    print(f"  Workspace : {redact_path(str(ws))}")
    print(f"  Items     : {len(state['items'])} real repo submissions & benchmark traces")
    print(f"  Rubric    : {state.get('rubric', {}).get('title', 'default')}")
    print(f"  Dashboard : {url}")
    print("  Press Ctrl+C to stop.")
    if not args.no_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped LabShell dashboard.")
    finally:
        srv.server_close()
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    ws = Path(args.workspace) if args.workspace else default_workspace_dir()
    srv = create_server(ws, port=args.port, host="127.0.0.1")
    port = srv.server_address[1]
    print(f"LabShell v{__version__} listening on http://127.0.0.1:{port}/ (workspace: {redact_path(str(ws))})")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        srv.server_close()
    return 0


def _cmd_intake(args: argparse.Namespace) -> int:
    ws = Path(args.workspace) if args.workspace else default_workspace_dir()
    if not (ws / "state.json").exists():
        seed_demo_workspace(ws, repo_root=REPO_ROOT)
    store = IntakeStore(ws)
    target = Path(args.path)
    if args.canvas_zip or target.suffix.lower() == ".zip":
        records = store.ingest_canvas_zip(target, roster_csv=args.roster)
    elif target.is_dir():
        records = store.ingest_folder(target, roster_csv=args.roster)
    else:
        records = [
            store.ingest_file(
                target,
                real_name=args.name or "",
                email=args.email or "",
                section=args.section or "",
            )
        ]
    created = register_ingested_records(ws, records, actor="cli")
    print(json.dumps({"ingested": [r.to_dict() for r in records], "flagged": [c["id"] for c in created if c["scan"]["flagged"]]}, indent=2))
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    res = scan_file(args.path, is_assistant_draft=args.assistant_draft)
    print(json.dumps(res.to_dict(), indent=2))
    return 1 if res.flagged else 0


def _cmd_grade(args: argparse.Namespace) -> int:
    ws = Path(args.workspace) if args.workspace else default_workspace_dir()
    result = run_live_grade(ws, args.anon_id, args.submission_name, label=args.label)
    print(json.dumps(result, indent=2))
    return int(result["exit_code"])


def _cmd_export(args: argparse.Namespace) -> int:
    ws = Path(args.workspace) if args.workspace else default_workspace_dir()
    if not (ws / "state.json").exists():
        seed_demo_workspace(ws, repo_root=REPO_ROOT)
    csv_text, counts = build_canvas_csv(ws, include_names=args.include_names)
    if args.out:
        out_path = Path(args.out)
        out_path.write_text(csv_text, encoding="utf-8")
        print(f"Wrote {redact_path(str(out_path))} ({counts['approved_posted']}/{counts['total']} approved posted, {counts['held_blank']} held blank)")
    else:
        sys.stdout.write(csv_text)
    return 0


def _cmd_verify_audit(args: argparse.Namespace) -> int:
    ws = Path(args.workspace) if args.workspace else default_workspace_dir()
    verdict = verify_chain(ledger_path_for(ws), key_path_for(ws))
    print(json.dumps(verdict, indent=2))
    return 0 if verdict.get("ok") else 1


def _cmd_policy_lint(args: argparse.Namespace) -> int:
    allowed = tuple(args.model_host) if args.model_host else None
    result = lint_policy_path(args.path, allowed_hosts=allowed)
    print(json.dumps(result, indent=2))
    return 0 if result.get("ok") else 1


def _cmd_policy_generate(args: argparse.Namespace) -> int:
    yaml_text = generate_student_policy(
        args.student_id,
        model_host=args.model_host,
        model_port=args.model_port,
        use_student_subdir=args.per_student_subdir,
    )
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(yaml_text, encoding="utf-8")
        print(f"Wrote {redact_path(str(out_path))} (self-lint PASS)")
    else:
        sys.stdout.write(yaml_text)
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    ws = Path(args.workspace) if args.workspace else default_workspace_dir()
    if not (ws / "state.json").exists():
        seed_demo_workspace(ws, repo_root=REPO_ROOT)
    content, meta = build_audit_packet(ws, fmt=args.format, repo_root=REPO_ROOT)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(content, encoding="utf-8")
        print(json.dumps({"wrote": redact_path(str(out_path)), **meta}, indent=2))
    else:
        sys.stdout.write(content)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m labshell",
        description="LabShell v3: local classroom grading wrapper with OpenShell sandbox isolation.",
    )
    parser.add_argument("--version", action="version", version=f"labshell {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Seed Verified Archive Replay workspace and launch localhost review dashboard")
    p_demo.add_argument("--port", type=int, default=8765)
    p_demo.add_argument("--no-browser", action="store_true")
    p_demo.add_argument("--keep-state", action="store_true")
    p_demo.add_argument("--rubric", default=None, help="Optional custom Markdown rubric file")
    p_demo.add_argument("--workspace", default=None)
    p_demo.set_defaults(func=_cmd_demo)

    p_serve = sub.add_parser("serve", help="Serve an existing LabShell workspace on 127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8765)
    p_serve.add_argument("--workspace", default=None)
    p_serve.set_defaults(func=_cmd_serve)

    p_intake = sub.add_parser("intake", help="Ingest .md/.txt/.docx/.pdf file, folder, or Canvas ZIP with host-only anonymization")
    p_intake.add_argument("path")
    p_intake.add_argument("--canvas-zip", action="store_true")
    p_intake.add_argument("--roster", default=None, help="Optional Canvas gradebook CSV roster")
    p_intake.add_argument("--name", default="")
    p_intake.add_argument("--email", default="")
    p_intake.add_argument("--section", default="")
    p_intake.add_argument("--workspace", default=None)
    p_intake.set_defaults(func=_cmd_intake)

    p_scan = sub.add_parser("scan", help="Scan a lab report or assistant draft for prompt-injection patterns")
    p_scan.add_argument("path")
    p_scan.add_argument("--assistant-draft", action="store_true")
    p_scan.set_defaults(func=_cmd_scan)

    p_grade = sub.add_parser("grade", help="Run orchestrator/grade_one.sh on a DGX Spark host with SHA-256 + symlink checks")
    p_grade.add_argument("anon_id")
    p_grade.add_argument("submission_name")
    p_grade.add_argument("--label", default=None)
    p_grade.add_argument("--workspace", default=None)
    p_grade.set_defaults(func=_cmd_grade)

    p_export = sub.add_parser("export", help="Export Canvas-ready gradebook CSV (blocks unapproved drafts)")
    p_export.add_argument("--include-names", action="store_true", help="Join host_private/crosswalk.json names")
    p_export.add_argument("--out", default=None)
    p_export.add_argument("--workspace", default=None)
    p_export.set_defaults(func=_cmd_export)

    p_verify = sub.add_parser("verify-audit", help="Verify HMAC-SHA256 hash chain of workspace audit_log.jsonl")
    p_verify.add_argument("workspace")
    p_verify.set_defaults(func=_cmd_verify_audit)

    p_pol = sub.add_parser("policy", help="Lint or generate least-privilege OpenShell YAML policies")
    pol_sub = p_pol.add_subparsers(dest="policy_command", required=True)

    p_pol_lint = pol_sub.add_parser("lint", help="Lint one or more OpenShell YAML policy files")
    p_pol_lint.add_argument("path")
    p_pol_lint.add_argument("--model-host", action="append", default=None, help="Allowed egress model host (repeatable)")
    p_pol_lint.set_defaults(func=_cmd_policy_lint)

    p_pol_gen = pol_sub.add_parser("generate", help="Generate a least-privilege per-student OpenShell YAML policy")
    p_pol_gen.add_argument("student_id")
    p_pol_gen.add_argument("--out", default=None)
    p_pol_gen.add_argument("--model-host", default="host.openshell.internal")
    p_pol_gen.add_argument("--model-port", type=int, default=18140)
    p_pol_gen.add_argument("--per-student-subdir", action="store_true")
    p_pol_gen.set_defaults(func=_cmd_policy_generate)

    p_rep = sub.add_parser("report", help="Generate offline District IT / FERPA Compliance Audit Packet (HTML or Markdown)")
    p_rep.add_argument("workspace")
    p_rep.add_argument("--out", default=None)
    p_rep.add_argument("--format", default="html", choices=["html", "md"])
    p_rep.set_defaults(func=_cmd_report)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
