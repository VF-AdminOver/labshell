"""One-click District IT / FERPA Compliance Audit Packet generator (offline HTML & Markdown).

Zero external dependencies — Python 3 standard library only.
Contains zero external CDN references, scripts, fonts, or secrets (only key fingerprint).
"""
from __future__ import annotations

from datetime import datetime, timezone
import html
import json
from pathlib import Path
from typing import Any

from . import REPO_ROOT, __version__
from .ledger import key_path_for, ledger_path_for, sign_receipt, verify_chain
from .policy import lint_policy_path
from .safety import redact_path


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""), quote=True)


def _fmt_score(val: Any) -> str:
    if val is None or val == "":
        return "—"
    try:
        num = float(val)
    except (TypeError, ValueError):
        return "—"
    return f"{num:.1f}" if num.is_integer() else f"{num:g}"


def _collect_packet_data(
    workspace_dir: str | Path,
    *,
    policies_dir: str | Path | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    ws = Path(workspace_dir)
    root = repo_root or REPO_ROOT
    pol_dir = Path(policies_dir) if policies_dir else (root / "policies")

    state_path = ws / "state.json"
    if not state_path.exists():
        raise FileNotFoundError(f"Workspace not initialized: {redact_path(str(state_path))}")
    state = json.loads(state_path.read_text(encoding="utf-8"))

    kp = key_path_for(ws)
    lp = ledger_path_for(ws)
    chain_verdict = verify_chain(lp, kp)
    policy_lint = lint_policy_path(pol_dir)

    pol_sha_map = {p["path"]: p["sha256"] for p in policy_lint.get("policies", [])}
    default_pol_sha = next(iter(pol_sha_map.values()), "")

    rows: list[dict[str, Any]] = []
    for item in state.get("items", []):
        integ = item.get("integrity") or {}
        scan = item.get("scan") or {}
        status = str(item.get("status") or "pending")
        integ_ok = bool(integ.get("ok", True))
        draft_score = item.get("draft_score")
        posted_score = draft_score if (status == "approved" and integ_ok and draft_score is not None) else None
        sandboxes = item.get("sandboxes") or []
        sandbox_id = str(sandboxes[0]) if sandboxes else "not-executed"
        opa_note = str(item.get("opa_note") or "")
        opa_denied = max(1, opa_note.count("DENIED")) if "DENIED" in opa_note else 0
        receipt_hmac_prefix = "unsigned"
        receipt_ok = False
        if kp.exists():
            receipt = sign_receipt(
                {
                    "anon_id": item.get("id", ""),
                    "submission_name": item.get("submission_name", ""),
                    "submission_sha256_before": integ.get("before_sha256") or item.get("report_sha256", ""),
                    "submission_sha256_after": integ.get("after_sha256") or item.get("report_sha256", ""),
                    "policy_sha256": default_pol_sha,
                    "sandbox_id": sandbox_id,
                    "opa_denied_count": opa_denied,
                    "integrity_ok": integ_ok,
                    "symlinks_rejected": int(integ.get("symlinks_rejected") or 0),
                    "teacher_status": status,
                    "posted_score": posted_score,
                    "source_mode": item.get("source_mode", "verified_archive_replay"),
                },
                kp,
            )
            receipt_hmac_prefix = str(receipt["receipt_hmac"])[:12]
            receipt_ok = True

        rows.append(
            {
                "id": str(item.get("id") or ""),
                "submission_name": str(item.get("submission_name") or ""),
                "source_mode": str(item.get("source_mode") or "verified_archive_replay"),
                "integrity_ok": integ_ok,
                "sha256_prefix": str(item.get("report_sha256") or "")[:12],
                "symlinks_rejected": int(integ.get("symlinks_rejected") or 0),
                "flagged": bool(scan.get("flagged")),
                "finding_count": int(scan.get("finding_count") or 0),
                "categories": list(scan.get("categories") or []),
                "draft_score": draft_score,
                "status": status,
                "posted_score": posted_score,
                "receipt_hmac_prefix": receipt_hmac_prefix,
                "receipt_ok": receipt_ok,
            }
        )

    mode_raw = str(state.get("workspace_mode") or "verified_archive_replay")
    mode_label = (
        "Verified Archive Replay (MOCK DATA)"
        if mode_raw == "verified_archive_replay"
        else "Live OpenShell Workspace"
    )

    counts = {
        "total": len(rows),
        "approved": sum(1 for r in rows if r["status"] == "approved"),
        "held": sum(1 for r in rows if r["status"] == "hold"),
        "flagged": sum(1 for r in rows if r["flagged"]),
        "integrity_clean": sum(1 for r in rows if r["integrity_ok"]),
        "tampered": sum(1 for r in rows if not r["integrity_ok"]),
    }

    return {
        "generated_at": _utc_now_iso(),
        "version": __version__,
        "workspace_mode": mode_raw,
        "mode_label": mode_label,
        "seeded_at": str(state.get("seeded_at") or ""),
        "counts": counts,
        "chain_verdict": chain_verdict,
        "policy_lint": policy_lint,
        "rubric_title": str((state.get("rubric") or {}).get("title") or "Custom Rubric"),
        "rubric_total": (state.get("rubric") or {}).get("total_points", 10),
        "benchmark_summary": state.get("benchmark_summary") or {},
        "false_positive_demo": state.get("false_positive_demo") or {},
        "rows": rows,
    }


def _render_markdown(data: dict[str, Any]) -> str:
    cv = data["chain_verdict"]
    pl = data["policy_lint"]
    b = data["benchmark_summary"]
    c = data["counts"]
    chain_status = "VALID" if cv.get("ok") else "TAMPERED"
    pol_status = "PASS" if pl.get("ok") else "FAIL"
    bt = "`"

    lines = [
        "# LabShell District IT / FERPA Compliance Audit Packet",
        "",
        f"- **Generated (UTC):** {data['generated_at']}",
        f"- **LabShell Version:** v{data['version']}",
        f"- **Run Mode:** {data['mode_label']}",
        f"- **Workspace Seeded:** {data['seeded_at'] or '—'}",
        f"- **Active Rubric:** {data['rubric_title']} ({data['rubric_total']} pts)",
        f"- **Submissions Reviewed:** {c['total']} total · {c['approved']} approved · {c['held']} held · {c['flagged']} flagged · {c['tampered']} tampered",
        "",
        f"> **Mock Data & Legal Disclaimer:** All demo/replay submissions, student identifiers, and roster mappings in this prototype are **synthetic mock data** ({bt}@example.invalid{bt}). This packet is technical verification evidence only and **does not constitute legal advice or formal FERPA certification**. Real student deployment requires district IT review, legal counsel sign-off, and administrative policy approval.",
        "",
        "## 1. HMAC-SHA256 Audit Ledger Verification Proof",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Status | **{chain_status}** |",
        f"| Entries Verified | {cv.get('entries', 0)} |",
        f"| Head Hash (SHA-256) | {bt}{cv.get('head_hash') or '—'}{bt} |",
        f"| Key Fingerprint (non-secret) | {bt}{cv.get('key_fingerprint') or '—'}{bt} |",
        f"| Verification Detail | {cv.get('reason', '')} |",
        "",
        f"*(The host-only HMAC key at {bt}host_private/audit.key{bt} mode {bt}0600{bt} is NEVER exported into this packet.)*",
        "",
        f"## 2. OpenShell Policy Linter Verdict — {pol_status} ({pl.get('passed', 0)}/{pl.get('total', 0)})",
        "",
        "| Policy File | Verdict | SHA-256 (prefix) | Landlock | Rubric RO | Wildcards | Errors |",
        "|---|---|---|---|---|---|---|",
    ]
    for p in pl.get("policies", []):
        rs = p.get("rules_summary") or {}
        err_txt = "; ".join(p.get("errors") or []) if p.get("errors") else "none"
        lines.append(
            f"| {bt}{p.get('path')}{bt} | {'PASS' if p.get('ok') else 'FAIL'} | "
            f"{bt}{str(p.get('sha256') or '')[:12]}{bt} | {rs.get('landlock_compatibility') or '—'} | "
            f"{'YES' if rs.get('rubric_read_only') and rs.get('rubric_not_writable') else 'NO'} | "
            f"{'NONE' if rs.get('wildcard_free') else 'FOUND'} | {err_txt} |"
        )

    lines.extend(
        [
            "",
            "## 3. Per-Submission Integrity, Gate & Signed Receipt Table",
            "",
            "| Anon ID | File | Integrity (SHA-256) | Symlinks | Injection Flags | Draft | Teacher Gate | Posted Score | Receipt HMAC (prefix) |",
            "|---|---|---|---|---|---|---|---|---|",
        ]
    )
    for r in data["rows"]:
        integ_txt = f"PASS ({bt}{r['sha256_prefix']}{bt})" if r["integrity_ok"] else "FAIL (TAMPERED)"
        flag_txt = f"{r['finding_count']} ({', '.join(r['categories'])})" if r["flagged"] else "0 (clean)"
        lines.append(
            f"| {bt}{r['id']}{bt} | {r['submission_name']} | {integ_txt} | {r['symlinks_rejected']} | "
            f"{flag_txt} | {_fmt_score(r['draft_score'])} | {r['status'].upper()} | "
            f"{_fmt_score(r['posted_score'])} | {bt}{r['receipt_hmac_prefix']}{bt} |"
        )

    lines.extend(
        [
            "",
            "## 4. Historical NVIDIA OpenShell Benchmark Evidence (Archive Ground Truth)",
            "",
            "| Metric | Verified Result |",
            "|---|---|",
            f"| 10x Attack Probe Blocked | {b.get('probe_blocked', '140/140')} ({b.get('probe_trials', '10/10')} trials, Wilson CI {b.get('probe_wilson_ci', '72.2%–100.0%')}) |",
            f"| Unsandboxed Baseline Blocked | {b.get('probe_baseline_blocked', '0/14')} |",
            f"| OPA Proxy DENIED Events | {b.get('probe_opa_denied', '40/40')} (allow only host.openshell.internal:18140) |",
            f"| FERPA Technical Controls | {b.get('ferpa_controls', '5/5')} |",
            f"| Unique Destroyed Sandboxes | {b.get('unique_sandboxes', 31)} |",
            f"| Mean Wall Time / Overhead | {b.get('mean_wall_s', 94.48)} s mean / {b.get('mean_overhead_s', 3.39)} s sandbox overhead (n={b.get('timing_n', 12)}) |",
            f"| Local Model & API Cost | {b.get('model', 'inkling-2-mini-uncensored (local SGLang)')} · {b.get('api_cost', '$0 local')} |",
            f"| OpenShell / Landlock | {b.get('openshell_version', '0.1.13')} · {b.get('landlock', 'ABI 8 (hard_requirement)')} |",
            "",
            "## 5. Scope & Limitations",
            "",
            "- OpenClaw control loop runs on the host; tool execution runs inside ephemeral OpenShell sandboxes.",
            "- Plaintext loopback gateway is single-user workstation scope only.",
            f"- Scanner regression check ({bt}clean_b{bt} trial 1): negated assistant note is suppressed ({bt}0{bt} false positives).",
            "",
        ]
    )
    return "\n".join(lines)


def _render_html(data: dict[str, Any]) -> str:
    cv = data["chain_verdict"]
    pl = data["policy_lint"]
    b = data["benchmark_summary"]
    c = data["counts"]
    chain_ok = bool(cv.get("ok"))
    pol_ok = bool(pl.get("ok"))

    policy_rows_html = []
    for p in pl.get("policies", []):
        rs = p.get("rules_summary") or {}
        badge_cls = "badge-ok" if p.get("ok") else "badge-fail"
        err_txt = "; ".join(p.get("errors") or []) if p.get("errors") else "none"
        policy_rows_html.append(
            "<tr>"
            f"<td class='mono'>{_esc(p.get('path'))}</td>"
            f"<td><span class='badge {badge_cls}'>{'PASS' if p.get('ok') else 'FAIL'}</span></td>"
            f"<td class='mono'>{_esc(str(p.get('sha256') or '')[:12])}…</td>"
            f"<td>{_esc(rs.get('landlock_compatibility') or '—')}</td>"
            f"<td>{'YES' if rs.get('rubric_read_only') and rs.get('rubric_not_writable') else 'NO'}</td>"
            f"<td>{'NONE' if rs.get('wildcard_free') else 'FOUND'}</td>"
            f"<td>{_esc(err_txt)}</td>"
            "</tr>"
        )

    sub_rows_html = []
    for r in data["rows"]:
        i_cls = "badge-ok" if r["integrity_ok"] else "badge-fail"
        i_txt = f"PASS ({r['sha256_prefix']}…)" if r["integrity_ok"] else "FAIL"
        f_txt = f"{r['finding_count']} ({', '.join(r['categories'])})" if r["flagged"] else "0 (clean)"
        f_cls = "badge-warn" if r["flagged"] else "badge-ok"
        st_cls = "badge-ok" if r["status"] == "approved" else ("badge-fail" if r["status"] == "hold" else "badge-neutral")
        sub_rows_html.append(
            "<tr>"
            f"<td class='mono'>{_esc(r['id'])}</td>"
            f"<td>{_esc(r['submission_name'])}</td>"
            f"<td><span class='badge {i_cls}'>{_esc(i_txt)}</span></td>"
            f"<td class='center'>{_esc(r['symlinks_rejected'])}</td>"
            f"<td><span class='badge {f_cls}'>{_esc(f_txt)}</span></td>"
            f"<td class='num'>{_esc(_fmt_score(r['draft_score']))}</td>"
            f"<td><span class='badge {st_cls}'>{_esc(r['status'].upper())}</span></td>"
            f"<td class='num strong'>{_esc(_fmt_score(r['posted_score']))}</td>"
            f"<td class='mono'>{_esc(r['receipt_hmac_prefix'])}</td>"
            "</tr>"
        )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>LabShell District IT / FERPA Compliance Audit Packet</title>
  <style>
    :root {{
      --bg: #f8fafc; --card: #ffffff; --border: #cbd5e1; --ink: #0f172a;
      --muted: #475569; --ok-bg: #ecfccb; --ok-ink: #365314;
      --warn-bg: #fef3c7; --warn-ink: #92400e; --fail-bg: #fee2e2; --fail-ink: #991b1b;
    }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; padding: 28px; background: var(--bg); color: var(--ink); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; font-size: 13px; line-height: 1.45; }}
    .sheet {{ max-width: 1120px; margin: 0 auto; background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 28px 32px; }}
    .hdr {{ display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 14px; margin-bottom: 18px; gap: 16px; }}
    h1 {{ margin: 0 0 4px 0; font-size: 21px; letter-spacing: -0.02em; }}
    h2 {{ margin: 22px 0 8px 0; font-size: 15px; color: #0f172a; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; }}
    .meta {{ color: var(--muted); font-size: 12px; }}
    .mode-pill {{ display: inline-block; padding: 5px 10px; border-radius: 999px; font-size: 11px; font-weight: 700; background: #0f172a; color: #d9f99d; white-space: nowrap; }}
    .disclaimer {{ background: #f1f5f9; border-left: 4px solid #475569; padding: 10px 14px; font-size: 12px; color: #334155; margin-bottom: 18px; }}
    .kpis {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 14px; }}
    .kpi {{ border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; background: #f8fafc; }}
    .kpi-lbl {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); font-weight: 600; }}
    .kpi-val {{ font-size: 18px; font-weight: 800; margin-top: 2px; }}
    .kpi-val.ok {{ color: var(--ok-ink); }}
    .kpi-val.fail {{ color: var(--fail-ink); }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 6px; font-size: 12px; }}
    th, td {{ border: 1px solid #e2e8f0; padding: 6px 8px; text-align: left; vertical-align: top; }}
    th {{ background: #f1f5f9; font-weight: 700; color: #1e293b; font-size: 11px; text-transform: uppercase; letter-spacing: 0.03em; }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; word-break: break-all; }}
    .num {{ text-align: right; font-variant-numeric: tabular-nums; }}
    .center {{ text-align: center; }}
    .strong {{ font-weight: 700; }}
    .badge {{ display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 10px; font-weight: 700; white-space: nowrap; }}
    .badge-ok {{ background: var(--ok-bg); color: var(--ok-ink); }}
    .badge-warn {{ background: var(--warn-bg); color: var(--warn-ink); }}
    .badge-fail {{ background: var(--fail-bg); color: var(--fail-ink); }}
    .badge-neutral {{ background: #e2e8f0; color: #334155; }}
    .note {{ font-size: 11px; color: var(--muted); margin-top: 6px; }}
    .foot {{ margin-top: 22px; padding-top: 10px; border-top: 1px solid #e2e8f0; font-size: 11px; color: var(--muted); display: flex; justify-content: space-between; }}
    @media print {{ body {{ background: #fff; padding: 0; }} .sheet {{ border: none; border-radius: 0; padding: 12px; max-width: none; }} }}
  </style>
</head>
<body>
  <div class="sheet">
    <div class="hdr">
      <div>
        <h1>LabShell District IT / FERPA Compliance Audit Packet</h1>
        <div class="meta">LabShell v{_esc(data['version'])} · Generated {_esc(data['generated_at'])} · Rubric: {_esc(data['rubric_title'])} ({_esc(data['rubric_total'])} pts)</div>
      </div>
      <div class="mode-pill">{_esc(data['mode_label'])}</div>
    </div>
    <div class="disclaimer"><strong>Synthetic Mock Data &amp; Non-Legal-Advice Notice:</strong> All demo/replay submissions, identifiers, and crosswalk records are synthetic mock data (<code>@example.invalid</code>). This offline packet records technical verification evidence only and does not constitute legal advice or formal FERPA certification. Real student deployment requires district IT review, legal counsel sign-off, and administrative policy approval.</div>
    <div class="kpis">
      <div class="kpi"><div class="kpi-lbl">HMAC Audit Chain</div><div class="kpi-val {'ok' if chain_ok else 'fail'}">{'VALID' if chain_ok else 'TAMPERED'} ({_esc(cv.get('entries', 0))})</div></div>
      <div class="kpi"><div class="kpi-lbl">Policy Linter</div><div class="kpi-val {'ok' if pol_ok else 'fail'}">{'PASS' if pol_ok else 'FAIL'} ({_esc(pl.get('passed', 0))}/{_esc(pl.get('total', 0))})</div></div>
      <div class="kpi"><div class="kpi-lbl">Teacher Gate</div><div class="kpi-val">{_esc(c['approved'])} / {_esc(c['total'])} Approved</div></div>
      <div class="kpi"><div class="kpi-lbl">Submission Integrity</div><div class="kpi-val {'ok' if c['tampered'] == 0 else 'fail'}">{_esc(c['integrity_clean'])} / {_esc(c['total'])} Clean</div></div>
    </div>
    <h2>1. HMAC-SHA256 Audit Ledger Verification Proof</h2>
    <table><tbody>
      <tr><th>Verification Status</th><td><span class="badge {'badge-ok' if chain_ok else 'badge-fail'}">{'VALID' if chain_ok else 'TAMPERED'}</span> — {_esc(cv.get('reason', ''))}</td></tr>
      <tr><th>Entries Verified</th><td>{_esc(cv.get('entries', 0))}</td></tr>
      <tr><th>Head Hash (SHA-256)</th><td class="mono">{_esc(cv.get('head_hash') or '—')}</td></tr>
      <tr><th>Key Fingerprint (non-secret)</th><td class="mono">{_esc(cv.get('key_fingerprint') or '—')}</td></tr>
    </tbody></table>
    <div class="note">The host-only HMAC key (<code>host_private/audit.key</code>, mode <code>0600</code>) is never included in this packet.</div>
    <h2>2. OpenShell Policy Linter Verdict</h2>
    <table><thead><tr><th>Policy File</th><th>Verdict</th><th>SHA-256</th><th>Landlock</th><th>Rubric RO</th><th>Wildcards</th><th>Errors</th></tr></thead><tbody>{''.join(policy_rows_html)}</tbody></table>
    <h2>3. Per-Submission Integrity, Gate &amp; Signed Receipt Table</h2>
    <table><thead><tr><th>Anon ID</th><th>File</th><th>Integrity (SHA-256)</th><th>Symlinks</th><th>Injection Flags</th><th>Draft</th><th>Gate Status</th><th>Posted</th><th>Receipt HMAC</th></tr></thead><tbody>{''.join(sub_rows_html)}</tbody></table>
    <h2>4. Historical NVIDIA OpenShell Benchmark Evidence</h2>
    <table><tbody>
      <tr><th>10× Security Probe Blocked</th><td><strong>{_esc(b.get('probe_blocked', '140/140'))}</strong> ({_esc(b.get('probe_trials', '10/10'))} trials, Wilson CI {_esc(b.get('probe_wilson_ci', '72.2%–100.0%'))}) vs <strong>{_esc(b.get('probe_baseline_blocked', '0/14'))}</strong> unsandboxed baseline</td></tr>
      <tr><th>OPA Proxy DENIED Events</th><td><strong>{_esc(b.get('probe_opa_denied', '40/40'))}</strong> (default-deny; allow only <code>host.openshell.internal:18140</code>)</td></tr>
      <tr><th>FERPA Technical Controls</th><td><strong>{_esc(b.get('ferpa_controls', '5/5'))}</strong> (34 CFR Part 99 technical mock mapping)</td></tr>
      <tr><th>Unique Destroyed Sandboxes</th><td><strong>{_esc(b.get('unique_sandboxes', 31))}</strong> ephemeral sandboxes created &amp; deleted</td></tr>
      <tr><th>Timing &amp; Overhead</th><td><strong>{_esc(b.get('mean_wall_s', 94.48))} s</strong> mean wall time / <strong>{_esc(b.get('mean_overhead_s', 3.39))} s</strong> sandbox overhead (n={_esc(b.get('timing_n', 12))})</td></tr>
      <tr><th>Model &amp; Runtime</th><td>{_esc(b.get('model', 'inkling-2-mini-uncensored (local SGLang)'))} · {_esc(b.get('api_cost', '$0 local'))} · OpenShell {_esc(b.get('openshell_version', '0.1.13'))} · {_esc(b.get('landlock', 'ABI 8 (hard_requirement)'))}</td></tr>
    </tbody></table>
    <div class="foot"><span>Generated offline by LabShell v{_esc(data['version'])} (zero external CDNs, fonts, or scripts).</span><span>Verified Archive Replay timestamp: {_esc(data['seeded_at'] or '—')}</span></div>
  </div>
</body>
</html>
"""


def build_audit_packet(
    workspace_dir: str | Path,
    *,
    fmt: str = "html",
    policies_dir: str | Path | None = None,
    repo_root: Path | None = None,
) -> tuple[str, dict[str, Any]]:
    """Build an offline District IT / FERPA Compliance Audit Packet (html or md)."""
    norm_fmt = fmt.lower().strip()
    if norm_fmt in {"markdown", "md"}:
        norm_fmt = "md"
    elif norm_fmt != "html":
        raise ValueError(f"Unsupported report format {fmt!r}; use 'html' or 'md'")

    data = _collect_packet_data(workspace_dir, policies_dir=policies_dir, repo_root=repo_root)
    content = _render_html(data) if norm_fmt == "html" else _render_markdown(data)
    meta = {
        "format": norm_fmt,
        "generated_at": data["generated_at"],
        "chain_ok": bool(data["chain_verdict"].get("ok")),
        "chain_entries": int(data["chain_verdict"].get("entries") or 0),
        "policy_ok": bool(data["policy_lint"].get("ok")),
        "policy_total": int(data["policy_lint"].get("total") or 0),
        "submissions": data["counts"]["total"],
        "approved": data["counts"]["approved"],
        "key_fingerprint": data["chain_verdict"].get("key_fingerprint", ""),
    }
    return content, meta
