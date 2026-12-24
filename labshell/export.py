"""Canvas-ready Gradebook CSV exporter with strict human-in-the-loop approval gate."""
from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import Any

from .batch import load_state
from .intake import IntakeStore

CANVAS_HEADERS = [
    "Student",
    "ID",
    "SIS User ID",
    "SIS Login ID",
    "Section",
    "LabShell Status",
    "Draft Score",
    "Max Score",
    "Injection Flags",
    "Integrity",
    "Posted Score",
    "Teacher Comment",
]


def _csv_safe(value: object) -> str:
    """Guard against spreadsheet formula injection on text fields."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "@", "\t", "\r"):
        return "'" + text
    if text.startswith("-") and not text.replace(".", "", 1)[1:].isdigit():
        return "'" + text
    return text


def _fmt_score(score: float | int | None) -> str:
    if score is None:
        return ""
    val = float(score)
    if val.is_integer():
        return f"{val:.1f}"
    return f"{val:.2f}".rstrip("0").rstrip(".")


def build_canvas_csv(
    workspace_dir: str | Path,
    *,
    include_names: bool = False,
) -> tuple[str, dict[str, int]]:
    """Build Canvas gradebook CSV string from workspace state.

    Human-in-the-loop gate:
    ONLY items with status == 'approved', integrity.ok == True, and a numeric draft_score
    populate 'Posted Score'. All other rows leave 'Posted Score' blank with an explicit
    UNAPPROVED note in 'Teacher Comment'.
    """
    ws = Path(workspace_dir)
    state = load_state(ws)
    crosswalk = IntakeStore(ws).load_crosswalk() if include_names else {}

    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(CANVAS_HEADERS)

    counts = {"total": 0, "approved_posted": 0, "held_blank": 0}
    for item in state.get("items", []):
        counts["total"] += 1
        anon_id = str(item["id"])
        cw = crosswalk.get(anon_id, {}) if include_names else {}

        student_col = cw.get("real_name") or anon_id
        id_col = cw.get("canvas_id") or anon_id
        sis_user = cw.get("sis_user_id") or ""
        sis_login = cw.get("sis_login_id") or ""
        section = cw.get("section") or "AP/OnRamps Physics (Mock)"

        status = str(item.get("status", "pending"))
        integrity_obj: dict[str, Any] = item.get("integrity") or {}
        integrity_ok = bool(integrity_obj.get("ok", True))
        integrity_label = "CLEAN" if integrity_ok else "TAMPERED"
        scan_obj: dict[str, Any] = item.get("scan") or {}
        cats = scan_obj.get("categories") or []
        flag_str = "; ".join(cats) if cats else "none"

        draft_score = item.get("draft_score")
        max_score = item.get("max_score", 10.0)
        feedback_one_line = " ".join(str(item.get("feedback") or "").splitlines()).strip()

        can_post = (
            status == "approved"
            and integrity_ok
            and draft_score is not None
        )

        if can_post:
            posted_score = _fmt_score(draft_score)
            teacher_comment = _csv_safe(feedback_one_line[:400])
            counts["approved_posted"] += 1
        else:
            posted_score = ""
            if not integrity_ok:
                reason = "integrity check failed"
            elif status == "hold":
                reason = "security hold / manual review"
            elif status == "awaiting_openshell":
                reason = "awaiting OpenShell grading"
            elif draft_score is None:
                reason = "no draft score"
            else:
                reason = f"status={status}"
            teacher_comment = _csv_safe(f"UNAPPROVED - held for teacher review ({reason})")
            counts["held_blank"] += 1

        writer.writerow(
            [
                _csv_safe(student_col),
                _csv_safe(id_col),
                _csv_safe(sis_user),
                _csv_safe(sis_login),
                _csv_safe(section),
                _csv_safe(status),
                _fmt_score(draft_score),
                _fmt_score(max_score),
                _csv_safe(flag_str),
                integrity_label,
                posted_score,
                teacher_comment,
            ]
        )

    return buf.getvalue(), counts
