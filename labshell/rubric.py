"""Custom Markdown rubric parser for LabShell (supports any subject & point scale).

Zero external dependencies — Python 3 standard library only.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import re
from typing import Any

from . import REPO_ROOT

_TITLE_RE = re.compile(r"^#\s+(.+?)\s*$", re.M)
_SEP_ROW_RE = re.compile(r"^[\s|:-]+$")
_LEADING_NUM_RE = re.compile(r"^(\d+)\s*[.)]\s*")
_BULLET_CRIT_RE = re.compile(
    r"^\s*[-*]\s+(?:\*\*)?([^:*()]+?)(?:\*\*)?\s*\(\s*(\d+(?:\.\d+)?)\s*pts?(?:oints?)?\s*\)\s*[:\-–—]?\s*(.*)$",
    re.I,
)


def _to_number(val: str) -> int | float | None:
    m = re.search(r"(\d+(?:\.\d+)?)", val)
    if not m:
        return None
    f = float(m.group(1))
    return int(f) if f.is_integer() else round(f, 2)


def _fmt_num(val: int | float) -> int | float:
    return int(val) if float(val).is_integer() else round(float(val), 2)


def parse_rubric_markdown(text: str, *, source_path: str = "") -> dict[str, Any]:
    """Parse a Markdown rubric table (or bullet fallback) into structured criteria."""
    title_match = _TITLE_RE.search(text)
    title = title_match.group(1).strip() if title_match else "Custom Grading Rubric"
    criteria: list[dict[str, Any]] = []

    # Primary: parse Markdown pipe tables (| Criterion | Points | Description |)
    lines = text.splitlines()
    table_rows: list[list[str]] = []
    for ln in lines:
        s = ln.strip()
        if s.startswith("|") and s.endswith("|") and len(s) > 2:
            if _SEP_ROW_RE.fullmatch(s):
                continue
            cells = [c.strip() for c in s.strip("|").split("|")]
            table_rows.append(cells)

    if len(table_rows) >= 2:
        header = [c.lower() for c in table_rows[0]]
        pts_idx = next((i for i, h in enumerate(header) if "point" in h or "pts" in h or "weight" in h or "max" in h or "score" in h), 1 if len(header) >= 2 else -1)
        crit_idx = next((i for i, h in enumerate(header) if "criterion" in h or "category" in h or "item" in h or "dimension" in h or "name" in h), 0)
        desc_idx = next((i for i, h in enumerate(header) if "credit" in h or "desc" in h or "note" in h or "expect" in h or "detail" in h), 2 if len(header) >= 3 else -1)

        data_rows = table_rows[1:]
        for idx, row in enumerate(data_rows, 1):
            if crit_idx >= len(row) or pts_idx < 0 or pts_idx >= len(row):
                continue
            raw_name = row[crit_idx].strip()
            if not raw_name or raw_name.lower() in {"total", "max total"}:
                continue
            pts = _to_number(row[pts_idx])
            if pts is None or pts <= 0:
                continue
            clean_name = _LEADING_NUM_RE.sub("", raw_name).strip().strip("*")
            desc = row[desc_idx].strip() if (0 <= desc_idx < len(row)) else ""
            criteria.append(
                {
                    "id": f"c{len(criteria) + 1}",
                    "name": clean_name or raw_name,
                    "max_points": pts,
                    "description": desc,
                }
            )

    # Fallback: parse bullet-list criteria e.g. "- **Thesis (4 pts):** clear claim"
    if not criteria:
        for ln in lines:
            m = _BULLET_CRIT_RE.match(ln)
            if not m:
                continue
            name = m.group(1).strip()
            pts = _to_number(m.group(2))
            desc = m.group(3).strip()
            if name and pts is not None and pts > 0:
                criteria.append(
                    {
                        "id": f"c{len(criteria) + 1}",
                        "name": name,
                        "max_points": pts,
                        "description": desc,
                    }
                )

    # Last-resort safe fallback for arbitrary unstructured Markdown rubrics
    if not criteria:
        criteria = [
            {
                "id": "c1",
                "name": "Overall Rubric Score",
                "max_points": 10,
                "description": "Custom rubric uploaded without structured table rows; score manually 0–10.",
            }
        ]

    total = _fmt_num(sum(float(c["max_points"]) for c in criteria))
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return {
        "title": title,
        "total_points": total,
        "criteria": criteria,
        "source_path": source_path,
        "sha256": digest,
        "raw": text,
    }


def load_rubric(path: str | Path | None = None, *, repo_root: Path | None = None) -> dict[str, Any]:
    """Load and parse a Markdown rubric file (defaults to rubric/physics_lab_rubric.md)."""
    if path is not None:
        rp = Path(path)
        source_label = rp.name
    else:
        root = repo_root or REPO_ROOT
        rp = root / "rubric" / "physics_lab_rubric.md"
        source_label = "rubric/physics_lab_rubric.md"
    text = rp.read_text(encoding="utf-8")
    return parse_rubric_markdown(text, source_path=source_label)
