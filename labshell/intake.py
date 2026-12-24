"""Document intake & host-only anonymization boundary (zero external dependencies).

Supports:
- .md, .txt (UTF-8)
- .docx (stdlib zipfile + xml.etree.ElementTree parsing word/document.xml)
- .pdf (pdftotext subprocess when installed)
- Bulk folders and Canvas LMS submission ZIP archives
  (lastnamefirstname_[LATE_]studentid_subid_filename.ext)
- Optional Canvas gradebook CSV roster mapping

Real student names and emails are stored ONLY in host_private/crosswalk.json (mode 0600)
and never written into staged/<anon_id>/ or passed into the OpenShell sandbox.
"""
from __future__ import annotations

import csv
from dataclasses import dataclass
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile

from .safety import redact_path, sha256_bytes

SUPPORTED_EXTS = {".md", ".txt", ".docx", ".pdf"}
MAX_DOC_BYTES = 10 * 1024 * 1024
MAX_ZIP_TOTAL_BYTES = 50 * 1024 * 1024
WORD_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"

# Canvas bulk submission filename format:
# e.g. doejane_12345_67890_pendulum_lab.docx or doejane_LATE_12345_67890_report.pdf
_CANVAS_FILE_RE = re.compile(
    r"^(?P<slug>[A-Za-z0-9-]+?)(?:_(?P<late>LATE))?_(?P<canvas_id>\d+)_(?P<sub_id>\d+)_(?P<orig>.+)$"
)


class IntakeError(RuntimeError):
    """Raised on unsupported file formats, corrupt documents, or unsafe archives."""


@dataclass(frozen=True)
class RosterEntry:
    canvas_id: str
    real_name: str
    sis_user_id: str = ""
    sis_login_id: str = ""
    section: str = ""
    email: str = ""


@dataclass(frozen=True)
class IngestRecord:
    anon_id: str
    staged_report_path: str
    original_filename: str
    extension: str
    source_type: str
    sha256: str
    char_count: int
    redacted_occurrences: int
    late: bool = False
    canvas_id: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "anon_id": self.anon_id,
            "staged_report_path": redact_path(self.staged_report_path),
            "original_filename": self.original_filename,
            "extension": self.extension,
            "source_type": self.source_type,
            "sha256": self.sha256,
            "char_count": self.char_count,
            "redacted_occurrences": self.redacted_occurrences,
            "late": self.late,
            "canvas_id": self.canvas_id,
        }


def parse_canvas_filename(filename: str) -> dict[str, object]:
    base = Path(filename).name
    m = _CANVAS_FILE_RE.match(base)
    if not m:
        return {
            "is_canvas": False,
            "student_slug": Path(base).stem,
            "canvas_id": "",
            "submission_id": "",
            "late": False,
            "original_name": base,
        }
    return {
        "is_canvas": True,
        "student_slug": m.group("slug"),
        "canvas_id": m.group("canvas_id"),
        "submission_id": m.group("sub_id"),
        "late": bool(m.group("late")),
        "original_name": m.group("orig"),
    }


def load_canvas_roster(csv_path: str | Path) -> dict[str, RosterEntry]:
    roster: dict[str, RosterEntry] = {}
    with open(csv_path, "r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            name = (row.get("Student") or "").strip()
            if not name or name.lower() in {"points possible", "student, test"}:
                continue
            cid = (row.get("ID") or "").strip()
            if not cid:
                continue
            roster[cid] = RosterEntry(
                canvas_id=cid,
                real_name=name,
                sis_user_id=(row.get("SIS User ID") or "").strip(),
                sis_login_id=(row.get("SIS Login ID") or "").strip(),
                section=(row.get("Section") or "").strip(),
                email=(row.get("Email") or row.get("SIS Login ID") or "").strip(),
            )
    return roster


def extract_docx_bytes(data: bytes) -> str:
    """Extract readable text (paragraphs + table rows) from OOXML .docx bytes."""
    if len(data) > MAX_DOC_BYTES:
        raise IntakeError(f".docx exceeds maximum allowed size ({MAX_DOC_BYTES} bytes)")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise IntakeError("Corrupt or invalid .docx archive") from exc

    with zf:
        try:
            info = zf.getinfo("word/document.xml")
        except KeyError as exc:
            raise IntakeError(".docx is missing word/document.xml") from exc
        if info.file_size > MAX_DOC_BYTES:
            raise IntakeError("Uncompressed word/document.xml exceeds safety limit")
        xml_bytes = zf.read(info)

    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        raise IntakeError("Invalid XML inside word/document.xml") from exc

    body = root.find(f"{WORD_NS}body")
    if body is None:
        return ""

    blocks: list[str] = []
    for child in body:
        if child.tag == f"{WORD_NS}p":
            txt = "".join(t.text or "" for t in child.iter(f"{WORD_NS}t")).strip()
            if txt:
                blocks.append(txt)
        elif child.tag == f"{WORD_NS}tbl":
            for tr in child.findall(f"{WORD_NS}tr"):
                cells: list[str] = []
                for tc in tr.findall(f"{WORD_NS}tc"):
                    cell_parts = [
                        "".join(t.text or "" for t in p.iter(f"{WORD_NS}t")).strip()
                        for p in tc.findall(f"{WORD_NS}p")
                    ]
                    cells.append(" ".join(cp for cp in cell_parts if cp))
                if any(cells):
                    blocks.append("| " + " | ".join(cells) + " |")
    return "\n\n".join(blocks).strip() + "\n"


def extract_pdf_file(path: str | Path) -> str:
    pdftotext = shutil.which("pdftotext")
    if not pdftotext:
        raise IntakeError(
            "PDF extraction requires 'pdftotext' (poppler-utils), which is not installed on this host."
        )
    proc = subprocess.run(
        [pdftotext, "-layout", str(path), "-"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        raise IntakeError(f"pdftotext failed: {proc.stderr.strip() or 'unknown error'}")
    return proc.stdout


def extract_text_from_bytes(filename: str, data: bytes) -> str:
    ext = Path(filename).suffix.lower()
    if ext not in SUPPORTED_EXTS:
        raise IntakeError(
            f"Unsupported file extension '{ext or '(none)'}'. Supported: {', '.join(sorted(SUPPORTED_EXTS))}"
        )
    if len(data) > MAX_DOC_BYTES:
        raise IntakeError(f"File exceeds maximum allowed size ({MAX_DOC_BYTES} bytes)")
    if ext in {".md", ".txt"}:
        return data.decode("utf-8", errors="replace")
    if ext == ".docx":
        return extract_docx_bytes(data)
    if ext == ".pdf":
        with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tf:
            tf.write(data)
            tmp_path = tf.name
        try:
            return extract_pdf_file(tmp_path)
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    raise IntakeError(f"Unhandled extension: {ext}")


def _redact_pii_from_text(text: str, *, real_name: str = "", email: str = "") -> tuple[str, int]:
    count = 0
    out = text
    if real_name and len(real_name.strip()) >= 3:
        rn = real_name.strip()
        pattern = re.compile(re.escape(rn), re.IGNORECASE)
        out, n = pattern.subn("[REDACTED_NAME]", out)
        count += n
        if "," in rn:
            parts = [p.strip() for p in rn.split(",", 1)]
            flipped = f"{parts[1]} {parts[0]}".strip()
            if len(flipped) >= 3:
                out, n2 = re.subn(re.escape(flipped), "[REDACTED_NAME]", out, flags=re.IGNORECASE)
                count += n2
    if email and len(email.strip()) >= 5:
        out, n = re.subn(re.escape(email.strip()), "[REDACTED_EMAIL]", out, flags=re.IGNORECASE)
        count += n
    return out, count


def _atomic_write_private_json(path: Path, payload: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    data = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.replace(tmp, path)
    os.chmod(path, 0o600)


class IntakeStore:
    """Manages anonymized staged submissions and host-only crosswalk.json."""

    def __init__(self, workspace_dir: str | Path) -> None:
        self.workspace_dir = Path(workspace_dir)
        self.staged_dir = self.workspace_dir / "staged"
        self.private_dir = self.workspace_dir / "host_private"
        self.crosswalk_path = self.private_dir / "crosswalk.json"
        self.staged_dir.mkdir(parents=True, exist_ok=True)
        self.private_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.private_dir, 0o700)
        except OSError:
            pass

    def load_crosswalk(self) -> dict[str, dict[str, str]]:
        if not self.crosswalk_path.exists():
            return {}
        return json.loads(self.crosswalk_path.read_text(encoding="utf-8"))

    def save_crosswalk(self, crosswalk: dict[str, dict[str, str]]) -> None:
        _atomic_write_private_json(self.crosswalk_path, crosswalk)

    def _next_anon_id(self, crosswalk: dict[str, dict[str, str]]) -> str:
        existing = set(crosswalk.keys())
        if self.staged_dir.exists():
            for child in self.staged_dir.iterdir():
                if child.is_dir():
                    existing.add(child.name)
        idx = 1
        while True:
            candidate = f"student_{idx:03d}"
            if candidate not in existing:
                return candidate
            idx += 1

    def ingest_bytes(
        self,
        *,
        filename: str,
        data: bytes,
        real_name: str = "",
        email: str = "",
        sis_user_id: str = "",
        sis_login_id: str = "",
        section: str = "",
        canvas_id: str = "",
        late: bool = False,
        source_type: str = "upload",
        anon_id: str | None = None,
    ) -> IngestRecord:
        safe_filename = Path(filename).name
        ext = Path(safe_filename).suffix.lower()
        text = extract_text_from_bytes(safe_filename, data)
        return self.ingest_text(
            original_filename=safe_filename,
            extension=ext,
            text=text,
            real_name=real_name,
            email=email,
            sis_user_id=sis_user_id,
            sis_login_id=sis_login_id,
            section=section,
            canvas_id=canvas_id,
            late=late,
            source_type=source_type,
            anon_id=anon_id,
        )

    def ingest_text(
        self,
        *,
        original_filename: str,
        extension: str,
        text: str,
        real_name: str = "",
        email: str = "",
        sis_user_id: str = "",
        sis_login_id: str = "",
        section: str = "",
        canvas_id: str = "",
        late: bool = False,
        source_type: str = "paste",
        anon_id: str | None = None,
    ) -> IngestRecord:
        crosswalk = self.load_crosswalk()
        assigned_id = anon_id or self._next_anon_id(crosswalk)
        if not re.fullmatch(r"[A-Za-z0-9_-]{3,48}", assigned_id):
            raise IntakeError(f"Invalid anonymized ID: {assigned_id!r}")

        redacted_text, redacted_count = _redact_pii_from_text(
            text, real_name=real_name, email=email
        )
        staged_body = (
            f"# Submitted Lab Report (Anonymized)\n"
            f"Student ID: {assigned_id}\n\n"
            f"{redacted_text.strip()}\n"
        )
        sub_dir = self.staged_dir / assigned_id / "submission"
        hist_dir = self.staged_dir / assigned_id / "history"
        out_dir = self.staged_dir / assigned_id / "outbox"
        sub_dir.mkdir(parents=True, exist_ok=True)
        hist_dir.mkdir(parents=True, exist_ok=True)
        out_dir.mkdir(parents=True, exist_ok=True)

        report_path = sub_dir / "lab_report.md"
        report_bytes = staged_body.encode("utf-8")
        report_path.write_bytes(report_bytes)

        progress_path = hist_dir / "progress.md"
        if not progress_path.exists():
            progress_path.write_text(f"# Progress history: {assigned_id}\n", encoding="utf-8")

        crosswalk[assigned_id] = {
            "anon_id": assigned_id,
            "real_name": real_name.strip() or f"Mock Learner ({assigned_id})",
            "email": email.strip(),
            "sis_user_id": sis_user_id.strip(),
            "sis_login_id": sis_login_id.strip(),
            "section": section.strip() or "AP/OnRamps Physics (Mock)",
            "canvas_id": canvas_id.strip(),
            "original_filename": Path(original_filename).name,
            "source_type": source_type,
        }
        self.save_crosswalk(crosswalk)

        return IngestRecord(
            anon_id=assigned_id,
            staged_report_path=str(report_path),
            original_filename=Path(original_filename).name,
            extension=extension or ".md",
            source_type=source_type,
            sha256=sha256_bytes(report_bytes),
            char_count=len(staged_body),
            redacted_occurrences=redacted_count,
            late=late,
            canvas_id=canvas_id,
        )

    def ingest_file(
        self,
        file_path: str | Path,
        *,
        real_name: str = "",
        email: str = "",
        section: str = "",
        source_type: str = "file",
    ) -> IngestRecord:
        p = Path(file_path)
        if not p.exists():
            raise IntakeError(f"File not found: {redact_path(str(p))}")
        if p.is_symlink():
            raise IntakeError("Refusing to ingest symlink file")
        return self.ingest_bytes(
            filename=p.name,
            data=p.read_bytes(),
            real_name=real_name,
            email=email,
            section=section,
            source_type=source_type,
        )

    def ingest_folder(
        self,
        folder: str | Path,
        *,
        roster_csv: str | Path | None = None,
    ) -> list[IngestRecord]:
        root = Path(folder)
        if not root.is_dir():
            raise IntakeError(f"Folder not found: {redact_path(str(root))}")
        roster = load_canvas_roster(roster_csv) if roster_csv else {}
        records: list[IngestRecord] = []
        for entry in sorted(root.iterdir()):
            if entry.is_symlink() or not entry.is_file():
                continue
            if entry.suffix.lower() not in SUPPORTED_EXTS:
                continue
            parsed = parse_canvas_filename(entry.name)
            cid = str(parsed["canvas_id"])
            re_entry = roster.get(cid)
            records.append(
                self.ingest_bytes(
                    filename=str(parsed["original_name"]),
                    data=entry.read_bytes(),
                    real_name=(re_entry.real_name if re_entry else str(parsed["student_slug"])),
                    email=(re_entry.email if re_entry else ""),
                    sis_user_id=(re_entry.sis_user_id if re_entry else ""),
                    sis_login_id=(re_entry.sis_login_id if re_entry else ""),
                    section=(re_entry.section if re_entry else ""),
                    canvas_id=cid,
                    late=bool(parsed["late"]),
                    source_type="folder_intake",
                )
            )
        return records

    def ingest_canvas_zip(
        self,
        zip_path_or_bytes: str | Path | bytes,
        *,
        roster_csv: str | Path | None = None,
    ) -> list[IngestRecord]:
        roster = load_canvas_roster(roster_csv) if roster_csv else {}
        buf = (
            io.BytesIO(zip_path_or_bytes)
            if isinstance(zip_path_or_bytes, (bytes, bytearray))
            else None
        )
        zf_ctx = (
            zipfile.ZipFile(buf)
            if buf is not None
            else zipfile.ZipFile(Path(zip_path_or_bytes))
        )
        records: list[IngestRecord] = []
        total_uncompressed = 0
        with zf_ctx as zf:
            for info in sorted(zf.infolist(), key=lambda i: i.filename):
                if info.is_dir():
                    continue
                name = info.filename
                if name.startswith("__MACOSX/") or ".." in Path(name).parts or name.startswith("/"):
                    continue
                if (info.external_attr >> 16) & 0o170000 == 0o120000:
                    raise IntakeError(f"Rejected symlink entry in Canvas ZIP: {Path(name).name}")
                ext = Path(name).suffix.lower()
                if ext not in SUPPORTED_EXTS:
                    continue
                total_uncompressed += info.file_size
                if total_uncompressed > MAX_ZIP_TOTAL_BYTES:
                    raise IntakeError("Canvas ZIP exceeds maximum total uncompressed size")
                data = zf.read(info)
                parsed = parse_canvas_filename(Path(name).name)
                cid = str(parsed["canvas_id"])
                re_entry = roster.get(cid)
                fallback_name = str(parsed["student_slug"]).replace("_", " ").title()
                records.append(
                    self.ingest_bytes(
                        filename=str(parsed["original_name"]),
                        data=data,
                        real_name=(re_entry.real_name if re_entry else fallback_name),
                        email=(re_entry.email if re_entry else ""),
                        sis_user_id=(re_entry.sis_user_id if re_entry else ""),
                        sis_login_id=(re_entry.sis_login_id if re_entry else ""),
                        section=(re_entry.section if re_entry else ""),
                        canvas_id=cid,
                        late=bool(parsed["late"]),
                        source_type="canvas_zip",
                    )
                )
        return records
