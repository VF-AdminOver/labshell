"""Offline localhost Teacher Review Dashboard HTTP server (Python stdlib only)."""
from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from . import REPO_ROOT, __version__
from .batch import (
    append_audit,
    load_state,
    read_audit,
    register_ingested_records,
    save_state,
    seed_demo_workspace,
    utc_now_iso,
)
from .export import build_canvas_csv
from .intake import IntakeError, IntakeStore
from .scanner import scan_text

UI_DIR = Path(__file__).resolve().parent / "ui"
MAX_BODY_BYTES = 12 * 1024 * 1024

STATIC_ALLOWLIST = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
}

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; "
        "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
    ),
}


def build_api_state(workspace_dir: Path, *, include_names: bool = False) -> dict[str, Any]:
    state = load_state(workspace_dir)
    crosswalk = IntakeStore(workspace_dir).load_crosswalk() if include_names else {}

    items_out: list[dict[str, Any]] = []
    counts = {
        "total": 0,
        "approved": 0,
        "pending": 0,
        "hold": 0,
        "awaiting_openshell": 0,
        "flagged": 0,
        "integrity_clean": 0,
        "tampered": 0,
    }
    for item in state.get("items", []):
        counts["total"] += 1
        st = str(item.get("status", "pending"))
        if st in counts:
            counts[st] += 1
        if (item.get("scan") or {}).get("flagged"):
            counts["flagged"] += 1
        if (item.get("integrity") or {}).get("ok", True):
            counts["integrity_clean"] += 1
        else:
            counts["tampered"] += 1

        copy_item = dict(item)
        if include_names:
            cw = crosswalk.get(item["id"], {})
            copy_item["display_name"] = cw.get("real_name") or item["id"]
            copy_item["display_email"] = cw.get("email") or ""
            copy_item["display_section"] = cw.get("section") or ""
        else:
            copy_item["display_name"] = item["id"]
            copy_item["display_email"] = ""
            copy_item["display_section"] = ""
        items_out.append(copy_item)

    return {
        "version": __version__,
        "workspace_mode": state.get("workspace_mode", "verified_archive_replay"),
        "include_names": include_names,
        "seeded_at": state.get("seeded_at"),
        "counts": counts,
        "benchmark_summary": state.get("benchmark_summary", {}),
        "rubric": state.get("rubric", {}),
        "false_positive_demo": state.get("false_positive_demo", {}),
        "items": items_out,
        "audit_tail": read_audit(workspace_dir, limit=25),
    }


def _make_handler(workspace_dir: Path, bound_port: int):
    class LabShellHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_headers(self, status: int, content_type: str, length: int, extra: dict[str, str] | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(length))
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            if extra:
                for k, v in extra.items():
                    self.send_header(k, v)
            self.end_headers()

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._send_headers(status, "application/json; charset=utf-8", len(raw))
            self.wfile.write(raw)

        def _send_text(self, status: int, text: str, content_type: str, extra: dict[str, str] | None = None) -> None:
            raw = text.encode("utf-8")
            self._send_headers(status, content_type, len(raw), extra)
            self.wfile.write(raw)

        def _read_json_body(self) -> dict[str, Any] | None:
            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                self._send_json(411, {"error": "Missing Content-Length"})
                return None
            try:
                length = int(raw_len)
            except ValueError:
                self._send_json(400, {"error": "Invalid Content-Length"})
                return None
            if length < 0 or length > MAX_BODY_BYTES:
                self._send_json(413, {"error": "Payload exceeds maximum size"})
                return None
            body = self.rfile.read(length) if length else b"{}"
            try:
                data = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"error": "Invalid JSON body"})
                return None
            if not isinstance(data, dict):
                self._send_json(400, {"error": "JSON body must be an object"})
                return None
            return data

        def _check_csrf(self) -> bool:
            if self.headers.get("X-LabShell-Request") != "1":
                self._send_json(403, {"error": "Missing required X-LabShell-Request: 1 header"})
                return False
            origin = self.headers.get("Origin")
            if origin:
                parsed = urlparse(origin)
                host_hdr = (self.headers.get("Host") or "").lower()
                origin_netloc = (parsed.netloc or "").lower()
                allowed = {
                    host_hdr,
                    f"127.0.0.1:{bound_port}",
                    f"localhost:{bound_port}",
                }
                if parsed.scheme != "http" or origin_netloc not in allowed:
                    self._send_json(403, {"error": "Origin mismatch rejected (CSRF protection)"})
                    return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if ".." in path or "\\" in path or "%2e" in path.lower() or "%2f" in path.lower():
                self._send_json(400, {"error": "Path traversal rejected"})
                return

            if path in STATIC_ALLOWLIST:
                fname, ctype = STATIC_ALLOWLIST[path]
                asset = (UI_DIR / fname).resolve()
                if asset.parent != UI_DIR.resolve() or not asset.exists():
                    self._send_json(404, {"error": "Asset not found"})
                    return
                raw = asset.read_bytes()
                self._send_headers(200, ctype, len(raw))
                self.wfile.write(raw)
                return

            if path == "/api/state":
                include_names = qs.get("include_names", ["0"])[0] in ("1", "true", "yes")
                self._send_json(200, build_api_state(workspace_dir, include_names=include_names))
                return

            if path == "/api/audit":
                self._send_json(200, {"entries": read_audit(workspace_dir, limit=200)})
                return

            if path == "/api/export":
                include_names = qs.get("include_names", ["0"])[0] in ("1", "true", "yes")
                csv_text, counts = build_canvas_csv(workspace_dir, include_names=include_names)
                append_audit(
                    workspace_dir,
                    "canvas_csv_exported",
                    {
                        "actor": "teacher",
                        "include_names": include_names,
                        **counts,
                    },
                )
                self._send_text(
                    200,
                    csv_text,
                    "text/csv; charset=utf-8",
                    {
                        "Content-Disposition": 'attachment; filename="labshell-canvas-gradebook.csv"',
                    },
                )
                return

            self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            if ".." in path or "\\" in path:
                self._send_json(400, {"error": "Path traversal rejected"})
                return
            if not self._check_csrf():
                return
            body = self._read_json_body()
            if body is None:
                return

            if path == "/api/scan":
                text = body.get("text")
                if not isinstance(text, str):
                    self._send_json(400, {"error": "Field 'text' must be a string"})
                    return
                res = scan_text(text, is_assistant_draft=bool(body.get("is_assistant_draft", False)))
                self._send_json(200, res.to_dict())
                return

            if path == "/api/review":
                self._handle_review(body)
                return

            if path == "/api/intake":
                self._handle_intake(body)
                return

            self._send_json(404, {"error": "Not found"})

        def _handle_review(self, body: dict[str, Any]) -> None:
            item_id = body.get("id")
            action = body.get("action")
            if not isinstance(item_id, str) or action not in {"approve", "hold", "pending", "save_draft", "reset"}:
                self._send_json(400, {"error": "Invalid 'id' or 'action'"})
                return

            state = load_state(workspace_dir)
            target = next((it for it in state["items"] if it["id"] == item_id), None)
            if target is None:
                self._send_json(404, {"error": f"Submission not found: {item_id}"})
                return

            if action == "reset":
                target["draft_score"] = target.get("original_draft_score")
                target["feedback"] = target.get("original_feedback", "")
                if target.get("source_mode") == "live_intake":
                    target["status"] = "hold" if (target.get("scan") or {}).get("flagged") else "awaiting_openshell"
                else:
                    target["status"] = "hold" if (target.get("scan") or {}).get("flagged") else "pending"
                target["reviewed_at"] = None
            else:
                if "score" in body:
                    raw_score = body["score"]
                    if raw_score is None or raw_score == "":
                        target["draft_score"] = None
                    else:
                        try:
                            sc = float(raw_score)
                        except (TypeError, ValueError):
                            self._send_json(400, {"error": "Score must be numeric between 0 and 10"})
                            return
                        if sc < 0.0 or sc > 10.0:
                            self._send_json(400, {"error": "Score must be between 0 and 10"})
                            return
                        target["draft_score"] = round(sc, 2)

                if "feedback" in body:
                    fb = body["feedback"]
                    if not isinstance(fb, str):
                        self._send_json(400, {"error": "Feedback must be a string"})
                        return
                    target["feedback"] = fb[:20000]

                if action == "approve":
                    if not (target.get("integrity") or {}).get("ok", True):
                        self._send_json(409, {"error": "Cannot approve a submission that failed integrity verification"})
                        return
                    if target.get("draft_score") is None:
                        self._send_json(400, {"error": "Enter a numeric score (0–10) before approving"})
                        return
                    target["status"] = "approved"
                    target["reviewed_at"] = utc_now_iso()
                elif action == "hold":
                    target["status"] = "hold"
                    target["reviewed_at"] = utc_now_iso()
                elif action == "pending":
                    target["status"] = "pending"
                    target["reviewed_at"] = None

            save_state(workspace_dir, state)
            audit_entry = append_audit(
                workspace_dir,
                f"review_{action}",
                {
                    "actor": "teacher",
                    "anon_id": item_id,
                    "status": target["status"],
                    "score": target["draft_score"],
                    "note": str(body.get("note") or "")[:300],
                },
            )
            self._send_json(200, {"ok": True, "item": target, "audit_entry": audit_entry})

        def _handle_intake(self, body: dict[str, Any]) -> None:
            filename = str(body.get("filename") or "pasted_report.md").strip()
            real_name = str(body.get("real_name") or "").strip()[:120]
            email = str(body.get("email") or "").strip()[:160]
            section = str(body.get("section") or "").strip()[:120]
            content_b64 = body.get("content_base64")
            raw_text = body.get("text")

            store = IntakeStore(workspace_dir)
            try:
                records = []
                if isinstance(content_b64, str) and content_b64.strip():
                    data = base64.b64decode(content_b64, validate=True)
                    if Path(filename).suffix.lower() == ".zip":
                        records = store.ingest_canvas_zip(data)
                    else:
                        records = [
                            store.ingest_bytes(
                                filename=filename,
                                data=data,
                                real_name=real_name,
                                email=email,
                                section=section,
                                source_type="ui_upload",
                            )
                        ]
                elif isinstance(raw_text, str) and raw_text.strip():
                    ext = Path(filename).suffix.lower() or ".md"
                    if ext not in {".md", ".txt"}:
                        filename = Path(filename).stem + ".md"
                        ext = ".md"
                    records = [
                        store.ingest_text(
                            original_filename=filename,
                            extension=ext,
                            text=raw_text,
                            real_name=real_name,
                            email=email,
                            section=section,
                            source_type="ui_paste",
                        )
                    ]
                else:
                    self._send_json(400, {"error": "Provide either pasted 'text' or base64 file content"})
                    return
            except (IntakeError, ValueError) as exc:
                self._send_json(400, {"error": str(exc)})
                return

            created = register_ingested_records(workspace_dir, records, actor="teacher")
            self._send_json(
                201,
                {
                    "ok": True,
                    "ingested_count": len(created),
                    "records": [r.to_dict() for r in records],
                    "items": created,
                    "privacy_note": "Real name/email stored strictly in host_private/crosswalk.json (mode 0600); never copied into staged/.",
                },
            )

    return LabShellHandler


def create_server(
    workspace_dir: Path,
    *,
    port: int = 8765,
    host: str = "127.0.0.1",
) -> ThreadingHTTPServer:
    if host not in {"127.0.0.1", "localhost"}:
        raise ValueError("LabShell dashboard binds strictly to loopback (127.0.0.1 / localhost)")
    if not (workspace_dir / "state.json").exists():
        seed_demo_workspace(workspace_dir, repo_root=REPO_ROOT)
    server = ThreadingHTTPServer((host, port), _make_handler(workspace_dir, port))
    actual_port = server.server_address[1]
    server.RequestHandlerClass = _make_handler(workspace_dir, actual_port)
    return server
