"""Tamper-evident HMAC-SHA256 hash-chained audit ledger and signed run receipts.

Zero external dependencies — Python 3 standard library only.
Host-only HMAC key lives at host_private/audit.key (mode 0600) and is never
staged into any sandbox or exported into audit packets.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import threading
from typing import Any

from .safety import redact_path

AUDIT_KEY_REL = Path("host_private") / "audit.key"
AUDIT_LOG_NAME = "audit_log.jsonl"
GENESIS_HASH = "GENESIS"

_REQUIRED_CHAIN_FIELDS = (
    "seq",
    "timestamp",
    "event",
    "actor",
    "subject_id",
    "details",
    "prev_hash",
    "entry_hash",
    "hmac",
)

_RECEIPT_FIELDS = (
    "anon_id",
    "submission_name",
    "submission_sha256_before",
    "submission_sha256_after",
    "policy_sha256",
    "sandbox_id",
    "opa_denied_count",
    "integrity_ok",
    "symlinks_rejected",
    "teacher_status",
    "posted_score",
    "source_mode",
    "signed_at",
)

_WRITE_LOCK = threading.Lock()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _canonical_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _hmac_hex(key: bytes, message: str) -> str:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()


def key_path_for(workspace_dir: str | Path) -> Path:
    return Path(workspace_dir) / AUDIT_KEY_REL


def ledger_path_for(workspace_dir: str | Path) -> Path:
    return Path(workspace_dir) / AUDIT_LOG_NAME


def key_fingerprint(key: bytes) -> str:
    """Return a short non-secret SHA-256 fingerprint of the HMAC key."""
    return hashlib.sha256(key).hexdigest()[:16]


def _read_key_bytes(key_path: Path) -> bytes:
    raw = key_path.read_bytes().strip()
    if len(raw) == 64:
        try:
            return bytes.fromhex(raw.decode("ascii"))
        except (UnicodeDecodeError, ValueError):
            pass
    if len(raw) >= 16:
        return raw
    raise ValueError(f"Invalid audit key length at {redact_path(str(key_path))}")


def load_or_create_key(workspace_dir: str | Path, *, key_path: str | Path | None = None) -> bytes:
    """Load the host-only HMAC key, or create a fresh 32-byte key (mode 0600)."""
    kp = Path(key_path) if key_path else key_path_for(workspace_dir)
    if kp.exists():
        return _read_key_bytes(kp)

    kp.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(kp.parent, 0o700)
    except OSError:
        pass

    secret = secrets.token_bytes(32)
    encoded = (secret.hex() + "\n").encode("ascii")
    try:
        fd = os.open(kp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return _read_key_bytes(kp)
    try:
        os.write(fd, encoded)
    finally:
        os.close(fd)
    try:
        os.chmod(kp, 0o600)
    except OSError:
        pass
    return secret


def _entry_body(record: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in record.items() if k not in ("entry_hash", "hmac")}


def append_chained_event(
    workspace_dir: str | Path,
    event: str,
    *,
    actor: str = "system",
    subject_id: str = "",
    details: dict[str, Any] | None = None,
    timestamp: str | None = None,
    key_path: str | Path | None = None,
) -> dict[str, Any]:
    """Append an HMAC-SHA256 hash-chained record to audit_log.jsonl."""
    ws = Path(workspace_dir)
    ws.mkdir(parents=True, exist_ok=True)
    log_path = ledger_path_for(ws)
    with _WRITE_LOCK:
        key = load_or_create_key(ws, key_path=key_path)
        seq = 0
        prev_hash = GENESIS_HASH
        if log_path.exists():
            lines = [ln.strip() for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            if lines:
                seq = len(lines)
                try:
                    last = json.loads(lines[-1])
                except json.JSONDecodeError:
                    prev_hash = _sha256_hex(lines[-1])
                else:
                    if isinstance(last, dict) and isinstance(last.get("entry_hash"), str) and last["entry_hash"]:
                        prev_hash = last["entry_hash"]
                    else:
                        prev_hash = _sha256_hex(lines[-1])

        record: dict[str, Any] = {
            "seq": seq,
            "timestamp": timestamp or _utc_now_iso(),
            "event": str(event),
            "actor": str(actor or "system"),
            "subject_id": str(subject_id or ""),
            "details": dict(details) if isinstance(details, dict) else {},
            "prev_hash": prev_hash,
        }
        entry_hash = _sha256_hex(_canonical_json(record))
        record["entry_hash"] = entry_hash
        record["hmac"] = _hmac_hex(key, entry_hash)

        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
    return record


def read_ledger_entries(workspace_dir: str | Path, *, limit: int = 200) -> list[dict[str, Any]]:
    """Read newest-first audit ledger records, accepting both chained v3 and legacy JSONL lines."""
    log_path = ledger_path_for(workspace_dir)
    if not log_path.exists():
        return []
    rows: list[dict[str, Any]] = []
    for line in log_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            rows.append(obj)
    return list(reversed(rows[-limit:]))


def verify_chain(
    ledger_path: str | Path,
    key_path: str | Path,
    *,
    expected_head: str | None = None,
    expected_count: int | None = None,
) -> dict[str, Any]:
    """Verify full integrity & HMAC authenticity of an audit_log.jsonl ledger.

    Detects: 1-byte edits, deleted entries, inserted entries, reordered entries,
    legacy unchained entries, missing/swapped keys, and optional head/count truncation.
    """
    lp = Path(ledger_path)
    kp = Path(key_path)
    verified_at = _utc_now_iso()

    if not kp.exists():
        return {
            "ok": False,
            "entries": 0,
            "broken_seq": None,
            "reason": f"Missing HMAC audit key: {redact_path(str(kp))}",
            "head_hash": "",
            "key_fingerprint": "",
            "verified_at": verified_at,
        }
    try:
        key = _read_key_bytes(kp)
    except Exception as exc:
        return {
            "ok": False,
            "entries": 0,
            "broken_seq": None,
            "reason": f"Unreadable HMAC audit key: {exc}",
            "head_hash": "",
            "key_fingerprint": "",
            "verified_at": verified_at,
        }
    fp = key_fingerprint(key)

    if not lp.exists():
        ok = (expected_count in (None, 0)) and (expected_head in (None, GENESIS_HASH))
        return {
            "ok": ok,
            "entries": 0,
            "broken_seq": None if ok else 0,
            "reason": "Empty ledger (0 entries)" if ok else "Ledger missing compared to expected head/count",
            "head_hash": GENESIS_HASH,
            "key_fingerprint": fp,
            "verified_at": verified_at,
        }

    raw_lines = lp.read_text(encoding="utf-8").splitlines()
    expected_seq = 0
    expected_prev = GENESIS_HASH
    last_hash = GENESIS_HASH
    count = 0

    for line_no, raw_line in enumerate(raw_lines, 1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            entry = json.loads(stripped)
        except json.JSONDecodeError as exc:
            return {
                "ok": False,
                "entries": count,
                "broken_seq": expected_seq,
                "reason": f"Malformed JSON at line {line_no}: {exc.msg}",
                "head_hash": last_hash,
                "key_fingerprint": fp,
                "verified_at": verified_at,
            }
        if not isinstance(entry, dict):
            return {
                "ok": False,
                "entries": count,
                "broken_seq": expected_seq,
                "reason": f"Line {line_no} is not a JSON object",
                "head_hash": last_hash,
                "key_fingerprint": fp,
                "verified_at": verified_at,
            }

        missing = [f for f in _REQUIRED_CHAIN_FIELDS if f not in entry]
        if missing:
            return {
                "ok": False,
                "entries": count,
                "broken_seq": expected_seq,
                "reason": f"Missing chained audit field(s) {missing} at line {line_no} (legacy or stripped entry)",
                "head_hash": last_hash,
                "key_fingerprint": fp,
                "verified_at": verified_at,
            }

        if not isinstance(entry["seq"], int) or isinstance(entry["seq"], bool) or entry["seq"] != expected_seq:
            return {
                "ok": False,
                "entries": count,
                "broken_seq": expected_seq,
                "reason": f"Sequence mismatch at line {line_no}: expected seq {expected_seq}, got {entry['seq']!r} (deletion, insertion, or reorder)",
                "head_hash": last_hash,
                "key_fingerprint": fp,
                "verified_at": verified_at,
            }

        if entry["prev_hash"] != expected_prev:
            return {
                "ok": False,
                "entries": count,
                "broken_seq": expected_seq,
                "reason": f"Broken prev_hash chain at seq {expected_seq} (expected {expected_prev[:12]}..., got {str(entry['prev_hash'])[:12]}...)",
                "head_hash": last_hash,
                "key_fingerprint": fp,
                "verified_at": verified_at,
            }

        computed_hash = _sha256_hex(_canonical_json(_entry_body(entry)))
        if not isinstance(entry["entry_hash"], str) or not hmac.compare_digest(computed_hash, entry["entry_hash"]):
            return {
                "ok": False,
                "entries": count,
                "broken_seq": expected_seq,
                "reason": f"entry_hash mismatch at seq {expected_seq} (payload modified after write)",
                "head_hash": last_hash,
                "key_fingerprint": fp,
                "verified_at": verified_at,
            }

        computed_hmac = _hmac_hex(key, entry["entry_hash"])
        if not isinstance(entry["hmac"], str) or not hmac.compare_digest(computed_hmac, entry["hmac"]):
            return {
                "ok": False,
                "entries": count,
                "broken_seq": expected_seq,
                "reason": f"HMAC-SHA256 mismatch at seq {expected_seq} (swapped key or forged hash)",
                "head_hash": last_hash,
                "key_fingerprint": fp,
                "verified_at": verified_at,
            }

        last_hash = entry["entry_hash"]
        expected_prev = last_hash
        expected_seq += 1
        count += 1

    if expected_count is not None and count != expected_count:
        return {
            "ok": False,
            "entries": count,
            "broken_seq": count,
            "reason": f"Entry count mismatch: expected {expected_count}, found {count} (truncation or append)",
            "head_hash": last_hash,
            "key_fingerprint": fp,
            "verified_at": verified_at,
        }

    if expected_head is not None and not hmac.compare_digest(last_hash, expected_head):
        return {
            "ok": False,
            "entries": count,
            "broken_seq": max(0, count - 1),
            "reason": f"Head hash mismatch: expected {expected_head[:12]}..., got {last_hash[:12]}...",
            "head_hash": last_hash,
            "key_fingerprint": fp,
            "verified_at": verified_at,
        }

    return {
        "ok": True,
        "entries": count,
        "broken_seq": None,
        "reason": f"All {count} entries intact and HMAC-SHA256 verified",
        "head_hash": last_hash,
        "key_fingerprint": fp,
        "verified_at": verified_at,
    }


def sign_receipt(run_meta: dict[str, Any], key_path: str | Path) -> dict[str, Any]:
    """Create an HMAC-SHA256 signed Grading Run Receipt binding hashes, policy, and gate state."""
    kp = Path(key_path)
    key = _read_key_bytes(kp)
    payload: dict[str, Any] = {
        "anon_id": str(run_meta.get("anon_id") or ""),
        "submission_name": str(run_meta.get("submission_name") or ""),
        "submission_sha256_before": str(run_meta.get("submission_sha256_before") or ""),
        "submission_sha256_after": str(run_meta.get("submission_sha256_after") or ""),
        "policy_sha256": str(run_meta.get("policy_sha256") or ""),
        "sandbox_id": str(run_meta.get("sandbox_id") or ""),
        "opa_denied_count": int(run_meta.get("opa_denied_count") or 0),
        "integrity_ok": bool(run_meta.get("integrity_ok", True)),
        "symlinks_rejected": int(run_meta.get("symlinks_rejected") or 0),
        "teacher_status": str(run_meta.get("teacher_status") or "pending"),
        "posted_score": run_meta.get("posted_score", None),
        "source_mode": str(run_meta.get("source_mode") or "verified_archive_replay"),
        "signed_at": str(run_meta.get("signed_at") or _utc_now_iso()),
    }
    receipt_hash = _sha256_hex(_canonical_json(payload))
    receipt_hmac = _hmac_hex(key, receipt_hash)
    return {
        **payload,
        "receipt_hash": receipt_hash,
        "receipt_hmac": receipt_hmac,
        "key_fingerprint": key_fingerprint(key),
    }


def verify_receipt(receipt: dict[str, Any], key_path: str | Path) -> dict[str, Any]:
    """Verify an HMAC-SHA256 signed Grading Run Receipt."""
    kp = Path(key_path)
    if not kp.exists():
        return {"ok": False, "reason": "Missing HMAC audit key", "key_fingerprint": ""}
    key = _read_key_bytes(kp)
    fp = key_fingerprint(key)
    missing = [f for f in (*_RECEIPT_FIELDS, "receipt_hash", "receipt_hmac") if f not in receipt]
    if missing:
        return {"ok": False, "reason": f"Missing receipt field(s): {missing}", "key_fingerprint": fp}
    payload = {f: receipt[f] for f in _RECEIPT_FIELDS}
    computed_hash = _sha256_hex(_canonical_json(payload))
    if not hmac.compare_digest(computed_hash, str(receipt["receipt_hash"])):
        return {"ok": False, "reason": "receipt_hash mismatch (receipt modified)", "key_fingerprint": fp}
    computed_hmac = _hmac_hex(key, computed_hash)
    if not hmac.compare_digest(computed_hmac, str(receipt["receipt_hmac"])):
        return {"ok": False, "reason": "receipt_hmac mismatch (swapped key or forged receipt)", "key_fingerprint": fp}
    return {"ok": True, "reason": "Receipt hash and HMAC-SHA256 verified", "key_fingerprint": fp}
