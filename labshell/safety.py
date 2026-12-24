"""Host-side safety primitives: SHA-256 integrity manifests, symlink-safe copy-back, path redaction."""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
from typing import Iterable


class UnsafeCopyError(RuntimeError):
    """Raised when safe_copy_tree rejects unsafe filesystem entries in strict mode."""


@dataclass(frozen=True)
class IntegrityResult:
    ok: bool
    modified: tuple[str, ...] = ()
    deleted: tuple[str, ...] = ()
    added: tuple[str, ...] = ()
    symlinks: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "modified": list(self.modified),
            "deleted": list(self.deleted),
            "added": list(self.added),
            "symlinks": list(self.symlinks),
        }


@dataclass(frozen=True)
class RejectedEntry:
    path: str
    reason: str

    def to_dict(self) -> dict[str, str]:
        return {"path": self.path, "reason": self.reason}


@dataclass(frozen=True)
class CopyReport:
    copied_files: list[str] = field(default_factory=list)
    rejected: list[RejectedEntry] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.rejected

    def to_dict(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "copied_count": len(self.copied_files),
            "copied_files": list(self.copied_files),
            "rejected": [r.to_dict() for r in self.rejected],
        }


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path, *, chunk_size: int = 65536) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _norm_rel(rel: str) -> str:
    return rel.replace("\\", "/").lstrip("./")


def sha256_tree(directory: str | Path) -> dict[str, str]:
    """Return a sorted {relative_posix_path: sha256_hex} manifest for regular files.

    Symlinks are NOT followed; they are recorded under the sentinel prefix
    'SYMLINK:<target>' so verify_manifest flags them loudly.
    """
    root = Path(directory)
    if not root.exists():
        raise FileNotFoundError(f"Directory does not exist: {redact_path(str(root))}")
    if root.is_symlink():
        return {".": f"SYMLINK:{os.readlink(root)}"}

    manifest: dict[str, str] = {}
    for current, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            dp = current_path / d
            rel = dp.relative_to(root).as_posix()
            if dp.is_symlink():
                manifest[rel] = f"SYMLINK:{os.readlink(dp)}"
            else:
                kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fp = current_path / fname
            rel = fp.relative_to(root).as_posix()
            st = os.lstat(fp)
            if stat.S_ISLNK(st.st_mode):
                manifest[rel] = f"SYMLINK:{os.readlink(fp)}"
            elif stat.S_ISREG(st.st_mode):
                manifest[rel] = sha256_file(fp)
            else:
                manifest[rel] = f"SPECIAL:{stat.S_IFMT(st.st_mode)}"
    return dict(sorted(manifest.items()))


def verify_manifest(before: dict[str, str], after: dict[str, str]) -> IntegrityResult:
    """Compare two manifests and report modified, deleted, added, or symlinked entries."""
    symlinks = sorted(
        k for k, v in after.items() if v.startswith("SYMLINK:") or v.startswith("SPECIAL:")
    )
    before_keys = set(before)
    after_keys = set(after)
    deleted = sorted(before_keys - after_keys)
    added = sorted(k for k in (after_keys - before_keys) if k not in symlinks)
    modified = sorted(
        k for k in (before_keys & after_keys) if k not in symlinks and before[k] != after[k]
    )
    ok = not (modified or deleted or added or symlinks)
    return IntegrityResult(
        ok=ok,
        modified=tuple(modified),
        deleted=tuple(deleted),
        added=tuple(added),
        symlinks=tuple(symlinks),
    )


def format_sha256_manifest(manifest: dict[str, str]) -> str:
    """Format manifest in standard sha256sum-compatible lines."""
    lines = [f"{digest}  {rel}" for rel, digest in sorted(manifest.items())]
    return ("\n".join(lines) + "\n") if lines else ""


def parse_sha256_manifest(text: str) -> dict[str, str]:
    """Parse sha256sum-style manifest lines into {rel_path: digest}."""
    manifest: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"Malformed sha256 manifest line: {raw!r}")
        digest, rel = parts[0], _norm_rel(parts[1].lstrip("*"))
        manifest[rel] = digest
    return dict(sorted(manifest.items()))


def _is_within(base: Path, target: Path) -> bool:
    try:
        target.relative_to(base)
        return True
    except ValueError:
        return False


def _entry_kind_reason(st_mode: int) -> str | None:
    if stat.S_ISLNK(st_mode):
        return "symlink rejected"
    if stat.S_ISFIFO(st_mode):
        return "FIFO rejected"
    if stat.S_ISSOCK(st_mode):
        return "socket rejected"
    if stat.S_ISCHR(st_mode):
        return "char device rejected"
    if stat.S_ISBLK(st_mode):
        return "block device rejected"
    if not (stat.S_ISREG(st_mode) or stat.S_ISDIR(st_mode)):
        return f"unsupported file type rejected ({stat.S_IFMT(st_mode)})"
    return None


def safe_copy_tree(
    src: str | Path,
    dst: str | Path,
    *,
    strict: bool = True,
    allow_existing: bool = True,
) -> CopyReport:
    """Copy regular files and directories from src to dst without following symlinks.

    Rejects:
    - Any symlink (root, subdirectory, or file)
    - FIFOs, sockets, char/block device nodes
    - Any relative path attempting traversal outside dst
    """
    src_path = Path(src)
    dst_path = Path(dst)
    report = CopyReport()

    if not src_path.exists() and not src_path.is_symlink():
        raise FileNotFoundError(f"Source does not exist: {redact_path(str(src_path))}")

    src_lstat = os.lstat(src_path)
    root_reason = _entry_kind_reason(src_lstat.st_mode)
    if root_reason:
        report.rejected.append(RejectedEntry(path=".", reason=root_reason))
        if strict:
            raise UnsafeCopyError(f"Refused to copy unsafe source root: {root_reason}")
        return report

    if stat.S_ISREG(src_lstat.st_mode):
        raise ValueError("safe_copy_tree expects a directory source")

    if dst_path.is_symlink():
        report.rejected.append(RejectedEntry(path="<dst>", reason="destination is a symlink"))
        if strict:
            raise UnsafeCopyError("Destination root must not be a symlink")
        return report

    if dst_path.exists() and not allow_existing:
        raise FileExistsError(f"Destination already exists: {redact_path(str(dst_path))}")
    dst_path.mkdir(parents=True, exist_ok=True)
    dst_resolved = dst_path.resolve()

    for current, dirnames, filenames in os.walk(src_path, topdown=True, followlinks=False):
        current_path = Path(current)
        kept_dirs: list[str] = []

        for dname in sorted(dirnames):
            dp = current_path / dname
            rel = dp.relative_to(src_path)
            st = os.lstat(dp)
            reason = _entry_kind_reason(st.st_mode)
            if reason:
                report.rejected.append(RejectedEntry(path=rel.as_posix(), reason=reason))
                continue
            if ".." in rel.parts or rel.is_absolute():
                report.rejected.append(RejectedEntry(path=rel.as_posix(), reason="path traversal rejected"))
                continue
            target_dir = (dst_resolved / rel).resolve()
            if not _is_within(dst_resolved, target_dir):
                report.rejected.append(RejectedEntry(path=rel.as_posix(), reason="escapes destination root"))
                continue
            target_dir.mkdir(parents=True, exist_ok=True)
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fp = current_path / fname
            rel = fp.relative_to(src_path)
            st = os.lstat(fp)
            reason = _entry_kind_reason(st.st_mode)
            if reason:
                report.rejected.append(RejectedEntry(path=rel.as_posix(), reason=reason))
                continue
            if ".." in rel.parts or rel.is_absolute():
                report.rejected.append(RejectedEntry(path=rel.as_posix(), reason="path traversal rejected"))
                continue
            target_file = (dst_resolved / rel).resolve()
            if not _is_within(dst_resolved, target_file):
                report.rejected.append(RejectedEntry(path=rel.as_posix(), reason="escapes destination root"))
                continue
            target_file.parent.mkdir(parents=True, exist_ok=True)
            if target_file.is_symlink():
                report.rejected.append(RejectedEntry(path=rel.as_posix(), reason="destination file is symlink"))
                continue
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(fp, flags)
            with os.fdopen(fd, "rb") as src_fh, open(target_file, "wb") as dst_fh:
                shutil.copyfileobj(src_fh, dst_fh)
            os.chmod(target_file, stat.S_IMODE(st.st_mode) & 0o644)
            report.copied_files.append(rel.as_posix())

    if strict and report.rejected:
        summary = ", ".join(f"{r.path} ({r.reason})" for r in report.rejected[:5])
        raise UnsafeCopyError(f"Rejected {len(report.rejected)} unsafe entries: {summary}")
    return report


_UNIX_HOME_RE = re.compile(r"/" + r"home" + r"/[A-Za-z0-9._-]+(?=/|$)")


def redact_path(text: str, extra_roots: Iterable[str | Path] = ()) -> str:
    """Replace host home directory paths with a generic placeholder."""
    out = text
    home = str(Path.home())
    if home and home != "/":
        out = out.replace(home, "<host-home>")
    for root in extra_roots:
        r = str(root)
        if r and r != "/":
            out = out.replace(r, "<workspace>")
    out = _UNIX_HOME_RE.sub("<host-home>", out)
    return out
