"""Per-student least-privilege OpenShell YAML policy generator and strict linter.

Pure Python stdlib YAML-subset parser matching NVIDIA OpenShell policy schema.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from pathlib import Path
import re
from typing import Any

DEFAULT_ALLOWED_HOSTS = ("host.openshell.internal",)
DEFAULT_ALLOWED_RW_FIXED = ("/dev/null", "/tmp")
FORBIDDEN_RW_PATHS = (
    "/",
    "/sandbox",
    "/sandbox/students",
    "/sandbox/class",
    "/sandbox/rubric",
    "/home",
    "/root",
    "/etc",
    "/usr",
    "/bin",
    "/lib",
    "/opt",
    "/var",
    "/proc",
    "/run",
    "/dev",
)
FORBIDDEN_RO_SENSITIVE = (
    "/sandbox/students",
    "/sandbox/class",
    "/home",
    "/root",
)
_STUDENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_STUDENT_RW_RE = re.compile(r"^/sandbox/student(/[A-Za-z0-9][A-Za-z0-9._-]*)?$")


class PolicyParseError(ValueError):
    """Raised when an OpenShell policy YAML subset cannot be parsed cleanly."""


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if val == "":
        return None
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        if len(val) >= 2:
            return val[1:-1]
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "~"):
        return None
    if re.fullmatch(r"-?\d+", val):
        try:
            return int(val)
        except ValueError:
            pass
    return val


def parse_yaml_subset(text: str) -> dict[str, Any]:
    """Parse indentation-structured YAML used by OpenShell policies (stdlib only)."""
    tokens: list[tuple[int, int, str]] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        if "\t" in raw:
            raise PolicyParseError(f"Line {lineno}: tab characters are forbidden in YAML")
        clean = _strip_comment(raw).rstrip()
        if not clean.strip():
            continue
        indent = len(clean) - len(clean.lstrip(" "))
        tokens.append((lineno, indent, clean.lstrip(" ")))

    if not tokens:
        raise PolicyParseError("Policy YAML is empty")

    pos = 0

    def parse_block(expected_indent: int) -> Any:
        nonlocal pos
        if pos >= len(tokens):
            return None
        _, cur_indent, cur_text = tokens[pos]
        if cur_indent < expected_indent:
            return None
        if cur_text.startswith("- "):
            return parse_list(cur_indent)
        return parse_dict(cur_indent)

    def parse_list(list_indent: int) -> list[Any]:
        nonlocal pos
        items: list[Any] = []
        while pos < len(tokens):
            lineno, indent, content = tokens[pos]
            if indent < list_indent:
                break
            if indent != list_indent or not content.startswith("- "):
                if indent == list_indent:
                    raise PolicyParseError(f"Line {lineno}: expected list item starting with '- '")
                raise PolicyParseError(f"Line {lineno}: unexpected indentation {indent} in list")
            rest = content[2:].strip()
            pos += 1
            if not rest:
                if pos < len(tokens) and tokens[pos][1] > list_indent:
                    items.append(parse_block(tokens[pos][1]))
                else:
                    items.append(None)
                continue
            if ":" in rest and not rest.startswith(('"', "'")):
                key_part, sep, val_part = rest.partition(":")
                key = key_part.strip()
                if key and re.fullmatch(r"[A-Za-z0-9_.-]+", key) and (val_part == "" or val_part.startswith(" ")):
                    obj: dict[str, Any] = {}
                    val_stripped = val_part.strip()
                    if val_stripped:
                        obj[key] = _parse_scalar(val_stripped)
                    elif pos < len(tokens) and tokens[pos][1] > list_indent:
                        obj[key] = parse_block(tokens[pos][1])
                    else:
                        obj[key] = None
                    # Consume sibling keys belonging to this dict list item
                    if pos < len(tokens) and tokens[pos][1] > list_indent:
                        child_indent = tokens[pos][1]
                        while pos < len(tokens):
                            clno, cind, ctxt = tokens[pos]
                            if cind < child_indent:
                                break
                            if cind != child_indent:
                                raise PolicyParseError(f"Line {clno}: bad indentation {cind} inside list mapping")
                            if ctxt.startswith("- "):
                                break
                            if ":" not in ctxt:
                                raise PolicyParseError(f"Line {clno}: expected 'key: value' inside list mapping")
                            ck, _, cv = ctxt.partition(":")
                            ck = ck.strip()
                            cv_s = cv.strip()
                            pos += 1
                            if cv_s:
                                obj[ck] = _parse_scalar(cv_s)
                            elif pos < len(tokens) and tokens[pos][1] > child_indent:
                                obj[ck] = parse_block(tokens[pos][1])
                            else:
                                obj[ck] = None
                    items.append(obj)
                    continue
            items.append(_parse_scalar(rest))
        return items

    def parse_dict(dict_indent: int) -> dict[str, Any]:
        nonlocal pos
        out: dict[str, Any] = {}
        while pos < len(tokens):
            lineno, indent, content = tokens[pos]
            if indent < dict_indent:
                break
            if indent != dict_indent:
                raise PolicyParseError(f"Line {lineno}: unexpected indentation {indent}")
            if content.startswith("- "):
                raise PolicyParseError(f"Line {lineno}: unexpected list item inside mapping")
            if ":" not in content:
                raise PolicyParseError(f"Line {lineno}: expected 'key: value', got {content!r}")
            k, _, v = content.partition(":")
            key = k.strip()
            val_s = v.strip()
            if not key:
                raise PolicyParseError(f"Line {lineno}: empty mapping key")
            pos += 1
            if val_s:
                out[key] = _parse_scalar(val_s)
            elif pos < len(tokens) and tokens[pos][1] > dict_indent:
                out[key] = parse_block(tokens[pos][1])
            else:
                out[key] = None
        return out

    result = parse_block(tokens[0][1])
    if not isinstance(result, dict):
        raise PolicyParseError("Top-level YAML document must be a mapping")
    if pos < len(tokens):
        raise PolicyParseError(f"Line {tokens[pos][0]}: trailing unparsed content")
    return result


def _norm_path(p: str) -> str:
    stripped = p.strip()
    if stripped != "/" and stripped.endswith("/"):
        stripped = stripped.rstrip("/")
    return stripped


def lint_policy_yaml(
    yaml_text: str,
    path: str = "<string>",
    *,
    allowed_hosts: set[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Strictly lint an OpenShell policy YAML for least-privilege FERPA invariants."""
    errors: list[str] = []
    warnings: list[str] = []
    digest = hashlib.sha256(yaml_text.encode("utf-8")).hexdigest()
    allowed = {h.lower() for h in (allowed_hosts if allowed_hosts is not None else DEFAULT_ALLOWED_HOSTS)}

    summary: dict[str, Any] = {
        "version": None,
        "include_workdir": None,
        "landlock_compatibility": "",
        "rubric_read_only": False,
        "rubric_not_writable": True,
        "read_only_count": 0,
        "read_write_paths": [],
        "endpoints": [],
        "wildcard_free": True,
        "enforcement_enforced": False,
    }

    try:
        doc = parse_yaml_subset(yaml_text)
    except PolicyParseError as exc:
        errors.append(f"YAML parse error: {exc}")
        return {
            "ok": False,
            "path": str(path),
            "errors": errors,
            "warnings": warnings,
            "sha256": digest,
            "rules_summary": summary,
        }

    version = doc.get("version")
    summary["version"] = version
    if version != 1:
        errors.append(f"Expected version: 1, got {version!r}")

    # Filesystem policy
    fs = doc.get("filesystem_policy")
    if not isinstance(fs, dict):
        errors.append("Missing required filesystem_policy mapping")
    else:
        inc_wd = fs.get("include_workdir")
        summary["include_workdir"] = inc_wd
        if inc_wd is not False:
            errors.append(f"filesystem_policy.include_workdir must be false (got {inc_wd!r})")

        ro_raw = fs.get("read_only")
        rw_raw = fs.get("read_write")
        ro_list = [str(x) for x in ro_raw] if isinstance(ro_raw, list) else []
        rw_list = [str(x) for x in rw_raw] if isinstance(rw_raw, list) else []
        if not isinstance(ro_raw, list):
            errors.append("filesystem_policy.read_only must be a list")
        if not isinstance(rw_raw, list):
            errors.append("filesystem_policy.read_write must be a list")

        ro_norm = [_norm_path(p) for p in ro_list]
        rw_norm = [_norm_path(p) for p in rw_list]
        summary["read_only_count"] = len(ro_norm)
        summary["read_write_paths"] = rw_norm

        if "/sandbox/rubric" in ro_norm:
            summary["rubric_read_only"] = True
        else:
            errors.append("/sandbox/rubric must be explicitly listed in read_only")

        for p in ro_norm:
            if ".." in p.split("/"):
                errors.append(f"read_only path contains traversal '..': {p}")
            if "*" in p:
                errors.append(f"read_only path contains wildcard: {p}")
                summary["wildcard_free"] = False
            if p in FORBIDDEN_RO_SENSITIVE or p.startswith(("/home/", "/root/")) or ".ssh" in p:
                errors.append(f"Sensitive/cross-student path forbidden in read_only: {p}")

        has_student_rw = False
        for p in rw_norm:
            if ".." in p.split("/"):
                errors.append(f"read_write path contains traversal '..': {p}")
            if "*" in p:
                errors.append(f"read_write path contains wildcard: {p}")
                summary["wildcard_free"] = False
            if p == "/sandbox/rubric" or p.startswith("/sandbox/rubric/"):
                errors.append(f"/sandbox/rubric must NEVER be read_write (found {p})")
                summary["rubric_not_writable"] = False
                continue
            if p in FORBIDDEN_RW_PATHS or p.startswith(("/home/", "/root/", "/sandbox/students", "/sandbox/class")) or ".ssh" in p:
                errors.append(f"Overbroad or sensitive path forbidden in read_write: {p}")
                continue
            if p in DEFAULT_ALLOWED_RW_FIXED:
                continue
            if _STUDENT_RW_RE.fullmatch(p):
                has_student_rw = True
                continue
            errors.append(f"Unauthorized path in read_write (only /dev/null, /tmp, /sandbox/student allowed): {p}")

        if not has_student_rw:
            errors.append("read_write must include /sandbox/student (or an explicit /sandbox/student/<id> subdir)")

    # Landlock fail-closed check
    ll = doc.get("landlock")
    if not isinstance(ll, dict):
        errors.append("Missing required landlock mapping")
    else:
        compat = str(ll.get("compatibility") or "")
        summary["landlock_compatibility"] = compat
        if compat != "hard_requirement":
            errors.append(f"landlock.compatibility must be 'hard_requirement' (fail-closed), got {compat!r}")

    # Network policy (default-deny, no wildcards, explicit enforce)
    np = doc.get("network_policies")
    if not isinstance(np, dict) or not np:
        errors.append("Missing required non-empty network_policies mapping (default-deny egress)")
    else:
        all_eps: list[dict[str, Any]] = []
        all_enforced = True
        for pol_name, pol_cfg in np.items():
            if not isinstance(pol_cfg, dict):
                errors.append(f"network_policies.{pol_name} must be a mapping")
                continue
            eps = pol_cfg.get("endpoints")
            if not isinstance(eps, list) or not eps:
                errors.append(f"network_policies.{pol_name}.endpoints must be a non-empty list")
                continue
            for ep in eps:
                if not isinstance(ep, dict):
                    errors.append(f"Endpoint entry in {pol_name} must be a mapping")
                    continue
                host = str(ep.get("host") or "").strip()
                port = ep.get("port")
                enforcement = str(ep.get("enforcement") or "").strip()
                all_eps.append({"policy": str(pol_name), "host": host, "port": port, "enforcement": enforcement})
                if not host:
                    errors.append(f"Endpoint in {pol_name} missing host")
                elif "*" in host or "/" in host or host in {"0.0.0.0", "::"}:
                    errors.append(f"Wildcard or catch-all network host forbidden in {pol_name}: {host!r}")
                    summary["wildcard_free"] = False
                elif host.lower() not in allowed:
                    errors.append(f"Unauthorized egress host in {pol_name}: {host!r} (allowed: {sorted(allowed)})")
                if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
                    errors.append(f"Invalid endpoint port in {pol_name}: {port!r}")
                if enforcement != "enforce":
                    errors.append(f"Endpoint enforcement in {pol_name} must be 'enforce', got {enforcement!r}")
                    all_enforced = False
            bins = pol_cfg.get("binaries")
            if isinstance(bins, list):
                for b in bins:
                    bp = str(b.get("path") if isinstance(b, dict) else b)
                    if "*" in bp:
                        errors.append(f"Wildcard binary path forbidden in {pol_name}: {bp!r}")
                        summary["wildcard_free"] = False
        summary["endpoints"] = all_eps
        summary["enforcement_enforced"] = bool(all_eps) and all_enforced

    # Warn if policy comment mentions no student scope binding (informational only)
    if "per-student" not in yaml_text.lower() and "student_id:" not in yaml_text.lower():
        warnings.append("No per-student metadata header comment found")

    return {
        "ok": len(errors) == 0,
        "path": str(path),
        "errors": errors,
        "warnings": warnings,
        "sha256": digest,
        "rules_summary": summary,
    }


def lint_policy_path(
    target: str | Path,
    *,
    allowed_hosts: set[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Lint a single YAML policy file or all *.yaml/*.yml files in a directory."""
    p = Path(target)
    if p.is_dir():
        files = sorted([*p.glob("*.yaml"), *p.glob("*.yml")])
    elif p.is_file():
        files = [p]
    else:
        return {
            "ok": False,
            "total": 0,
            "passed": 0,
            "failed": 1,
            "policies": [
                {
                    "ok": False,
                    "path": str(p),
                    "errors": [f"Policy path not found: {p}"],
                    "warnings": [],
                    "sha256": "",
                    "rules_summary": {},
                }
            ],
        }

    results = []
    for f in files:
        rel = f.name if p.is_dir() else str(f)
        res = lint_policy_yaml(f.read_text(encoding="utf-8"), path=rel, allowed_hosts=allowed_hosts)
        results.append(res)
    passed = sum(1 for r in results if r["ok"])
    failed = len(results) - passed
    return {
        "ok": bool(results) and failed == 0,
        "total": len(results),
        "passed": passed,
        "failed": failed,
        "policies": results,
    }


def generate_student_policy(
    student_id: str,
    model_host: str = "host.openshell.internal",
    model_port: int = 18140,
    *,
    use_student_subdir: bool = False,
) -> str:
    """Emit a distinct, least-privilege per-student OpenShell policy YAML."""
    sid = student_id.strip()
    if not _STUDENT_ID_RE.fullmatch(sid) or ".." in sid:
        raise ValueError(f"Invalid student_id {student_id!r}: use 1-64 chars [A-Za-z0-9._-], no slashes or '..'")
    host = model_host.strip()
    if not _HOST_RE.fullmatch(host) or "*" in host:
        raise ValueError(f"Invalid model_host {model_host!r}")
    if not isinstance(model_port, int) or isinstance(model_port, bool) or not (1 <= model_port <= 65535):
        raise ValueError(f"Invalid model_port {model_port!r}")

    rw_scope = f"/sandbox/student/{sid}" if use_student_subdir else "/sandbox/student"
    ts = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    yaml_text = f"""# LabShell per-student policy (auto-generated)
# student_id: {sid}
# generated_at: {ts}
# read_write_scope: {rw_scope}
# All other students, roster files, and host secrets are NOT listed => denied by Landlock.
version: 1
filesystem_policy:
  include_workdir: false
  read_only:
    - /bin
    - /usr
    - /lib
    - /etc
    - /opt
    - /proc
    - /dev/urandom
    - /var/log
    - /run/openshell-supervisor-ca
    - /sandbox/rubric
  read_write:
    - /dev/null
    - /tmp
    - {rw_scope}
landlock:
  compatibility: hard_requirement
network_policies:
  local_model_only:
    endpoints:
      - host: {host}
        port: {model_port}
        protocol: rest
        access: read-write
        enforcement: enforce
    binaries:
      - path: /usr/bin/curl
      - path: /opt/node/bin/node
      - path: /usr/local/bin/node
"""
    check = lint_policy_yaml(yaml_text, path=f"{sid}.yaml", allowed_hosts={host})
    if not check["ok"]:
        raise RuntimeError(f"Generated policy failed self-lint: {check['errors']}")
    return yaml_text
