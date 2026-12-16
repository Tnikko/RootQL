"""Group scan alerts and read bounded, line-stable function context."""
import json
import re
import zipfile
from pathlib import Path, PurePosixPath

from varyroot_v2.core.families import get_family

SKIP_PARTS = {"test", "tests", "fuzz", "example", "examples", "bench",
              "deps", "third-party", "external"}


def _safe_rel(value):
    if not isinstance(value, str) or not value or "\\" in value:
        raise ValueError("unsafe_source_path")
    path = PurePosixPath(value)
    if path.is_absolute() or value.startswith("/") or any(p in {"..", ""} for p in value.split("/")):
        raise ValueError("unsafe_source_path")
    return path.as_posix()


def _mask(source):
    """Hide comments and quoted text while retaining every newline and position."""
    out = list(source)
    mode = "code"
    i = 0
    while i < len(source):
        c = source[i]
        nxt = source[i + 1] if i + 1 < len(source) else ""
        if mode == "code":
            if c == "/" and nxt in {"/", "*"}:
                mode = "line" if nxt == "/" else "block"
                out[i] = out[i + 1] = " "
                i += 2
                continue
            if c in {'"', "'"}:
                mode = c
                out[i] = " "
        elif mode == "line":
            if c == "\n":
                mode = "code"
            else:
                out[i] = " "
        elif mode == "block":
            if c == "*" and nxt == "/":
                out[i] = out[i + 1] = " "
                i += 2
                mode = "code"
                continue
            if c != "\n":
                out[i] = " "
        else:
            if c == "\\" and nxt:
                out[i] = " "
                if nxt != "\n":
                    out[i + 1] = " "
                i += 2
                continue
            if c == mode:
                mode = "code"
            if c != "\n":
                out[i] = " "
        i += 1
    return "".join(out)


def _function_span(source, function, alert_lines):
    masked = _mask(source)
    lines = source.splitlines()
    clean = masked.splitlines()
    name = function.split("(", 1)[0].split("::")[-1].strip()
    pattern = re.compile(r"\b" + re.escape(name) + r"\s*\(")
    stack = []
    spans = []
    for i, ch in enumerate(masked):
        if ch == "{":
            previous = max(masked.rfind(token, 0, i) for token in "{};")
            stack.append((i, bool(pattern.search(masked[previous + 1:i]))))
        elif ch == "}" and stack:
            start, is_target = stack.pop()
            if is_target:
                spans.append((source.count("\n", 0, start) + 1,
                              source.count("\n", 0, i) + 1))
    first = min(alert_lines)
    matches = []
    for opening, closing in spans:
        if not (opening <= first <= closing):
            continue
        matches.append((opening, closing))
    if not matches:
        raise ValueError("target_function_not_found")
    opening, closing = min(matches, key=lambda pair: pair[1] - pair[0])
    if any(line < opening or line > closing for line in alert_lines):
        raise ValueError("alert_outside_function")
    signature = next((i for i in range(opening - 1, max(-1, opening - 8), -1)
                      if pattern.search(clean[i])), opening - 1) + 1
    start = signature
    for i in range(signature - 2, max(-1, signature - 7), -1):
        text = clean[i].strip()
        if not text or text.startswith("#") or text.endswith((";", "{", "}")):
            break
        start = i + 1
    return start, closing, lines


def _context(source, function, alert_lines):
    start, end, lines = _function_span(source, function, alert_lines)
    full = "\n".join(lines[start - 1:end]) + "\n" if end - start + 1 <= 200 else None
    if full is None:
        shown = list(range(start, min(start + 6, end + 1)))
        shown += list(range(max(start, min(alert_lines) - 40),
                            min(end, max(alert_lines) + 30) + 1))
        shown = sorted(set(shown))
    else:
        shown = list(range(start, end + 1))
    annotated = []
    previous = None
    for number in shown:
        if previous is not None and number > previous + 1:
            annotated.append("...")
        annotated.append((">>> " if number in alert_lines else "    ") +
                         f"{number} | {lines[number - 1]}")
        previous = number
    return {"fn_start_line": start, "fn_end_line": end,
            "full_function_source": full,
            "annotated_excerpt": "\n".join(annotated),
            "excerpt_start_line": shown[0], "excerpt_end_line": shown[-1]}


def load_and_group_candidates(findings_path, *, source_root=None, db_dir=None,
                              families=None, include_tests=False, max_candidates=None):
    if (source_root is None) == (db_dir is None):
        raise ValueError("require_exactly_one_source")
    if max_candidates is not None and (type(max_candidates) is not int or max_candidates < 1):
        raise ValueError("invalid_max_candidates")
    payload = json.loads(Path(findings_path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("findings"), list):
        raise ValueError("invalid_findings")
    selected = set(families) if families else None
    grouped = {}
    for row in payload["findings"]:
        if not isinstance(row, dict) or not all(k in row for k in ("family", "path", "function", "sl")):
            raise ValueError("invalid_finding")
        family, rel, function, sl = row["family"], _safe_rel(row["path"]), row["function"], row["sl"]
        get_family(family)
        if not isinstance(function, str) or not function or type(sl) is not int or sl < 1:
            raise ValueError("invalid_finding")
        if selected is not None and family not in selected:
            continue
        if not include_tests and {part.lower() for part in PurePosixPath(rel).parts} & SKIP_PARTS:
            continue
        grouped.setdefault((family, rel, function), []).append(row)
    ordered = sorted(grouped.items(), key=lambda item: (item[0][0], item[0][1],
                       min(r["sl"] for r in item[1]), item[0][2]))
    if max_candidates is not None:
        ordered = ordered[:max_candidates]
    root = Path(source_root).resolve(strict=True) if source_root is not None else None
    if root is not None and (not root.is_dir() or Path(source_root).is_symlink()):
        raise ValueError("unsafe_source_path")
    result = []
    archive = zipfile.ZipFile(Path(db_dir) / "src.zip") if db_dir is not None else None
    try:
        for (family, rel, function), alerts in ordered:
            if root is not None:
                target = root
                for segment in PurePosixPath(rel).parts:
                    target = target / segment
                    if target.is_symlink():
                        raise ValueError("unsafe_source_path")
                target = target.resolve()
                if not target.is_relative_to(root) or not target.is_file():
                    raise ValueError("unsafe_source_path")
                source = target.read_text(encoding="utf-8", errors="replace")
            else:
                matches = [name for name in archive.namelist()
                           if _safe_rel(name.rstrip("/")) == name.rstrip("/")
                           and (name == rel or name.endswith("/" + rel))]
                if len(matches) != 1:
                    raise ValueError("ambiguous_or_missing_source")
                source = archive.read(matches[0]).decode("utf-8", errors="replace")
            alert_lines = sorted({r["sl"] for r in alerts})
            result.append({"family": family, "path": rel, "function": function,
                           "alert_lines": alert_lines, "alerts": alerts,
                           **_context(source, function, alert_lines)})
    finally:
        if archive is not None:
            archive.close()
    return result
