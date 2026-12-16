"""A0: leak screening, exact patch replay and stable source coordinates."""
import hashlib
import json
import re
from pathlib import Path

LEAK = re.compile(r"CVE-|GHSA-|https?://", re.I)
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

class InputLeakError(ValueError):
    pass

def strip_source_comments(source):
    out = list(source)
    state = "code"
    i = 0
    while i < len(source):
        c, pair = source[i], source[i:i+2]
        if state == "code":
            if pair == "//": state = "line"
            elif pair == "/*": state = "block"
            elif c == '"': state = "string"
            elif c == "'": state = "char"
        elif state == "line" and c == "\n": state = "code"
        elif state == "block" and pair == "*/":
            out[i:i+2] = [" ", " "]
            i += 2
            state = "code"
            continue
        elif state in {"string", "char"}:
            if c == "\\":
                i += 2
                continue
            if c == ('"' if state == "string" else "'"): state = "code"
        if state in {"line", "block"} and c != "\n": out[i] = " "
        i += 1
    return "".join(out)

def _replay(before, diff):
    old = before.splitlines(keepends=True)
    rows = diff.splitlines(keepends=True)
    output, mapping, added = [], {}, []
    pos = 0
    i = 0
    while i < len(rows):
        match = HUNK.match(rows[i])
        if not match:
            i += 1
            continue
        start = int(match.group(1))-1
        if start < pos:
            raise ValueError("overlapping_patch_hunks")
        for j in range(pos, start):
            mapping[j+1] = len(output)+1
            output.append(old[j])
        pos = start
        i += 1
        while i < len(rows) and not rows[i].startswith("@@ "):
            row = rows[i]
            if row.startswith(("--- ", "+++ ")) or row.startswith("\\ No newline"):
                i += 1
                continue
            sign, body = row[0], row[1:]
            if sign == " ":
                if pos >= len(old) or old[pos].rstrip("\n") != body.rstrip("\n"):
                    raise ValueError("patch_context_mismatch")
                mapping[pos+1] = len(output)+1
                output.append(old[pos])
                pos += 1
            elif sign == "-":
                if pos >= len(old) or old[pos].rstrip("\n") != body.rstrip("\n"):
                    raise ValueError("patch_delete_mismatch")
                pos += 1
            elif sign == "+":
                added.append(len(output)+1)
                output.append(body)
            else:
                break
            i += 1
    for j in range(pos, len(old)):
        mapping[j+1] = len(output)+1
        output.append(old[j])
    return "".join(output), mapping, added

def map_before_line_to_after(diff, before_line):
    before = getattr(diff, "before", None)
    if before is None:
        raise ValueError("mapping_requires_intake_patch")
    return _replay(before, diff.text)[1].get(before_line)

class Patch:
    def __init__(self, before, text):
        self.before, self.text = before, text

def load_seed(seed_dir):
    seed_dir = Path(seed_dir)
    before_path = next(seed_dir.glob("before_fn.*"))
    after_path = next(seed_dir.glob("after_fn.*"))
    raw = {p.name:p.read_text() for p in (seed_dir/"seed.json", before_path, after_path, seed_dir/"patch.diff")}
    if any(LEAK.search(value) for value in raw.values()):
        raise InputLeakError("seed_contains_forbidden_identifier_or_url")
    meta = json.loads(raw["seed.json"])
    before, after, diff = raw[before_path.name], raw[after_path.name], raw["patch.diff"]
    replay, mapping, added = _replay(before, diff)
    if replay != after:
        raise ValueError("patch_replay_mismatch")
    return {"meta":meta, "before":strip_source_comments(before), "after":strip_source_comments(after),
            "patch":Patch(before, diff), "mapping":mapping, "added":added,
            "source_sha256":hashlib.sha256((before+after+diff).encode()).hexdigest(),
            "language":"c++" if before_path.suffix in {".cpp",".cc",".cxx"} else "c"}
