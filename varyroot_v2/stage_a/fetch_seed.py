"""Deterministic upstream function extraction for Stage A seeds."""
import difflib
import hashlib
import json
import re
import subprocess
from pathlib import Path
from urllib.parse import quote
from urllib.request import Request, urlopen
from varyroot_v2.core.families import FAMILIES
from .intake import LEAK, InputLeakError, load_seed, strip_source_comments


def _mask(source, comments_only=False):
    out = list(source)
    state = "code"
    i = 0
    while i < len(source):
        c = source[i]
        nxt = source[i:i+2]
        if state == "code":
            if nxt == "//": state = "line"
            elif nxt == "/*": state = "block"
            elif c == '"': state = "string"
            elif c == "'": state = "char"
            else:
                i += 1
                continue
        elif state == "line" and c == "\n": state = "code"
        elif state == "block" and nxt == "*/":
            out[i:i+2] = [" ", " "]
            i += 2
            state = "code"
            continue
        elif state in {"string", "char"}:
            if c == "\\":
                if not comments_only:
                    out[i] = " "
                    if i+1 < len(source) and source[i+1] != "\n": out[i+1] = " "
                i += 2
                continue
            if c == ('"' if state == "string" else "'"): state = "code"
        if state != "code" and c != "\n" and (not comments_only or state in {"line", "block"}): out[i] = " "
        i += 1
    if state == "block": raise ValueError("unpaired_comment")
    return "".join(out)


def _preprocessor_mask(masked):
    out = []
    stack = []
    active = True
    for line in masked.splitlines(keepends=True):
        directive = re.match(r"\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b", line)
        if directive:
            kind = directive.group(1)
            if kind in {"if", "ifdef", "ifndef"}:
                stack.append(active)
            elif kind in {"elif", "else"}:
                if not stack: raise ValueError("unpaired_preprocessor_directive")
                active = False
            else:
                if not stack: raise ValueError("unpaired_preprocessor_directive")
                active = stack.pop()
        if directive or not active:
            out.append("".join("\n" if c == "\n" else " " for c in line))
        else:
            out.append(line)
    if stack: raise ValueError("unpaired_preprocessor_directive")
    return "".join(out)


def _close(text, opening):
    pairs = {"(": ")", "{": "}", "[": "]"}
    left = text[opening]
    if left not in pairs: raise ValueError("unpaired_delimiter")
    depth = 0
    for i in range(opening, len(text)):
        if text[i] == left: depth += 1
        elif text[i] == pairs[left]:
            depth -= 1
            if depth == 0: return i
    raise ValueError("unpaired_delimiter")


def extract_function(source, target_function):
    masked = _preprocessor_mask(_mask(source))
    name = re.escape(target_function.strip())
    if not name: raise ValueError("target_function_missing")
    prefix = r"(?:[A-Za-z_]\w*::)*" if "::" not in target_function else ""
    pattern = re.compile(r"(?<![\w:])" + prefix + name + r"\s*\(")
    matches = []
    for match in pattern.finditer(masked):
        enclosing = []
        for idx, char in enumerate(masked[:match.start()]):
            if char == "{":
                boundary = max(masked.rfind(";", 0, idx), masked.rfind("}", 0, idx), masked.rfind("{", 0, idx))
                header = re.sub(r"(?m)^\s*#.*$", "", strip_source_comments(source[boundary+1:idx])).strip()
                enclosing.append(bool(re.fullmatch(
                    r'(?:inline\s+)?namespace(?:\s+[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*)?|extern\s+"C"', header)))
            elif char == "}":
                if not enclosing: raise ValueError("unpaired_delimiter")
                enclosing.pop()
        if not all(enclosing):
            continue
        end_params = _close(masked, masked.find("(", match.start(), match.end()))
        pos = end_params + 1
        while pos < len(masked):
            while pos < len(masked) and masked[pos].isspace(): pos += 1
            word = re.match(r"(?:const|noexcept|override|final|volatile)\b", masked[pos:])
            if word:
                pos += len(word.group())
                if word.group() == "noexcept" and pos < len(masked) and masked[pos] == "(": pos = _close(masked,pos)+1
                continue
            break
        if masked[pos:pos+2] == "->":
            pos += 2
            angle = 0
            while pos < len(masked):
                char = masked[pos]
                if char in "([": pos = _close(masked, pos) + 1; continue
                if char == "<": angle += 1
                elif char == ">" and angle: angle -= 1
                elif angle == 0 and char in "{;": break
                pos += 1
            if pos >= len(masked) or masked[pos] == ";": continue
        if pos < len(masked) and masked[pos] == ":" and masked[pos:pos+2] != "::":
            pos += 1
            while True:
                while pos < len(masked) and masked[pos].isspace(): pos += 1
                member = re.match(r"[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*", masked[pos:])
                if not member: raise ValueError("invalid_initializer_list")
                pos += len(member.group())
                while pos < len(masked) and masked[pos].isspace(): pos += 1
                if pos >= len(masked) or masked[pos] not in "({": raise ValueError("invalid_initializer_list")
                pos = _close(masked,pos)+1
                while pos < len(masked) and masked[pos].isspace(): pos += 1
                if pos < len(masked) and masked[pos] == ",": pos += 1; continue
                break
        if pos >= len(masked) or masked[pos] != "{": continue
        end = _close(masked,pos)
        start = match.start()
        boundary = max(masked.rfind(";",0,start), masked.rfind("}",0,start), masked.rfind("{",0,start))
        start = boundary+1
        directives = list(re.finditer(r"(?m)^\s*#.*\n", source[start:match.start()]))
        if directives: start += directives[-1].end()
        while start < match.start() and source[start].isspace(): start += 1
        matches.append(source[start:end+1].rstrip()+"\n")
    if len(matches) != 1: raise ValueError("target_function_binding_not_unique")
    return matches[0]


def _git(directory, *args):
    return subprocess.run(["git","-C",str(directory),*args],capture_output=True,check=True,timeout=30).stdout


def _github_json(repo, sha):
    request = Request(f"https://api.github.com/repos/{repo}/commits/{sha}",headers={"User-Agent":"VaryRoot-v2"})
    with urlopen(request,timeout=30) as response: return json.load(response)


def _raw_github(repo, sha, file):
    request = Request(f"https://raw.githubusercontent.com/{repo}/{sha}/{quote(file,safe='/')}",headers={"User-Agent":"VaryRoot-v2"})
    with urlopen(request,timeout=30) as response: return response.read().decode("utf-8")


def fetch_seed(*, target_function, family, out, repo=None, git_dir=None,
               before_file=None, after_file=None, fix_commit=None, pre_commit=None,
               file=None, std=None, provenance_out=None):
    if family not in FAMILIES: raise ValueError("unsupported_family")
    modes = (repo is not None, git_dir is not None, before_file is not None or after_file is not None)
    if sum(modes) != 1: raise ValueError("choose_exactly_one_source_mode")
    profile = FAMILIES[family]
    ext = ".cpp" if profile.language == "c++" else ".c"
    std = std or profile.std
    out = Path(out).resolve()
    provenance = Path(provenance_out).resolve() if provenance_out else None
    if provenance and (provenance == out or out in provenance.parents): raise ValueError("provenance_must_be_outside_seed_dir")
    if repo is not None:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",repo) or not re.fullmatch(r"[0-9a-fA-F]{40}",fix_commit or ""):
            raise ValueError("invalid_github_repo_or_commit")
        info = _github_json(repo,fix_commit) if not pre_commit or not file else None
        pre_commit = pre_commit or info["parents"][0]["sha"]
        if not file:
            candidates = [x["filename"] for x in info["files"] if Path(x["filename"]).suffix in {".c",".cpp",".cc",".cxx"}]
            if len(candidates) != 1: raise ValueError("ambiguous_changed_source_file")
            file = candidates[0]
        before_raw, after_raw = _raw_github(repo,pre_commit,file),_raw_github(repo,fix_commit,file)
        mode = "github"
    elif git_dir is not None:
        if not fix_commit: raise ValueError("fix_commit_required")
        pre_commit = pre_commit or _git(git_dir,"rev-parse",fix_commit+"^1").decode().strip()
        if not file:
            candidates = [x for x in _git(git_dir,"diff","--name-only",pre_commit,fix_commit).decode().splitlines()
                          if Path(x).suffix in {".c",".cpp",".cc",".cxx"}]
            if len(candidates) != 1: raise ValueError("ambiguous_changed_source_file")
            file = candidates[0]
        before_raw = _git(git_dir,"show",f"{pre_commit}:{file}").decode()
        after_raw = _git(git_dir,"show",f"{fix_commit}:{file}").decode()
        mode = "local_git"
    else:
        if before_file is None or after_file is None: raise ValueError("both_source_files_required")
        before_raw,after_raw = Path(before_file).read_text(),Path(after_file).read_text()
        mode = "local_files"
    before_fn = extract_function(before_raw,target_function)
    after_fn = extract_function(after_raw,target_function)
    if before_fn == after_fn: raise ValueError("target_function_unchanged")
    stripped = False
    if LEAK.search(before_fn) or LEAK.search(after_fn):
        for body in (before_fn,after_fn):
            if LEAK.search(strip_source_comments(body)): raise InputLeakError("seed_contains_forbidden_identifier_or_url")
        before_fn,after_fn = strip_source_comments(before_fn),strip_source_comments(after_fn)
        stripped = True
    ast_name = target_function.rsplit("::",1)[-1]
    diff = "".join(difflib.unified_diff(before_fn.splitlines(keepends=True),after_fn.splitlines(keepends=True),
                 fromfile="before_fn"+ext,tofile="after_fn"+ext,n=3))
    out.mkdir(parents=True,exist_ok=False)
    (out/("before_fn"+ext)).write_text(before_fn)
    (out/("after_fn"+ext)).write_text(after_fn)
    (out/"patch.diff").write_text(diff)
    (out/"seed.json").write_text(json.dumps({"origin":"upstream_git_commit","family":family,
        "target_function":ast_name,"std":std},sort_keys=True,indent=2)+"\n")
    seed = load_seed(out)
    if provenance:
        provenance.parent.mkdir(parents=True,exist_ok=True)
        provenance.write_text(json.dumps({"source_mode":mode,"repo":repo,"pre_commit":pre_commit,
            "fix_commit":fix_commit,"file":file,"target_function":target_function,
            "ast_target_function":ast_name,"family":family,"std":std,
            "raw_before_sha256":hashlib.sha256(before_raw.encode()).hexdigest(),
            "raw_after_sha256":hashlib.sha256(after_raw.encode()).hexdigest(),
            "seed_source_sha256":seed["source_sha256"],"comments_stripped":stripped},sort_keys=True,indent=2)+"\n")
    return {"status":"fetched","out":str(out),"family":family,"target_function":ast_name,
            "source_sha256":seed["source_sha256"],"comments_stripped":stripped,
            "provenance_out":str(provenance) if provenance else None}
