"""A1/A2: assemble a shared periphery and check its local AST binding."""
import json
import os
import re
from pathlib import Path
from tempfile import TemporaryDirectory
from varyroot_v2.core.config import CLANG, CLANGXX, TMP_ROOT
from varyroot_v2.core.sandbox import compile_sanitizer, dump_ast_json

def _walk(node):
    if isinstance(node, dict):
        yield node
        for child in node.get("inner", []):
            yield from _walk(child)

def _name(node):
    for child in _walk(node):
        if child.get("kind") == "DeclRefExpr":
            return (child.get("referencedDecl") or {}).get("name")
    return None

def assemble(seed, response):
    target = seed["meta"]["target_function"]
    if any(k not in response for k in ("prefix","stubs","driver_main","trigger_args","benign_args","target_expr","assumptions")):
        raise ValueError("incomplete_harness_json")
    prefix, stubs, driver = (response[k].rstrip()+"\n" for k in ("prefix","stubs","driver_main"))
    identifiers = set()
    for body in (seed["before"], seed["after"]):
        opening = body.find("{")
        if opening < 0:
            raise ValueError("target_body_missing")
        depth = 0
        closing = None
        for i in range(opening, len(body)):
            if body[i] == "{":
                depth += 1
            elif body[i] == "}":
                depth -= 1
                if depth == 0:
                    closing = i
                    break
        if closing is None:
            raise ValueError("target_body_missing")
        identifiers.update(re.findall(r"\b[A-Za-z_][A-Za-z_0-9]*\b", body[opening:closing+1]))
    defined = set(re.findall(r"(?m)^\s*#\s*define\s+([A-Za-z_][A-Za-z_0-9]*)\b", prefix))
    collisions = sorted(defined & (identifiers | {target}))
    if collisions:
        raise ValueError("prefix_redefines_target_body_identifier:" + ",".join(collisions))
    if not isinstance(response["trigger_args"], list) or not response["benign_args"]:
        raise ValueError("missing_trigger_or_benign_args")
    if "VR_RET" not in driver:
        raise ValueError("driver_must_print_VR_RET")
    offset = prefix.count("\n")
    def make(body):
        return prefix+body.rstrip()+"\n"+stubs+driver
    before, after = make(seed["before"]), make(seed["after"])
    return {"before":before, "after":after, "response":response, "target":target,
            "before_span":(offset+1,offset+len(seed["before"].splitlines())),
            "after_span":(offset+1,offset+len(seed["after"].splitlines())),
            "after_added":[offset+x for x in seed["added"]],
            "prefix_lines":offset, "source_offset":offset}

def _ast(source, language, std, path):
    return dump_ast_json(path, language=language, std=std)

def check_harness(pair, seed, *, sanitizer_flags=None, std=None):
    if std is None:
        std = seed["meta"].get("std") or ("c++17" if seed["language"] == "c++" else "c11")
    if sanitizer_flags is None:
        family = seed["meta"].get("family")
        if family:
            from varyroot_v2.core.families import FAMILIES
            sanitizer_flags = getattr(FAMILIES.get(family), "sanitizer_flags", ("-fsanitize=address,undefined",))
        else:
            sanitizer_flags = ("-fsanitize=address,undefined",)
    TMP_ROOT.mkdir(exist_ok=True)
    ext = ".cpp" if seed["language"] == "c++" else ".c"
    with TemporaryDirectory(dir=TMP_ROOT) as directory:
        directory = Path(directory)
        for side in ("before","after"):
            path = directory/("harness_"+side+ext)
            path.write_text(pair[side])
            compile_sanitizer(path, directory/("harness_"+side+".bin"),
                              language=seed["language"], std=std, sanitizer_flags=sanitizer_flags)
            tree = _ast(pair[side], seed["language"], std, path)
            defs = [n for n in _walk(tree) if n.get("kind") in ("FunctionDecl","CXXMethodDecl","CXXConstructorDecl","CXXDestructorDecl")
                    and n.get("name") == pair["target"]
                    and any(x.get("kind")=="CompoundStmt" for x in n.get("inner",[]))]
            if len(defs) != 1:
                raise ValueError("target_binding_not_exact_1to1")
            prefix_defs = set()
            current_file = None
            for node in tree.get("inner", []):
                loc = node.get("loc", {})
                current_file = loc.get("file", current_file)
                if (node.get("kind") == "FunctionDecl"
                    and current_file == str(path)
                    and loc.get("line", 10**9) <= pair["prefix_lines"]
                    and any(x.get("kind") == "CompoundStmt" for x in node.get("inner", []))):
                    prefix_defs.add(node.get("name"))
            called = {_name(n) for n in _walk(defs[0]) if n.get("kind")=="CallExpr"}
            if prefix_defs & called:
                raise ValueError("prefix_stub_smuggling:"+",".join(sorted(prefix_defs & called)))
    return True
