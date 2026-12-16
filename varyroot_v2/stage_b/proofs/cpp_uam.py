"""Narrow, fail-closed C++17 unique_ptr ownership proofs."""
import hashlib
import json
import re
from .common import _walk, _function, _point, _span, _source_text, _name_refs, _macro_safe, _count

BANNED = {"ForStmt", "CXXForRangeStmt", "WhileStmt", "DoStmt", "SwitchStmt",
          "GotoStmt", "LambdaExpr"}
PROOFS = {"narrow_ast_uam_early_return": "early_return_guard",
          "narrow_ast_uam_positive_branch": "positive_branch_guard",
          "narrow_ast_uam_reinit_reset": "reinit_reset_guard",
          "narrow_ast_uam_exclusive_branch": "exclusive_else_branch"}


def _sink(node):
    kind = node.get("kind")
    if kind == "MemberExpr" and node.get("isArrow") is True:
        return True
    if kind == "CXXOperatorCallExpr":
        return "operator*" in _name_refs((node.get("inner") or [{}])[0])
    return kind == "UnaryOperator" and node.get("opcode") == "*"


def _fingerprint(node):
    excluded = {"id", "loc", "range", "mangledName", "referencedDecl",
                "referencedMemberDecl", "previousDecl"}
    def clean(item):
        if isinstance(item, dict):
            return {k: clean(v) for k, v in item.items() if k not in excluded}
        if isinstance(item, list):
            return [clean(v) for v in item]
        return item
    value = clean(node)
    value.pop("name", None)
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _branch(node):
    return node.get("inner", []) if node.get("kind") == "CompoundStmt" else []


def _simple(statements):
    return not any(n.get("kind") in BANNED | {"IfStmt"}
                   for stmt in statements for n in _walk(stmt))


def _cond(node, pointer, positive, source):
    text = re.sub(r"\s+", "", _source_text(node, source))
    p = re.escape(pointer)
    atom = rf"(?:{p}|{p}\.get\(\))"
    if positive:
        return bool(re.fullmatch(atom, text) or
                    re.fullmatch(rf"{atom}!=nullptr|nullptr!={atom}", text))
    return bool(re.fullmatch(rf"!{atom}|{atom}==nullptr|nullptr=={atom}", text))


def _moves(node, pointer, source):
    pattern = rf"std\s*::\s*move\s*\(\s*{re.escape(pointer)}\s*\)"
    return [n for n in _walk(node) if n.get("kind") == "CallExpr"
            and re.fullmatch(pattern, _source_text(n, source))]


def _interferes(statements, pointer):
    return any(pointer in _name_refs(n) and n.get("kind") in
               {"CallExpr", "CXXMemberCallExpr", "CXXOperatorCallExpr"}
               for stmt in statements for n in _walk(stmt))


def _nonnull_reinit(stmt, pointer, source):
    text = re.sub(r"\s+", "", _source_text(stmt, source))
    p = re.escape(pointer)
    return bool(re.fullmatch(rf"{p}\.reset\(new[^;]*\);?", text) or
                re.fullmatch(rf"{p}=std::make_unique<[^;]+;?", text))


def _static_proof(fn, sink, source, language, tree=None):
    outside = "outside_narrow_whitelist"
    if language != "c++" or not _macro_safe(fn):
        return outside
    if any(n.get("kind") in BANNED for n in _walk(fn)):
        return outside
    sinks = [n for n in _walk(fn) if _sink(n)]
    if len(sinks) != 1 or sinks[0] is not sink:
        return outside
    refs = {name for name in _name_refs(sink) if name and not name.startswith("operator")}
    if len(refs) != 1:
        return outside
    pointer = next(iter(refs))
    declarations = [n for n in _walk(fn) if n.get("kind") in {"VarDecl", "ParmVarDecl"}
                    and n.get("name") == pointer]
    if len(declarations) != 1:
        return outside
    decl = declarations[0]
    types = decl.get("type", {})
    if not any("unique_ptr" in types.get(key, "") for key in ("qualType", "desugaredQualType")):
        return outside
    body = next(n for n in fn.get("inner", []) if n.get("kind") == "CompoundStmt")
    top = body.get("inner", [])
    sink_start = _span(sink, source)[0]
    si = next((i for i, stmt in enumerate(top) if _span(stmt, source)
               and _span(stmt, source)[0] <= sink_start <= _span(stmt, source)[1]), None)
    if si is None or any(n.get("kind") == "UnaryOperator" and n.get("opcode") == "&"
                         and pointer in _name_refs(n) for n in _walk(body)):
        return outside
    for gi, guard in enumerate(top[:si]):
        if guard.get("kind") != "IfStmt":
            continue
        children = guard.get("inner", [])
        if (len(children) == 2 and _cond(children[0], pointer, False, source)
            and _branch(children[1]) and _simple(_branch(children[1]))
            and _branch(children[1])[-1].get("kind") == "ReturnStmt"
            and not any(n.get("kind") == "IfStmt" for n in top[gi+1:si])
            and not _interferes(top[gi+1:si], pointer)):
            return "narrow_ast_uam_early_return"
    target = top[si]
    if target.get("kind") == "IfStmt":
        children = target.get("inner", [])
        if len(children) == 2 and _cond(children[0], pointer, True, source):
            then = _branch(children[1])
            if then and _simple(then) and any(n is sink for n in _walk(children[1])):
                before = then[:next(i for i, stmt in enumerate(then)
                                    if any(n is sink for n in _walk(stmt)))]
                if not _interferes(before, pointer):
                    return "narrow_ast_uam_positive_branch"
    moves = _moves(body, pointer, source)
    initialized = decl.get("kind") == "VarDecl" and bool(
        re.search(r"make_unique\s*<|\bnew\b", _source_text(decl, source)))
    if not initialized or not moves:
        return outside
    for i, stmt in enumerate(top[:si]):
        if stmt.get("kind") != "IfStmt":
            continue
        children = stmt.get("inner", [])
        if len(children) != 2:
            continue
        branch = _branch(children[1])
        if not branch or not _simple(branch) or not all(any(m is n for n in _walk(stmt)) for m in moves):
            continue
        last_move = max(j for j, part in enumerate(branch) if _moves(part, pointer, source))
        reinits = [j for j in range(last_move+1, len(branch))
                   if _nonnull_reinit(branch[j], pointer, source)]
        if reinits and not _interferes(branch[reinits[-1]+1:] + top[i+1:si], pointer):
            return "narrow_ast_uam_reinit_reset"
    for i, stmt in enumerate(top[:si]):
        if _nonnull_reinit(stmt, pointer, source) and all(
                any(m is n for part in top[:i] for n in _walk(part)) for m in moves):
            if not _interferes(top[i+1:si], pointer):
                return "narrow_ast_uam_reinit_reset"
    for i, stmt in enumerate(top[:si]):
        if stmt.get("kind") != "IfStmt":
            continue
        children = stmt.get("inner", [])
        branches = [_branch(n) for n in children[1:]]
        if any(branch and _simple(branch) and branch[-1].get("kind") == "ReturnStmt"
               and all(any(m is n for part in branch for n in _walk(part)) for m in moves)
               for branch in branches) and not _interferes(top[i+1:si], pointer):
            return "narrow_ast_uam_exclusive_branch"
    if target.get("kind") == "IfStmt":
        children = target.get("inner", [])
        if len(children) == 3:
            branches = [_branch(n) for n in children[1:]]
            for j in (0, 1):
                here, other = branches[j], branches[1-j]
                if (here and other and _simple(here) and _simple(other)
                    and any(n is sink for part in here for n in _walk(part))
                    and all(any(m is n for part in other for n in _walk(part)) for m in moves)):
                    before = here[:next(k for k, part in enumerate(here)
                                        if any(n is sink for n in _walk(part)))]
                    if not _interferes(before, pointer):
                        return "narrow_ast_uam_exclusive_branch"
    return outside


def _axis(fn, proof, sinks=()):
    if proof in PROOFS:
        return PROOFS[proof]
    nodes = list(_walk(fn))
    if any(n.get("kind") == "MemberExpr" and n.get("name") == "get" for n in nodes):
        return "raw_get_after_move"
    if any(n.get("kind") == "IfStmt" and any(
            c.get("kind") == "UnaryOperator" and c.get("opcode") == "!"
            for c in _walk(n.get("inner", [{}])[0])) for n in nodes):
        return "non_exiting_null_check"
    if any(n.get("kind") == "IfStmt" and any(
            c.get("kind") == "CallExpr" and "move" in _name_refs(c)
            for c in _walk(n)) for n in nodes):
        return "conditional_move_unguarded"
    if any(n.get("kind") == "CallExpr" and any(
            c.get("kind") == "CallExpr" and "move" in _name_refs(c)
            for child in n.get("inner", [])[1:] for c in _walk(child)) for n in nodes):
        return "uam_by_value_call"
    return "direct_uam_move_assign"
