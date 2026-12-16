"""Narrow C UAF/double-free witness proofs over Clang AST shapes."""
import hashlib
import json
import re

from .common import _walk, _function, _span, _source_text, _name_refs, _macro_safe, _count

CONTROL = {"IfStmt", "ForStmt", "WhileStmt", "DoStmt", "SwitchStmt", "GotoStmt",
           "CXXForRangeStmt", "ConditionalOperator"}
LIB_SINKS = {"memcpy", "memmove", "memset", "strcpy", "strncpy", "strcat",
             "strcmp", "strncmp", "strlen", "memcmp"}
CASTS = {"ImplicitCastExpr", "CStyleCastExpr", "ParenExpr", "ConstantExpr"}
UNEVALUATED = {"UnaryExprOrTypeTraitExpr", "SizeofOperator", "AlignofOperator"}


def _fingerprint(node):
    excluded = {"id", "loc", "range", "mangledName", "referencedDecl",
                "referencedMemberDecl", "previousDecl"}
    def clean(item):
        if isinstance(item, dict):
            return {k: clean(v) for k, v in item.items() if k not in excluded}
        if isinstance(item, list):
            return [clean(v) for v in item]
        return item
    normalized = clean(node)
    normalized.pop("name", None)
    return hashlib.sha256(json.dumps(normalized, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


def _atom(node):
    while node.get("kind") in CASTS and len(node.get("inner", [])) == 1:
        node = node["inner"][0]
    return node


def _ref(node):
    node = _atom(node)
    if node.get("kind") == "DeclRefExpr":
        decl = node.get("referencedDecl", {})
        if decl.get("kind") in {"VarDecl", "ParmVarDecl"}:
            return decl.get("name")
    return None


def _call_name(node):
    if node.get("kind") != "CallExpr" or not node.get("inner"):
        return None
    refs = _name_refs(node["inner"][0])
    return refs[0] if refs else None


def _release(node):
    if _call_name(node) not in {"free", "realloc"} or len(node.get("inner", [])) < 2:
        return None
    return _ref(node["inner"][1])


def _assign(node):
    if node.get("kind") == "BinaryOperator" and node.get("opcode") == "=":
        children = node.get("inner", [])
        if len(children) == 2:
            return _ref(children[0]), _atom(children[1])
    return None, None


def _children(node):
    return node.get("inner", []) if node.get("kind") == "CompoundStmt" else []


def _body(fn):
    return next(n for n in fn["inner"] if n.get("kind") == "CompoundStmt")


def _top_index(top, node):
    return next((i for i, stmt in enumerate(top)
                 if any(item is node for item in _walk(stmt))), None)


def _top_branch(top, release):
    for i, stmt in enumerate(top):
        if stmt.get("kind") != "IfStmt":
            continue
        children = stmt.get("inner", [])
        for branch in children[1:3]:
            if any(item is release for item in _walk(branch)):
                return i, stmt, branch
    return None, None, None


def _point(node, source):
    span = _span(node, source)
    return span[0] if span else (10**9, 10**9)


def _release_info(fn, source):
    releases = [(n, _release(n)) for n in _walk(fn) if n.get("kind") == "CallExpr"]
    releases = [(n, var) for n, var in releases if var]
    return min(releases, key=lambda pair: _point(pair[0], source)) if releases else (None, None)


def _aliases(fn, rel_var):
    aliases = {rel_var}
    changed = True
    while changed:
        changed = False
        for node in _walk(fn):
            if node.get("kind") == "VarDecl" and "*" in node.get("type", {}).get("qualType", ""):
                children = node.get("inner", [])
                left, right = node.get("name"), _ref(children[0]) if children else None
            else:
                left, rhs = _assign(node)
                right = _ref(rhs) if rhs else None
            if left and right and (left in aliases or right in aliases):
                old = len(aliases)
                aliases.update((left, right))
                changed |= len(aliases) != old
    return aliases


def _forbidden_alias(fn, pointer):
    for node in _walk(fn):
        if node.get("kind") == "VarDecl" and node.get("name") != pointer:
            children = node.get("inner", [])
            if children and _ref(children[0]) == pointer:
                return True
        lhs, rhs = _assign(node)
        if lhs and lhs != pointer and rhs and _ref(rhs) == pointer:
            return True
    return False


def _sink_kind(node, aliases, release):
    kind = node.get("kind")
    if node is release:
        return None
    if kind == "CallExpr":
        name = _call_name(node)
        if name in {"free", "realloc"} and _release(node) in aliases:
            return "release"
        if name in LIB_SINKS and any(
                set(_name_refs(arg)) & aliases for arg in node.get("inner", [])[1:]):
            return "lib"
    if kind == "MemberExpr" and node.get("isArrow") is True:
        return "deref" if set(_name_refs(node)) & aliases else None
    if kind == "UnaryOperator" and node.get("opcode") == "*":
        return "deref" if set(_name_refs(node)) & aliases else None
    if kind == "ArraySubscriptExpr":
        return "deref" if set(_name_refs(node)) & aliases else None
    return None


def find_sinks(fn, source):
    release, rel_var = _release_info(fn, source)
    if release is None:
        return []
    aliases = _aliases(fn, rel_var)
    start = _point(release, source)
    top = _children(_body(fn))
    _, _, rel_branch = _top_branch(top, release)
    def candidates(node, unevaluated=False):
        if node.get("kind") in UNEVALUATED:
            unevaluated = True
        kind = None if unevaluated else _sink_kind(node, aliases, release)
        if kind and _point(node, source) > start:
            yield node, kind
        for child in node.get("inner", []):
            yield from candidates(child, unevaluated)
    found = list(candidates(_body(fn)))
    def rank(pair):
        node, kind = pair
        in_branch = rel_branch is not None and any(x is node for x in _walk(rel_branch))
        return (2 if kind == "release" else 0) + int(in_branch), _point(node, source)
    return [node for node, _ in sorted(found, key=rank)]


def _null_check(node, pointer, source):
    text = re.sub(r"\s+", "", _source_text(node, source))
    p = re.escape(pointer)
    return bool(text == "!" + pointer or re.fullmatch(
        rf"(?:{p}==(?:NULL|0)|(?:NULL|0)=={p})", text))


def _positive_check(node, pointer, source):
    text = re.sub(r"\s+", "", _source_text(node, source))
    p = re.escape(pointer)
    return bool(text == pointer or re.fullmatch(
        rf"(?:{p}!=(?:NULL|0)|(?:NULL|0)!={p})", text))


def _guard(stmt, pointer, source, positive=False):
    children = stmt.get("inner", [])
    check = _positive_check if positive else _null_check
    return (stmt.get("kind") == "IfStmt" and len(children) == 2
            and children[1].get("kind") == "CompoundStmt"
            and check(children[0], pointer, source))


def _direct_return(branch):
    return bool(branch and branch[-1].get("kind") == "ReturnStmt"
                and not any(n.get("kind") in CONTROL for stmt in branch
                            for n in _walk(stmt)))


def _surviving_safe(top, start, rel_var, source):
    """Check the linear surviving path: any cleanup is final."""
    saw_cleanup = False
    cleanups = 0
    for stmt in top[start:]:
        if stmt.get("kind") == "IfStmt":
            if not (_guard(stmt, rel_var, source) and
                    _direct_return(_children(stmt["inner"][1]))):
                return False
            continue
        for node in _walk(stmt):
            if _assign(node)[0] == rel_var:
                return False
            if node.get("kind") == "CallExpr" and _call_name(node) not in {"free"} | LIB_SINKS:
                return False
            if node.get("kind") == "CallExpr" and _call_name(node) == "free" and _release(node) == rel_var:
                cleanups += 1
                if cleanups > 1:
                    return False
                saw_cleanup = True
            elif saw_cleanup and _sink_kind(node, {rel_var}, None) in {"deref", "lib", "release"}:
                return False
            elif saw_cleanup and node.get("kind") == "CallExpr" and _call_name(node) == "free":
                return False
        if saw_cleanup and any(_sink_kind(n, {rel_var}, None) in {"deref", "lib"}
                               for later in top[top.index(stmt)+1:] for n in _walk(later)):
            return False
    return True


def _static_proof(fn, sink, source, language, tree=None):
    bad = "outside_narrow_whitelist"
    release, pointer = _release_info(fn, source)
    sinks = find_sinks(fn, source)
    if language != "c" or not _macro_safe(fn) or not release or not sinks:
        return bad
    if any(n.get("kind") in CONTROL - {"IfStmt", "GotoStmt"} for n in _walk(fn)):
        return bad
    if any(n.get("kind") == "UnaryOperator" and n.get("opcode") == "&"
           and pointer in _name_refs(n) for n in _walk(fn)):
        return bad
    if _forbidden_alias(fn, pointer):
        return bad
    if any(_sink_kind(s, {pointer}, release) is None or
           pointer not in _name_refs(s) for s in sinks):
        return bad
    top = _children(_body(fn))
    ri, branch_if, branch = _top_branch(top, release)
    if branch_if is None or branch.get("kind") != "CompoundStmt":
        return bad
    parts = _children(branch)
    rel_i = _top_index(parts, release)
    if rel_i is None:
        return bad
    # The only control before the release may be a separate allocation check.
    prior = top[:ri]
    guards = [s for s in prior if s.get("kind") == "IfStmt"]
    if len(guards) > 1 or any(not _guard(g, pointer, source) or
                              not _direct_return(_children(g["inner"][1])) or
                              any(_release(n) or _assign(n)[0] == pointer for n in _walk(g))
                              for g in guards):
        return bad
    if any(n.get("kind") == "IfStmt" for stmt in parts for n in _walk(stmt)
           if n is not branch_if):
        nested = True
    else:
        nested = False
    after = top[ri+1:]
    outside = [s for s in sinks if not any(n is s for n in _walk(branch))]
    in_other = []
    if len(branch_if["inner"]) == 3:
        other = branch_if["inner"][2] if branch is branch_if["inner"][1] else branch_if["inner"][1]
        in_other = [s for s in sinks if any(n is s for n in _walk(other))]
    # The heap replacement is checked before the no-nested-control-flow rules.
    if len(branch_if["inner"]) == 2 and rel_i is not None:
        if len(parts) >= rel_i + 3 and parts[rel_i] is release:
            lhs2, rhs2 = _assign(parts[rel_i+1])
            guard2 = parts[rel_i+2]
            if (lhs2 == pointer and rhs2 and _call_name(rhs2) in {"malloc", "calloc"}
                and _guard(guard2, pointer, source)
                and _direct_return(_children(guard2["inner"][1]))
                and not any(n.get("kind") in CONTROL
                            for stmt in parts[rel_i+3:] for n in _walk(stmt))
                and all(_sink_kind(n, {pointer}, release) != "release"
                        for stmt in parts[rel_i+3:] for n in _walk(stmt))
                and _surviving_safe(parts, rel_i+3, pointer, source)
                and _surviving_safe(top, ri+1, pointer, source)):
                return "narrow_ast_rebind_after_free"
        if (_call_name(release) == "realloc" and len(parts) == rel_i + 3
            and parts[rel_i].get("kind") == "DeclStmt"):
            decls = [n for n in _walk(parts[rel_i]) if n.get("kind") == "VarDecl"]
            q = decls[0].get("name") if len(decls) == 1 else None
            guard2, assign2 = parts[rel_i+1:]
            lhs2, rhs2 = _assign(assign2)
            if (q and lhs2 == pointer and rhs2 and _ref(rhs2) == q
                and _guard(guard2, q, source)
                and _direct_return(_children(guard2["inner"][1]))
                and _surviving_safe(top, ri+1, pointer, source)):
                return "narrow_ast_rebind_after_free"
    # A branch that exits immediately after release leaves only its surviving arm.
    if len(branch_if["inner"]) == 2 and not nested:
        tail = parts[-1] if parts else {}
        between = parts[rel_i+1:-1]
        if (tail.get("kind") == "ReturnStmt" and not any(pointer in _name_refs(n)
            for stmt in parts[rel_i+1:] for n in _walk(stmt))
            and not any(n.get("kind") in CONTROL for stmt in between for n in _walk(stmt))
            and _surviving_safe(top, ri+1, pointer, source)):
            return "narrow_ast_early_return_after_free"
        if (tail.get("kind") == "GotoStmt"
            and not any(pointer in _name_refs(n) or n.get("kind") == "CallExpr"
                        or n.get("kind") in CONTROL
                        for stmt in between for n in _walk(stmt))
            and sum(n.get("kind") == "GotoStmt" for n in _walk(fn)) == 1
            and any(n.get("kind") == "LabelStmt"
                    and n.get("declId") == tail.get("targetLabelDeclId")
                    for stmt in after for n in _walk(stmt))
            and _surviving_safe(top, ri+1, pointer, source)):
            labels = [n for stmt in after for n in _walk(stmt) if n.get("kind") == "LabelStmt"]
            if labels and _point(labels[0], source) > max(_point(s, source) for s in sinks):
                return "narrow_ast_early_goto_after_free"
        # Null reset can render one later free(NULL) harmless.
        lhs, rhs = _assign(tail)
        reset = lhs == pointer and (rhs.get("kind") in {"GNUNullExpr", "IntegerLiteral"}
                                    and rhs.get("value", "0") == "0" or
                                    _source_text(rhs, source).strip() == "NULL") if rhs else False
        if reset and rel_i == len(parts)-2 and not any(
                pointer in _name_refs(n) for stmt in parts[rel_i+1:-1] for n in _walk(stmt)):
            later = [s for s in sinks if _point(s, source) > _point(branch_if, source)]
            if len(later) <= 1 and all(_call_name(s) == "free" for s in later):
                return "narrow_ast_null_reset_after_free"
            guard = next((s for s in after if _guard(s, pointer, source)), None)
            if (guard and all(_point(guard, source) < _point(s, source) for s in later)
                and _direct_return(_children(guard["inner"][1])) and _surviving_safe(
                    top, ri+1, pointer, source)):
                return "narrow_ast_null_reset_after_free"
            positive = next((s for s in after if _guard(s, pointer, source, positive=True)), None)
            if (positive and all(any(n is sink for n in _walk(positive))
                                for sink in later)
                and _surviving_safe(_children(positive["inner"][1]), 0, pointer, source)
                and not any(
                    n.get("kind") in CONTROL for n in _walk(positive["inner"][1]))):
                ordered = sorted(later, key=lambda s: _point(s, source))
                kinds = [_sink_kind(s, {pointer}, release) for s in ordered]
                if kinds.count("release") <= 1 and (not kinds or
                        kinds[-1] == "release" or "release" not in kinds):
                    return "narrow_ast_null_reset_after_free"
        # Stack/static fallback never permits a subsequent free.
        if lhs == pointer and rhs and rhs.get("kind") == "UnaryOperator" and rhs.get("opcode") == "&":
            refs = {n.get("referencedDecl", {}).get("id") for n in _walk(rhs)
                    if n.get("kind") == "DeclRefExpr"}
            outer = {n.get("id") for stmt in top[:ri] for n in _walk(stmt)
                     if n.get("kind") == "VarDecl"}
            static = {n.get("id") for stmt in parts[rel_i+1:-1] for n in _walk(stmt)
                      if n.get("kind") == "VarDecl" and n.get("storageClass") == "static"}
            intervening = parts[rel_i+1:-1]
            if (refs and refs <= outer | static
                and (not intervening or len(intervening) == 1
                     and intervening[0].get("kind") == "DeclStmt"
                     and all(n.get("storageClass") == "static" for n in _walk(intervening[0])
                             if n.get("kind") == "VarDecl"))
                and _surviving_safe(top, ri+1, pointer, source)
                and not any(_sink_kind(s, {pointer}, release) == "release" for s in outside)):
                return "narrow_ast_rebind_after_free"
    # Mutually exclusive release and use branches.
    if len(branch_if["inner"]) == 3:
        other = branch_if["inner"][2] if branch is branch_if["inner"][1] else branch_if["inner"][1]
        if (other.get("kind") == "CompoundStmt" and not nested
            and not any(n.get("kind") in CONTROL for n in _walk(other))
            and len(in_other) == len(sinks)
            and _surviving_safe(_children(other), 0, pointer, source)
            and all(not any(n is s for n in _walk(stmt)) for stmt in after for s in sinks)
            and not any(pointer in _name_refs(n) for stmt in parts[rel_i+1:] for n in _walk(stmt))):
            kinds = [_sink_kind(s, {pointer}, release) for s in sorted(in_other,
                     key=lambda s: _point(s, source))]
            if kinds.count("release") <= 1 and (not kinds or
                    kinds[-1] == "release" or "release" not in kinds):
                return "narrow_ast_exclusive_branch_free"
    return bad


def _axis(fn, proof, sinks=()):
    if proof.startswith("narrow_ast_"):
        return proof.removeprefix("narrow_ast_")
    if not sinks:
        return "unclassified"
    release, pointer = _release_info(fn, "")
    if release and _call_name(release) == "realloc":
        return "realloc_stale_ptr"
    if any(_call_name(s) in LIB_SINKS for s in sinks):
        return "uaf_lib_call_sink"
    first = sinks[0]
    target = _release(first) if _call_name(first) in {"free", "realloc"} else next(
        (r for r in _name_refs(first) if r not in LIB_SINKS), None)
    if pointer and target and target != pointer:
        return "alias_uaf_or_df"
    if all(_call_name(s) in {"free", "realloc"} for s in sinks):
        return "double_free_direct"
    top = _children(_body(fn))
    _, branch_if, branch = _top_branch(top, release)
    if branch is not None:
        parts = _children(branch)
        if parts and parts[-1].get("kind") not in {"ReturnStmt", "GotoStmt"}:
            return "non_exiting_free_branch"
    return "direct_uaf_deref"
