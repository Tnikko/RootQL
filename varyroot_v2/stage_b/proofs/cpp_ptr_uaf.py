"""Narrow C++17 proof of safe raw escapes from unique_ptr::get()."""
import re
from .common import (_walk, _function, _point, _span, _source_text,
                     _name_refs, _macro_safe, _count)
from .cpp_uam import _fingerprint

BANNED = {"ForStmt", "CXXForRangeStmt", "WhileStmt", "DoStmt", "SwitchStmt",
          "GotoStmt", "LambdaExpr"}
PROOFS = {"narrow_ast_ptruaf_early_return": "early_return_guard",
          "narrow_ast_ptruaf_rebind_raw": "rebind_raw_guard",
          "narrow_ast_ptruaf_release_ownership": "release_ownership_guard",
          "narrow_ast_ptruaf_exclusive_branch": "exclusive_else_branch"}


def _sink(node):
    if node.get("kind") == "MemberExpr" and node.get("isArrow") is True:
        return not any(n.get("kind") == "CXXOperatorCallExpr"
                       for child in node.get("inner", []) for n in _walk(child))
    return (node.get("kind") == "UnaryOperator" and node.get("opcode") == "*"
            or node.get("kind") == "ArraySubscriptExpr")


def _branch(node):
    return node.get("inner", []) if node.get("kind") == "CompoundStmt" else []


def _flat(node):
    return not any(n.get("kind") in BANNED | {"IfStmt"} for n in _walk(node))


def _text(node, source):
    return re.sub(r"\s+", "", _source_text(node, source))


def _mutations(node, owner, source):
    text = _text(node, source)
    o = re.escape(owner)
    return bool(re.search(rf"\b{o}\.reset\(|\b{o}=(?!=)|std::move\({o}\)", text))


def _nulling(node, owner, source):
    if node.get("kind") == "IfStmt" and len(node.get("inner", [])) == 2:
        branch = _branch(node["inner"][1])
        return len(branch) == 1 and _nulling(branch[0], owner, source)
    text = _text(node, source)
    o = re.escape(owner)
    return bool(re.fullmatch(rf"{o}\.reset\(\);?|{o}=nullptr;?|[^;]*std::move\({o}\)[^;]*;?", text))


def _nonnull(node, owner, source):
    if node.get("kind") == "IfStmt" and len(node.get("inner", [])) == 2:
        branch = _branch(node["inner"][1])
        return len(branch) == 1 and _nonnull(branch[0], owner, source)
    text = _text(node, source)
    o = re.escape(owner)
    return bool(re.fullmatch(rf"{o}\.reset\(new[^;]*\);?|{o}=std::make_unique<[^;]+;?", text))


def _rebind(node, raw, owner, source):
    return bool(re.fullmatch(rf"{re.escape(raw)}={re.escape(owner)}\.get\(\);?",
                             _text(node, source)))


def _guard(node, owner, source):
    text = _text(node, source)
    o = re.escape(owner)
    return bool(re.fullmatch(rf"!{o}|{o}==nullptr|nullptr=={o}", text))


def _contains(root, node):
    return any(n is node for n in _walk(root))


def _static_proof(fn, sink, source, language, tree=None):
    outside = "outside_narrow_whitelist"
    if language != "c++" or not _macro_safe(fn) or any(
            n.get("kind") in BANNED for n in _walk(fn)):
        return outside
    sinks = [n for n in _walk(fn) if _sink(n)]
    if len(sinks) != 1 or sinks[0] is not sink:
        return outside
    refs = set(_name_refs(sink)) - {None}
    if len(refs) != 1:
        return outside
    raw = next(iter(refs))
    raw_decls = [n for n in _walk(fn) if n.get("kind") == "VarDecl" and n.get("name") == raw
                 and any("*" in n.get("type", {}).get(k, "")
                         for k in ("qualType", "desugaredQualType"))]
    if len(raw_decls) != 1:
        return outside
    raw_decl = raw_decls[0]
    binding = re.fullmatch(rf"(?:auto|[\w:<>]+)\*?{re.escape(raw)}=([\w]+)\.get\(\)",
                           _text(raw_decl, source))
    if not binding:
        return outside
    owner = binding.group(1)
    owners = [n for n in _walk(fn) if n.get("kind") == "VarDecl" and n.get("name") == owner
              and "unique_ptr" in str(n.get("type", {}))
              and re.search(r"make_unique\s*<|\bnew\b", _source_text(n, source))]
    if len(owners) != 1 or any(n.get("kind") == "UnaryOperator" and n.get("opcode") == "&"
                               and {raw, owner} & set(_name_refs(n)) for n in _walk(fn)):
        return outside
    body = next((n for n in fn.get("inner", []) if n.get("kind") == "CompoundStmt"), None)
    if body is None:
        return outside
    top = body.get("inner", [])
    si = next((i for i, stmt in enumerate(top) if _contains(stmt, sink)), None)
    ri = next((i for i, stmt in enumerate(top) if _contains(stmt, raw_decl)), None)
    if si is None or ri is None or ri >= si:
        return outside
    before = top[ri+1:si]
    target = top[si]
    for stmt in before:
        for node in _walk(stmt):
            if (node.get("kind") in {"CallExpr", "CXXMemberCallExpr", "CXXOperatorCallExpr"}
                and not (stmt.get("kind") == "IfStmt" and _guard(stmt["inner"][0], owner, source)
                         and _contains(stmt["inner"][0], node))
                and {owner, raw} & set(_name_refs(node))
                and not re.search(rf"\b{re.escape(owner)}\.(?:reset|get|release)\(|"
                                  rf"\b{re.escape(owner)}=|std::move\({re.escape(owner)}\)",
                                  _text(node, source))):
                return outside
    mutations = [stmt for stmt in before if _mutations(stmt, owner, source)]
    releases = [stmt for stmt in before if re.search(
        rf"\b{re.escape(owner)}\.release\(\)", _text(stmt, source))]
    deletes = [stmt for stmt in before if any(n.get("kind") == "CXXDeleteExpr" for n in _walk(stmt))]
    raw_writes = [stmt for stmt in before if any(n.get("kind") == "BinaryOperator"
                  and n.get("opcode") == "=" and raw in _name_refs((n.get("inner") or [{}])[0])
                  for n in _walk(stmt))]
    if releases and not mutations and not deletes and not raw_writes and all(
            _flat(stmt) or (stmt.get("kind") == "IfStmt" and len(stmt.get("inner", [])) == 2
            and _branch(stmt["inner"][1]) and all(_flat(s) for s in _branch(stmt["inner"][1])))
            for stmt in before) and not any(
            n.get("kind") == "CXXDeleteExpr" for n in _walk(target)):
        return "narrow_ast_ptruaf_release_ownership"
    if releases or deletes:
        return outside
    if target.get("kind") == "IfStmt" and not mutations:
        parts = target.get("inner", [])
        if len(parts) == 3:
            for here, other in ((_branch(parts[1]), _branch(parts[2])),
                                (_branch(parts[2]), _branch(parts[1]))):
                if (here and other and all(_flat(s) for s in here + other)
                    and any(_contains(s, sink) for s in here)
                    and any(_mutations(s, owner, source) for s in other)
                    and not raw_writes):
                    first = next(i for i, s in enumerate(here) if _contains(s, sink))
                    if not any(_mutations(s, owner, source) for s in here[:first]):
                        return "narrow_ast_ptruaf_exclusive_branch"
    if not mutations or not _contains(target, sink) or target.get("kind") == "IfStmt":
        return outside
    for stmt in before:
        if stmt.get("kind") != "IfStmt":
            continue
        parts = stmt.get("inner", [])
        branch = _branch(parts[1]) if len(parts) == 2 else []
        if (branch and all(_flat(s) for s in branch)
            and branch[-1].get("kind") == "ReturnStmt"
            and all(_contains(stmt, m) for m in mutations) and not raw_writes
            and not any(_mutations(s, owner, source) for s in top[top.index(stmt)+1:si])):
            return "narrow_ast_ptruaf_early_return"
    for i, stmt in enumerate(before):
        if stmt.get("kind") != "IfStmt" or len(stmt.get("inner", [])) != 2:
            continue
        condition, arm = stmt["inner"]
        branch = _branch(arm)
        if (_guard(condition, owner, source) and branch and _flat(arm)
            and branch[-1].get("kind") == "ReturnStmt" and not raw_writes
            and all(_nulling(m, owner, source) for m in mutations)
            and not any(_mutations(s, owner, source) for s in before[i+1:])):
            return "narrow_ast_ptruaf_early_return"
    if raw_writes and len(raw_writes) == len(mutations) == 1:
        stmt=raw_writes[0]
        parts=stmt.get("inner", []) if stmt.get("kind") == "IfStmt" else []
        branch=_branch(parts[1]) if len(parts) == 2 else []
        if branch and all(_flat(s) for s in branch):
            changes=[i for i,s in enumerate(branch) if _nonnull(s, owner, source)]
            binds=[i for i,s in enumerate(branch) if _rebind(s, raw, owner, source)]
            if len(changes)==len(binds)==1 and changes[0]<binds[0]:
                return "narrow_ast_ptruaf_rebind_raw"
        if (_rebind(stmt, raw, owner, source) and
            before.index(mutations[0]) < before.index(stmt) and
            any(_nonnull(m, owner, source) for m in mutations)):
            return "narrow_ast_ptruaf_rebind_raw"
    return outside


def _axis(fn, proof, sinks=()):
    if proof in PROOFS:
        return PROOFS[proof]
    nodes=list(_walk(fn))
    if any(n.get("kind")=="DeclRefExpr" and n.get("referencedDecl",{}).get("name")=="move"
           for n in nodes):
        return "by_value_move_after_get"
    if any(n.get("kind")=="CXXOperatorCallExpr" for n in nodes):
        return "reassign_after_get"
    if any(n.get("kind")=="IfStmt" for n in nodes):
        return "conditional_reset_unguarded"
    return "reset_after_get"
