"""Narrow C++17 safety proofs for non-owning string views and buffer pointers."""
import re
from .common import (_walk, _function, _point, _span, _source_text,
                     _name_refs, _macro_safe, _count)
from .cpp_uam import _fingerprint

BANNED = {"ForStmt", "CXXForRangeStmt", "WhileStmt", "DoStmt",
          "SwitchStmt", "GotoStmt", "LambdaExpr"}
PROOFS = {"narrow_ast_dview_owning_local": "owning_local_string_guard",
          "narrow_ast_dview_early_return": "early_return_guard",
          "narrow_ast_dview_rebind": "rebind_view_guard",
          "narrow_ast_dview_exclusive_branch": "exclusive_else_branch"}


def _text(node, source):
    return re.sub(r"\s+", "", _source_text(node, source))


def _contains(root, node):
    return any(n is node for n in _walk(root))


def _branch(node):
    return node.get("inner", []) if node.get("kind") == "CompoundStmt" else []


def _flat(node):
    return not any(n.get("kind") in BANNED | {"IfStmt"} for n in _walk(node))


def _mutation(node, owner, source):
    text = _text(node, source)
    name = re.escape(owner)
    return bool(re.search(
        rf"\b{name}\.(?:append|assign|clear|resize|reserve|push_back|erase|replace|swap)\("
        rf"|\b{name}(?:\+=|=(?!=))", text))


def _rebind(node, view, owner, pointer, source):
    text = _text(node, source)
    value = rf"{re.escape(owner)}\.(?:c_str|data)\(\)" if pointer else re.escape(owner)
    return bool(re.fullmatch(rf"{re.escape(view)}={value};?", text))


def _interferes(node, owner, view, source):
    if _rebind(node, view, owner, False, source) or _rebind(node, view, owner, True, source):
        return False
    if node.get("kind") == "IfStmt":
        parts = node.get("inner", [])
        return any(_interferes(part, owner, view, source)
                   for arm in parts[1:] for part in _branch(arm)) or _interferes(parts[0], owner, view, source)
    for call in _walk(node):
        if call.get("kind") not in {"CallExpr", "CXXMemberCallExpr", "CXXOperatorCallExpr"}:
            continue
        refs = set(_name_refs(call))
        if not refs & {owner, view}:
            continue
        text = _text(call, source)
        if re.fullmatch(rf"{re.escape(owner)}\.(?:append|assign|clear|resize|reserve|push_back|erase|replace|swap)\(.*\)", text):
            continue
        if re.fullmatch(rf"{re.escape(view)}={re.escape(owner)}", text):
            continue
        return True
    return False


def find_sinks(fn, source):
    declarations = {n.get("name"): str(n.get("type", {}))
                    for n in _walk(fn) if n.get("kind") == "VarDecl"}
    views = {name for name, typ in declarations.items() if name and "string_view" in typ}
    pointers = {name for name, typ in declarations.items()
                if name and "char" in typ and "*" in typ}
    sinks = []
    for node in _walk(fn):
        kind = node.get("kind")
        refs = set(_name_refs(node))
        if (kind == "CXXOperatorCallExpr" and "operator[]" in refs and refs & views
            or kind == "ArraySubscriptExpr" and refs & pointers
            or kind == "UnaryOperator" and node.get("opcode") == "*" and refs & pointers):
            sinks.append(node)
    return sinks


def _static_proof(fn, sink, source, language, tree=None):
    outside = "outside_narrow_whitelist"
    if language != "c++" or not _macro_safe(fn) or any(
            n.get("kind") in BANNED for n in _walk(fn)):
        return outside
    sinks = find_sinks(fn, source)
    if len(sinks) != 1 or sinks[0] is not sink:
        return outside
    refs = set(_name_refs(sink)) - {"operator[]", None}
    if len(refs) != 1:
        return outside
    view = next(iter(refs))
    declarations = [n for n in _walk(fn) if n.get("kind") == "VarDecl"
                    and n.get("name") == view]
    if len(declarations) != 1:
        return outside
    decl = declarations[0]
    typ = str(decl.get("type", {}))
    pointer = "char" in typ and "*" in typ
    if not pointer and "string_view" not in typ:
        return outside
    binding = re.search(rf"{re.escape(view)}=([A-Za-z_]\w*)"
                        + (r"\.(?:c_str|data)\(\)" if pointer else r"(?:;|$)"),
                        _text(decl, source))
    if not binding:
        return outside
    owner = binding.group(1)
    owners = [n for n in _walk(fn) if n.get("kind") == "VarDecl"
              and n.get("name") == owner and "string" in str(n.get("type", {}))
              and "string_view" not in str(n.get("type", {}))]
    if len(owners) != 1:
        return outside
    if any(n.get("kind") == "UnaryOperator" and n.get("opcode") == "&"
           and {owner, view} & set(_name_refs(n)) for n in _walk(fn)):
        return outside
    body = next((n for n in fn.get("inner", []) if n.get("kind") == "CompoundStmt"), None)
    if body is None:
        return outside
    top = body.get("inner", [])
    vi = next((i for i, stmt in enumerate(top) if _contains(stmt, decl)), None)
    si = next((i for i, stmt in enumerate(top) if _contains(stmt, sink)), None)
    if vi is None or si is None or vi >= si:
        return outside
    before = top[vi+1:si]
    target = top[si]
    if any(_interferes(stmt, owner, view, source) for stmt in before):
        return outside
    mutations = [stmt for stmt in before if _mutation(stmt, owner, source)]
    if target.get("kind") == "IfStmt" and not mutations and len(target.get("inner", [])) == 3:
        parts = target["inner"]
        for here, other in ((_branch(parts[1]), _branch(parts[2])),
                            (_branch(parts[2]), _branch(parts[1]))):
            if (here and other and all(_flat(stmt) for stmt in here + other)
                and any(_contains(stmt, sink) for stmt in here)
                and any(_mutation(stmt, owner, source) for stmt in other)
                and not any(_mutation(stmt, owner, source) for stmt in here)):
                return "narrow_ast_dview_exclusive_branch"
    if not _contains(target, sink) or target.get("kind") == "IfStmt":
        return outside
    if not mutations:
        if all(_flat(stmt) for stmt in before):
            return "narrow_ast_dview_owning_local"
        return outside
    for guard in before:
        if guard.get("kind") != "IfStmt" or len(guard.get("inner", [])) != 2:
            continue
        arm = _branch(guard["inner"][1])
        if (arm and all(_flat(stmt) for stmt in arm)
            and arm[-1].get("kind") == "ReturnStmt"
            and all(_contains(guard, item) for item in mutations)):
            return "narrow_ast_dview_early_return"
    for item in before:
        if item.get("kind") == "IfStmt" and len(item.get("inner", [])) == 2:
            arm = _branch(item["inner"][1])
            if (arm and all(_flat(stmt) for stmt in arm)
                and all(_contains(item, change) for change in mutations)):
                changes = [i for i, stmt in enumerate(arm) if _mutation(stmt, owner, source)]
                binds = [i for i, stmt in enumerate(arm)
                         if _rebind(stmt, view, owner, pointer, source)]
                if (changes and binds and max(changes) < min(binds)
                    and not any(".clear(" in _text(stmt, source) for stmt in arm)):
                    return "narrow_ast_dview_rebind"
        if (_rebind(item, view, owner, pointer, source)
            and all(before.index(change) < before.index(item) for change in mutations)
            and not any(".clear(" in _text(change, source) for change in mutations)):
            return "narrow_ast_dview_rebind"
    return outside



def _axis(fn, proof, sinks=()):
    if proof in PROOFS:
        return PROOFS[proof]
    nodes = list(_walk(fn))
    strings = {n.get("name") for n in nodes
               if n.get("kind") in {"VarDecl", "ParmVarDecl"}
               and "string" in str(n.get("type", {}))
               and "string_view" not in str(n.get("type", {}))}
    def string_op(node, name):
        inner = node.get("inner", [])
        return (node.get("kind") == "CXXOperatorCallExpr" and len(inner) >= 2
                and name in _name_refs(inner[0])
                and bool(strings & set(_name_refs(inner[1]))))
    if any(n.get("kind") == "MemberExpr" and n.get("name") in
           {"append", "push_back", "resize", "reserve", "insert", "replace", "erase"}
           or string_op(n, "operator+=") for n in nodes):
        return "mutate_append_after_view"
    if any(n.get("kind") == "MemberExpr" and n.get("name") in {"assign", "clear"}
           or string_op(n, "operator=") for n in nodes):
        return "cond_reassign_after_view"
    if any(n.get("kind") == "VarDecl" and "char" in str(n.get("type", {}))
           and "*" in str(n.get("type", {})) for n in nodes):
        return "temp_cstr_pointer"
    return "temp_return_string_view"
