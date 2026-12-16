"""Narrow C++17 safety proofs for vector element pointer and reference lifetimes."""
import re
from .common import (_walk, _function, _point, _span, _source_text,
                     _name_refs, _macro_safe, _count)
from .cpp_uam import _fingerprint

BANNED = {"CXXForRangeStmt", "WhileStmt", "DoStmt",
          "SwitchStmt", "GotoStmt", "LambdaExpr"}
PROOFS = {"narrow_ast_vecinv_post_capture": "post_mutate_capture_guard",
          "narrow_ast_vecinv_early_return": "early_return_guard",
          "narrow_ast_vecinv_rebind_ptr": "rebind_ptr_guard",
          "narrow_ast_vecinv_exclusive_branch": "exclusive_else_branch",
          "narrow_ast_vecinv_loop_local_ref_reinit": "loop_local_ref_reinit"}

def _text(node, source):
    return re.sub(r"\s+", "", _source_text(node, source))

def _contains(root, node):
    return any(n is node for n in _walk(root))

def _branch(node):
    return node.get("inner", []) if node.get("kind") == "CompoundStmt" else []

def _flat(node):
    return not any(n.get("kind") in BANNED | {"IfStmt"} for n in _walk(node))

def _mutation(node, vector, source):
    return bool(re.search(
        rf"\b{re.escape(vector)}\.(?:push_back|emplace_back|insert|resize|reserve|clear|assign)\(",
        _text(node, source)))

def _rebind(node, pointer, vector, source):
    p, v = re.escape(pointer), re.escape(vector)
    return bool(re.fullmatch(rf"{p}=(?:{v}\.data\(\)|&{v}\[0\]);?", _text(node, source)))

def _interferes(node, vector, item, source):
    if _rebind(node, item, vector, source):
        return False
    if node.get("kind") == "IfStmt":
        parts = node.get("inner", [])
        return any(_interferes(part, vector, item, source)
                   for arm in parts[1:] for part in _branch(arm)) or _interferes(parts[0], vector, item, source)
    for call in _walk(node):
        if call.get("kind") not in {"CallExpr", "CXXMemberCallExpr", "CXXOperatorCallExpr"}:
            continue
        if not set(_name_refs(call)) & {vector, item}:
            continue
        if re.fullmatch(
                rf"{re.escape(vector)}\.(?:push_back|emplace_back|insert|resize|reserve|clear|assign)\(.*\)",
                _text(call, source)):
            continue
        return True
    return False

def find_sinks(fn, source):
    declarations = {n.get("name"): str(n.get("type", {}))
                    for n in _walk(fn) if n.get("kind") == "VarDecl"}
    pointers = {name for name, typ in declarations.items()
                if name and "*" in typ and "vector" not in typ}
    references = {name for name, typ in declarations.items()
                  if name and "&" in typ and "vector" not in typ}
    sinks = []
    for node in _walk(fn):
        kind = node.get("kind")
        refs = set(_name_refs(node))
        if (kind == "UnaryOperator" and node.get("opcode") == "*" and refs & pointers
            or kind == "ArraySubscriptExpr" and refs & pointers
            or kind == "MemberExpr" and node.get("isArrow") is True and refs & pointers
            or kind == "ImplicitCastExpr" and node.get("castKind") == "LValueToRValue"
            and refs & references and any(child.get("kind") == "DeclRefExpr"
                                          for child in node.get("inner", []))):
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
    refs = set(_name_refs(sink)) - {None}
    if len(refs) != 1:
        return outside
    item = next(iter(refs))
    declarations = [n for n in _walk(fn) if n.get("kind") == "VarDecl"
                    and n.get("name") == item]
    if len(declarations) != 1:
        return outside
    decl = declarations[0]
    typ = str(decl.get("type", {}))
    pointer = "*" in typ and "vector" not in typ
    reference = "&" in typ and "vector" not in typ
    if not (pointer or reference):
        return outside
    access = r"(?:\.data\(\)|\[(?:0|1|[A-Za-z_]\w*)\]|\.front\(\)|\.back\(\)|\.at\((?:0|1)\))"
    binding = re.search(rf"{re.escape(item)}=([A-Za-z_]\w*){access}", _text(decl, source))
    if not binding and pointer:
        binding = re.search(rf"{re.escape(item)}=&([A-Za-z_]\w*){access}", _text(decl, source))
    if not binding:
        return outside
    vector = binding.group(1)
    owners = [n for n in _walk(fn) if n.get("kind") == "VarDecl"
              and n.get("name") == vector and "vector" in str(n.get("type", {}))]
    if len(owners) != 1:
        return outside
    if any(n.get("kind") == "UnaryOperator" and n.get("opcode") == "&"
           and item in _name_refs(n) for n in _walk(fn)):
        return outside
    body = next((n for n in fn.get("inner", []) if n.get("kind") == "CompoundStmt"), None)
    if body is None:
        return outside
    top = body.get("inner", [])
    ai = next((i for i, stmt in enumerate(top) if _contains(stmt, decl)), None)
    si = next((i for i, stmt in enumerate(top) if _contains(stmt, sink)), None)
    if ai is None or si is None:
        return outside
    loops = [n for n in _walk(fn) if n.get("kind") == "ForStmt"]
    if loops:
        if len(loops) != 1 or ai != si or top[ai] is not loops[0]:
            return outside
        loop_body = _branch(top[ai]["inner"][-1])
        li = next((i for i, stmt in enumerate(loop_body) if _contains(stmt, decl)), None)
        ls = next((i for i, stmt in enumerate(loop_body) if _contains(stmt, sink)), None)
        if not loop_body or li is None or ls is None or li >= ls: return outside
        prior, later = loop_body[li+1:ls], loop_body[ls+1:]
        arms = [_branch(s["inner"][1]) for s in later if s.get("kind") == "IfStmt" and len(s.get("inner", [])) == 2]
        if (not any(_contains(s, owners[0]) for s in top[:ai]) or any(_interferes(s, vector, item, source) for s in top[:ai]+top[ai+1:])
            or not all(_flat(s) for s in loop_body[:ls+1]) or ".clear(" in _text(top[ai], source)
            or any(_mutation(s, vector, source) or _interferes(s, vector, item, source) for s in prior)
            or any(_interferes(s, vector, item, source) for s in later)
            or any(not (_flat(s) or (s.get("kind") == "IfStmt" and len(s.get("inner", [])) == 2 and _flat(s["inner"][0])
                        and _branch(s["inner"][1]) and all(_flat(p) for p in _branch(s["inner"][1])))) for s in later)
            or not any(_mutation(p, vector, source) for arm in arms for p in arm)):
            return outside
        return "narrow_ast_vecinv_loop_local_ref_reinit"
    if ai >= si: return outside
    before = top[ai+1:si]
    target = top[si]
    if any(_interferes(stmt, vector, item, source) for stmt in before):
        return outside
    mutations = [stmt for stmt in before if _mutation(stmt, vector, source)]
    if target.get("kind") == "IfStmt" and not mutations and len(target.get("inner", [])) == 3:
        parts = target["inner"]
        for here, other in ((_branch(parts[1]), _branch(parts[2])),
                            (_branch(parts[2]), _branch(parts[1]))):
            if (here and other and all(_flat(stmt) for stmt in here + other)
                and any(_contains(stmt, sink) for stmt in here)
                and any(_mutation(stmt, vector, source) for stmt in other)
                and not any(_mutation(stmt, vector, source) for stmt in here)):
                return "narrow_ast_vecinv_exclusive_branch"
    if not _contains(target, sink) or target.get("kind") == "IfStmt":
        return outside
    if not mutations:
        if all(_flat(stmt) for stmt in before) and all(
                not _interferes(stmt, vector, item, source) for stmt in top[:ai]):
            return "narrow_ast_vecinv_post_capture"
        return outside
    for guard in before:
        if guard.get("kind") != "IfStmt" or len(guard.get("inner", [])) != 2:
            continue
        arm = _branch(guard["inner"][1])
        if (arm and all(_flat(stmt) for stmt in arm)
            and arm[-1].get("kind") == "ReturnStmt"
            and all(_contains(guard, item) for item in mutations)):
            return "narrow_ast_vecinv_early_return"
    if pointer:
        for stmt in before:
            if stmt.get("kind") == "IfStmt" and len(stmt.get("inner", [])) == 2:
                arm = _branch(stmt["inner"][1])
                if (arm and all(_flat(part) for part in arm)
                    and all(_contains(stmt, change) for change in mutations)):
                    changes = [i for i, part in enumerate(arm)
                               if _mutation(part, vector, source)]
                    binds = [i for i, part in enumerate(arm)
                             if _rebind(part, item, vector, source)]
                    if (changes and binds and max(changes) < min(binds)
                        and not any(".clear(" in _text(part, source) for part in arm)):
                        return "narrow_ast_vecinv_rebind_ptr"
            if (_rebind(stmt, item, vector, source)
                and all(before.index(change) < before.index(stmt) for change in mutations)
                and not any(".clear(" in _text(change, source) for change in mutations)):
                return "narrow_ast_vecinv_rebind_ptr"
    return outside

def _axis(fn, proof, sinks=()):
    if proof in PROOFS:
        return PROOFS[proof]
    nodes = list(_walk(fn))
    if any(n.get("kind") == "VarDecl" and "&" in str(n.get("type", {}))
           and "vector" not in str(n.get("type", {})) for n in nodes):
        return "push_back_after_elem_ref"
    if any(n.get("kind") == "MemberExpr" and n.get("name") == "reserve"
           for n in nodes):
        return "reserve_or_resize_after_addr"
    if any(n.get("kind") == "MemberExpr" and n.get("name") == "resize"
           for n in nodes):
        return "cond_mutate_unguarded"
    return "push_back_after_data_ptr"
