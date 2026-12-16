"""Narrow C OOB witness proofs over Clang-18 AST shapes."""
import hashlib
import json
import re

from .common import _walk, _function, _span, _source_text, _name_refs, _macro_safe, _count

LIB_WRITES = {"memcpy": 2, "memmove": 2, "memset": 2, "strncpy": 2, "snprintf": 1}
UNEVALUATED = {"UnaryExprOrTypeTraitExpr", "SizeofOperator", "AlignofOperator"}
CASTS = {"ImplicitCastExpr", "CStyleCastExpr", "ParenExpr", "ConstantExpr"}
CONTROL = {"IfStmt", "GotoStmt", "ForStmt", "WhileStmt", "DoStmt",
           "SwitchStmt", "BreakStmt", "ContinueStmt", "ConditionalOperator"}


def _fingerprint(node):
    excluded = {"id", "loc", "range", "mangledName", "referencedDecl",
                "referencedMemberDecl", "previousDecl"}
    def clean(value):
        if isinstance(value, dict):
            return {k: clean(v) for k, v in value.items() if k not in excluded}
        if isinstance(value, list):
            return [clean(v) for v in value]
        return value
    normalized = clean(node)
    normalized.pop("name", None)
    return hashlib.sha256(json.dumps(normalized, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


def _atom(node):
    while node and node.get("kind") in CASTS and len(node.get("inner", [])) == 1:
        node = node["inner"][0]
    return node or {}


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


def _element_size(type_name):
    t = type_name.replace("const ", "").strip()
    return {"char": 1, "signed char": 1, "unsigned char": 1,
            "short": 2, "short int": 2, "unsigned short": 2,
            "int": 4, "unsigned int": 4, "float": 4,
            "long": 8, "long int": 8, "unsigned long": 8,
            "double": 8}.get(t)


def _array_type(qual):
    match = re.fullmatch(r"\s*(.*?)\s*\[([0-9]+)\]\s*", qual)
    if not match or int(match.group(2)) <= 0:
        return None
    count = int(match.group(2))
    size = _element_size(match.group(1))
    return count, count * size if size else None


def _int(node):
    node = _atom(node)
    if node.get("kind") == "IntegerLiteral":
        return int(node["value"])
    if node.get("kind") == "UnaryOperator" and node.get("opcode") == "-":
        value = _int((node.get("inner") or [{}])[0])
        return -value if value is not None else None
    return None


def _const(node, capacities):
    node = _atom(node)
    value = _int(node)
    if value is not None:
        return value
    if node.get("kind") in UNEVALUATED and node.get("name") == "sizeof":
        arg = _atom((node.get("inner") or [{}])[0])
        name = _ref(arg)
        if name in capacities and _array_type(arg.get("type", {}).get("qualType", "")):
            return capacities[name][1]
        if arg.get("kind") == "ArraySubscriptExpr":
            base = _atom((arg.get("inner") or [{}])[0])
            name = _ref(base)
            if name in capacities and _array_type(base.get("type", {}).get("qualType", "")):
                count, byte_cap = capacities[name]
                return byte_cap // count if byte_cap is not None else None
        if arg.get("kind") == "UnaryOperator" and arg.get("opcode") == "*":
            return _element_size(arg.get("type", {}).get("qualType", ""))
        return _element_size(node.get("argType", {}).get("qualType", "")
                             or arg.get("type", {}).get("qualType", ""))
    if node.get("kind") == "BinaryOperator" and len(node.get("inner", [])) == 2:
        left, right = (_const(x, capacities) for x in node["inner"])
        if left is not None and right is not None:
            if node.get("opcode") == "*":
                return left * right
            if node.get("opcode") == "/" and right and left % right == 0:
                return left // right
    return None


def _capacities(fn):
    capacities = {}
    for node in _walk(fn):
        if node.get("kind") == "VarDecl":
            capacity = _array_type(node.get("type", {}).get("qualType", ""))
            if capacity:
                capacities[node.get("name")] = capacity
    for node in _walk(fn):
        if node.get("kind") == "VarDecl":
            name = node.get("name")
            expr = _atom((node.get("inner") or [{}])[0])
        elif node.get("kind") == "BinaryOperator" and node.get("opcode") == "=":
            children = node.get("inner", [])
            if len(children) != 2:
                continue
            name, expr = _ref(children[0]), _atom(children[1])
        else:
            continue
        call = _call_name(expr)
        if name and call in {"malloc", "calloc"}:
            args = expr.get("inner", [])[1:]
            values = [_const(arg, capacities) for arg in args]
            byte_cap = (values[0] if call == "malloc" and len(values) == 1 else
                        values[0] * values[1] if call == "calloc" and len(values) == 2
                        and None not in values else None)
            if byte_cap and byte_cap > 0:
                qual = next((n.get("type", {}).get("qualType", "") for n in _walk(fn)
                             if n.get("kind") == "VarDecl" and n.get("name") == name), "")
                elem = _element_size(qual.rstrip("* ").strip())
                capacities[name] = (byte_cap // elem if elem and byte_cap % elem == 0 else None,
                                    byte_cap)
    return capacities


def _sink_info(node, capacities, fn=None):
    if node.get("kind") == "ArraySubscriptExpr":
        children = node.get("inner", [])
        if len(children) != 2:
            return None
        name = _ref(children[0])
        if name not in capacities or capacities[name][0] is None:
            return None
        literal = _int(children[1])
        if literal is not None and 0 <= literal < capacities[name][0]:
            return None
        return ("index", name, children[1], capacities[name][0])
    name = _call_name(node)
    if name in LIB_WRITES:
        args = node.get("inner", [])[1:]
        pos = LIB_WRITES[name]
        if len(args) <= pos:
            return None
        dst = _ref(args[0])
        if dst not in capacities or capacities[dst][1] is None:
            if fn is not None:
                arg = args[pos]
                literal = _int(arg)
                lname = _ref(arg)
                if (literal is not None and literal < 0) or (
                    lname and not _unsigned(fn, lname)
                ):
                    return ("lib_neg", dst, arg, None)
            return None
        cap = capacities[dst][1]
        length = _const(args[pos], capacities)
        if length is None or length > cap:
            return ("lib", dst, args[pos], cap)
    return None


def _const_index_info(node, capacities):
    if node.get("kind") != "ArraySubscriptExpr":
        return None
    children = node.get("inner", [])
    if len(children) != 2:
        return None
    buffer = _ref(children[0])
    if not buffer or buffer not in capacities or capacities[buffer][0] is None:
        return None
    literal = _int(children[1])
    cap = capacities[buffer][0]
    if literal is None or not 0 <= literal < cap:
        return None
    return buffer, literal, cap


def _const_pos_unknown_copy_info(node, capacities, fn):
    name = _call_name(node)
    if name not in LIB_WRITES:
        return None
    args = node.get("inner", [])[1:]
    pos = LIB_WRITES[name]
    if len(args) <= pos:
        return None
    dst = _ref(args[0])
    if dst in capacities and capacities[dst][1] is not None:
        return None
    decls = [n for n in _walk(fn) if n.get("kind") in {"VarDecl", "ParmVarDecl"}
             and n.get("name") == dst]
    if len(decls) != 1 or decls[0].get("kind") != "ParmVarDecl":
        return None
    qual = decls[0].get("type", {}).get("qualType", "")
    if "*" not in qual or _array_type(qual):
        return None
    if any(_writes(n, dst) for n in _walk(fn)) or any(
            n.get("kind") == "UnaryOperator" and n.get("opcode") == "&"
            and dst in _name_refs(n) for n in _walk(fn)):
        return None
    literal = _int(args[pos])
    if literal is None or literal <= 0:
        return None
    if name in {"memcpy", "memmove", "strncpy"}:
        src = _ref(args[1])
        if (src in capacities and capacities[src][1] is not None
            and literal > capacities[src][1]):
            return None
    return dst, literal


def find_sinks(fn, source):
    capacities = _capacities(fn)
    def walk(node, unevaluated=False, constant=False):
        unevaluated |= node.get("kind") in UNEVALUATED
        if not unevaluated and ((_const_index_info(node, capacities)
                                 or _const_pos_unknown_copy_info(node, capacities, fn))
                                if constant else _sink_info(node, capacities, fn)):
            yield node
        for child in node.get("inner", []):
            yield from walk(child, unevaluated, constant)
    sinks = list(walk(fn))
    if not sinks:
        sinks = list(walk(fn, constant=True))
    return sorted(sinks, key=lambda n: _span(n, source)[0])


def _body(fn):
    return next(n for n in fn["inner"] if n.get("kind") == "CompoundStmt")


def _children(node):
    return node.get("inner", []) if node.get("kind") == "CompoundStmt" else []


def _contains(parent, target):
    return any(n is target for n in _walk(parent))


def _assign(node, name):
    if node.get("kind") == "BinaryOperator" and node.get("opcode") == "=":
        children = node.get("inner", [])
        if len(children) == 2 and _ref(children[0]) == name:
            return children[1]
    return None


def _writes(node, name):
    if node.get("kind") in {"BinaryOperator", "CompoundAssignOperator"} and node.get("opcode") in {"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="}:
        return _ref((node.get("inner") or [{}])[0]) == name
    return (node.get("kind") == "UnaryOperator" and node.get("opcode") in {"++", "--"}
            and _ref((node.get("inner") or [{}])[0]) == name)


def _compare(node, name, capacities):
    node = _atom(node)
    if node.get("kind") != "BinaryOperator" or len(node.get("inner", [])) != 2:
        return None
    left, right = node["inner"]
    op = node.get("opcode")
    if _ref(left) == name:
        value = _const(right, capacities)
    elif _ref(right) == name:
        value = _const(left, capacities)
        op = {"<": ">", "<=": ">=", ">": "<", ">=": "<=",
              "==": "==", "!=": "!="}.get(op)
    else:
        return None
    return (op, value) if op and value is not None else None


def _condition(node, name, cap, kind, capacities, positive=False):
    node = _atom(node)
    upper = ("<", cap) if kind == "index" and positive else (
        (">=", cap) if kind == "index" else (("<=", cap) if positive else (">", cap)))
    lower = ((">=", 0) if positive else ("<", 0))
    if _compare(node, name, capacities) == upper:
        return "upper"
    if _compare(node, name, capacities) == lower:
        return "lower"
    op = "&&" if positive else "||"
    if node.get("kind") == "BinaryOperator" and node.get("opcode") == op:
        parts = node.get("inner", [])
        found = {_condition(part, name, cap, kind, capacities, positive) for part in parts}
        if found == {"lower", "upper"}:
            return "both"
    return None


def _unsigned(fn, name):
    decl = next((n for n in _walk(fn) if n.get("kind") in {"VarDecl", "ParmVarDecl"}
                 and n.get("name") == name), None)
    qual = decl.get("type", {}).get("qualType", "") if decl else ""
    return "unsigned" in qual or "size_t" in qual


def _branch_exit(stmt, mode, allow_calls):
    if stmt.get("kind") != "IfStmt" or len(stmt.get("inner", [])) != 2:
        return None
    branch = _children(stmt["inner"][1])
    if not branch or branch[-1].get("kind") != mode:
        return None
    if any(n.get("kind") in CONTROL for part in branch[:-1] for n in _walk(part)):
        return None
    if not allow_calls and any(n.get("kind") == "CallExpr" for n in _walk(stmt["inner"][1])):
        return None
    return branch[-1]


def _source_safe(sink, capacities, cap):
    name = _call_name(sink)
    if name not in {"memcpy", "memmove", "strncpy"}:
        return True
    src = sink.get("inner", [])[2]
    src = _atom(src)
    if src.get("kind") == "StringLiteral":
        value = src.get("value", "")
        return (value.startswith('"') and value.endswith('"') and "\\" not in value
                and value.isascii() and len(value) - 1 >= cap)
    ref = _ref(src)
    arrays = [n for n in _walk(sink) if n.get("kind") == "DeclRefExpr"
              and n.get("referencedDecl", {}).get("name") == ref]
    return (ref in capacities and capacities[ref][1] is not None
            and capacities[ref][1] >= cap and bool(arrays)
            and _array_type(arrays[0].get("referencedDecl", {})
                            .get("type", {}).get("qualType", "")) is not None)



def _heap_capacity_stable(fn, sink, buffer, source):
    decl = next((n for n in _walk(fn) if n.get("kind") == "VarDecl"
                 and n.get("name") == buffer), None)
    if decl and _array_type(decl.get("type", {}).get("qualType", "")):
        return True
    top = _children(_body(fn))
    si = next((i for i, stmt in enumerate(top) if _contains(stmt, sink)), None)
    sources = []
    for i, stmt in enumerate(top[:si]):
        if stmt.get("kind") == "DeclStmt":
            candidates = [n for n in stmt.get("inner", []) if n.get("kind") == "VarDecl"
                          and n.get("name") == buffer]
            expr = _atom((candidates[0].get("inner") or [{}])[0]) if len(candidates) == 1 else {}
        else:
            expr = _atom(_assign(stmt, buffer))
        if _call_name(expr) in {"malloc", "calloc"}:
            sources.append(i)
    if len(sources) != 1:
        return False
    sink_start = _span(sink, source)[0]
    if any(n.get("kind") == "UnaryOperator" and n.get("opcode") == "&"
           and _ref((n.get("inner") or [{}])[0]) == buffer
           and _span(n, source)[0] < sink_start for n in _walk(fn)):
        return False
    return not any(_writes(n, buffer) for stmt in top[sources[0]+1:si]
                   for n in _walk(stmt))

def _static_proof(fn, sink, source, language, tree=None):
    bad = "outside_narrow_whitelist"
    capacities = _capacities(fn)
    sinks = find_sinks(fn, source)
    if language != "c" or not _macro_safe(fn) or len(sinks) != 1 or sink is not sinks[0]:
        return bad
    const_info = _const_index_info(sink, capacities)
    if const_info is not None:
        buffer, literal, cap = const_info
        decls = [n for n in _walk(fn) if n.get("kind") in {"VarDecl", "ParmVarDecl"}
                 and n.get("name") == buffer]
        if (len(decls) == 1 and decls[0].get("kind") == "VarDecl"
            and _array_type(decls[0].get("type", {}).get("qualType", ""))
            and 0 <= literal < cap
            and not any(n.get("kind") in CONTROL - {"IfStmt", "GotoStmt", "ForStmt", "BreakStmt"}
                        for n in _walk(fn))):
            return "narrow_ast_const_in_bounds_index"
        return bad
    if _const_pos_unknown_copy_info(sink, capacities, fn):
        if not any(n.get("kind") in CONTROL - {"IfStmt", "GotoStmt", "ForStmt", "BreakStmt"}
                   for n in _walk(fn)):
            return "narrow_ast_const_pos_unknown_copy"
        return bad
    kind, buffer, variable, cap = _sink_info(sink, capacities, fn)
    name = _ref(variable)
    if not name or cap is None or not _source_safe(sink, capacities, cap) or not _heap_capacity_stable(fn, sink, buffer, source):
        return bad
    if sum(n.get("kind") == "VarDecl" and n.get("name") == buffer for n in _walk(fn)) != 1:
        return bad
    if sum(n.get("kind") in {"VarDecl", "ParmVarDecl"} and n.get("name") == name
           for n in _walk(fn)) != 1:
        return bad
    if _call_name(sink) in {"memcpy", "memmove", "strncpy"}:
        src_ref = _ref(sink["inner"][2])
        if src_ref in capacities and (
            sum(n.get("kind") == "VarDecl" and n.get("name") == src_ref for n in _walk(fn)) != 1
            or not _heap_capacity_stable(fn, sink, src_ref, source)):
            return bad
    if any(n.get("kind") == "UnaryOperator" and n.get("opcode") == "&" and
           name in _name_refs(n) for n in _walk(fn)):
        return bad
    if any(n.get("kind") in CONTROL - {"IfStmt", "GotoStmt", "ForStmt", "BreakStmt"}
           for n in _walk(fn)):
        return bad
    top = _children(_body(fn))
    si = next((i for i, stmt in enumerate(top) if _contains(stmt, sink)), None)
    if si is None:
        return bad
    prior = top[:si]
    if any(_writes(n, name) for stmt in prior for n in _walk(stmt)
           if stmt.get("kind") != "IfStmt"):
        return bad
    unsigned = _unsigned(fn, name)
    # A single positive branch contains the only target sink.
    branch = top[si]
    if (branch.get("kind") == "IfStmt" and len(branch.get("inner", [])) == 2 and
        _contains(branch["inner"][1], sink) and
        not any(n.get("kind") in CONTROL for n in _walk(branch["inner"][1])) and
        not any(_writes(n, name) for n in _walk(branch["inner"][1]))):
        cond = _condition(branch["inner"][0], name, cap, kind, capacities, positive=True)
        if cond == "both" or unsigned and cond == "upper":
            return "narrow_ast_positive_range_branch"
    # One or two top-level early-exit guards.
    guards = [stmt for stmt in prior if stmt.get("kind") == "IfStmt"]
    if len(guards) in {1, 2} and all(stmt.get("kind") != "ForStmt" for stmt in top):
        for mode, proof in (("ReturnStmt", "narrow_ast_early_return_bounds_guard"),
                            ("GotoStmt", "narrow_ast_early_goto_bounds_guard")):
            exits = [_branch_exit(g, mode, mode == "ReturnStmt") for g in guards]
            conditions = [_condition(g["inner"][0], name, cap, kind, capacities)
                          for g in guards if g.get("inner")]
            expected = (["upper"] if unsigned else ["both"]) if len(guards) == 1 else (
                ["lower", "upper"] if not unsigned else [])
            if exits and all(exits) and conditions == expected and not any(
                    _assign(n, name) for stmt in top[top.index(guards[-1])+1:si]
                    for n in _walk(stmt)):
                if mode == "ReturnStmt" and not any(n.get("kind") == "GotoStmt" for n in _walk(fn)):
                    return proof
                if mode == "GotoStmt":
                    gotos = [n for n in _walk(fn) if n.get("kind") == "GotoStmt"]
                    labels = [n for n in _walk(fn) if n.get("kind") == "LabelStmt"]
                    if (len(gotos) == len(guards) and len({g.get("targetLabelDeclId") for g in gotos}) == 1
                        and any(label.get("declId") == gotos[0].get("targetLabelDeclId")
                                and _span(label, source)[0] > _span(sink, source)[1]
                                for label in labels)):
                        return proof
    # One or two branch clamps; assignments are constants within bounds.
    if len(guards) in {1, 2} and all(g.get("kind") == "IfStmt" and len(g.get("inner", [])) == 2
                                      for g in guards):
        conditions = [_condition(g["inner"][0], name, cap, kind, capacities) for g in guards]
        expected = (["upper"] if unsigned else ["lower", "upper"])
        if conditions == expected and not any(_writes(n, name) for stmt in top[top.index(guards[-1])+1:si]
                                              for n in _walk(stmt)):
            values = []
            for guard in guards:
                parts = _children(guard["inner"][1])
                values.append(_const(_assign(parts[0], name), capacities) if len(parts) == 1 else None)
            limit = cap - 1 if kind == "index" else cap
            if all(v is not None and 0 <= v <= limit for v in values):
                return "narrow_ast_clamp_bound"
    # One counting loop whose first body statement exits at the capacity.
    loop = top[si]
    if loop.get("kind") == "ForStmt":
        parts = loop.get("inner", [])
        if len(parts) >= 5 and parts[-1].get("kind") == "CompoundStmt":
            body = _children(parts[-1])
            init = parts[0]
            if init.get("kind") == "DeclStmt":
                decl = next((n for n in init.get("inner", []) if n.get("kind") == "VarDecl"), {})
                initial = _const((decl.get("inner") or [{}])[0], capacities)
                same = decl.get("name") == name
            else:
                initial = _const(_assign(init, name), capacities)
                same = initial is not None
            step = parts[-2]
            check = parts[-3]
            if (same and initial is not None and 0 <= initial < cap
                and step.get("kind") == "UnaryOperator" and step.get("opcode") == "++"
                and _ref((step.get("inner") or [{}])[0]) == name
                and check.get("kind") == "BinaryOperator" and check.get("opcode") == "<"
                and _ref(check["inner"][0]) == name
                and body and body[0].get("kind") == "IfStmt"
                and len(body[0].get("inner", [])) == 2
                and _compare(body[0]["inner"][0], name, capacities) in {(">=", cap), (">", cap - 1), ("==", cap)}
                and _contains(loop, sink) and not _contains(body[0], sink)
                and _span(body[0], source)[1] < _span(sink, source)[0]):
                exit_branch = _children(body[0]["inner"][1])
                if (len(exit_branch) == 1 and exit_branch[0].get("kind") in {"BreakStmt", "ReturnStmt"}
                    and not any(n.get("kind") in CONTROL for stmt in body[1:]
                                for n in _walk(stmt))
                    and not any(_writes(n, name) for stmt in body[1:] for n in _walk(stmt))):
                    return "narrow_ast_bounded_loop_index"
    return bad


def _axis(fn, proof, sinks=()):
    if proof.startswith("narrow_ast_"):
        return proof.removeprefix("narrow_ast_")
    if not sinks:
        return "unclassified"
    if any(_call_name(s) in LIB_WRITES for s in sinks):
        lib_sink = next(s for s in sinks if _call_name(s) in LIB_WRITES)
        caps = _capacities(fn)
        target = _sink_info(lib_sink, caps, fn)
        if target and target[0] in {"lib", "lib_neg"}:
            kind, _, expr, cap = target
            literal = _int(expr)
            name = _ref(expr)
            if kind == "lib_neg" and literal is not None and literal < 0:
                return "neg_size_arg_copy"
            if name and not _unsigned(fn, name):
                compares = [c for n in _walk(fn) if (c := _compare(n, name, caps))]
                lower = any((op in {"<", ">="} and value == 0)
                            or (op == "<=" and value == -1)
                            for op, value in compares if op)
                if kind == "lib_neg" and not lower:
                    return "neg_size_arg_copy"
                if kind == "lib" and cap is not None:
                    upper = any(op in {">", ">=", "<=", "<"}
                                and value in {cap, cap + 1}
                                for op, value in compares if op)
                    if upper and not lower:
                        return "neg_size_arg_copy"
        return "oob_lib_copy_sink"
    caps = _capacities(fn)
    target = _sink_info(sinks[0], caps, fn)
    if not target:
        return "unclassified"
    kind, _, expr, cap = target
    literal = _int(expr)
    if kind == "index" and literal is not None and (literal < 0 or literal >= cap):
        return "const_oob_index"
    name = _ref(expr)
    compares = [c for n in _walk(fn) if name and (c := _compare(n, name, caps))]
    if name and any(n.get("kind") == "IfStmt" and
                    any(_compare(c, name, caps) for c in _walk(n["inner"][0]))
                    and not any(x.get("kind") in {"ReturnStmt", "GotoStmt", "BreakStmt"}
                                or _assign(x, name) for x in _walk(n["inner"][1]))
                    for n in _walk(fn) if n.get("inner")):
        return "non_exiting_bounds_check"
    if kind == "index" and ((">", cap) in compares or ("<=", cap) in compares):
        return "off_by_one_index"
    if kind == "index" and name and not _unsigned(fn, name):
        upper = any(op in {">=", "<", ">"} and value == cap
                    for op, value in compares if op)
        lower = any(op in {"<", ">="} and value == 0
                    for op, value in compares if op)
        if upper and not lower:
            return "negative_index_oob"
    return "direct_oob_index"
