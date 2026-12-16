"""Narrow Clang-18 AST proofs for C allocation-size overflow witnesses."""
import hashlib
import json

from .common import _walk, _function, _span, _source_text, _name_refs, _macro_safe, _count

CASTS = {"ImplicitCastExpr", "CStyleCastExpr", "ParenExpr", "ConstantExpr"}
TERMINATORS = {"ReturnStmt", "GotoStmt"}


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
            return decl.get("id")
    return None


def _call_name(node):
    if node.get("kind") != "CallExpr" or not node.get("inner"):
        return None
    refs = _name_refs(node["inner"][0])
    return refs[0] if refs else None


def _args(node):
    return node.get("inner", [])[1:]


def _contains(outer, inner):
    return any(n is inner for n in _walk(outer))


def _value(node):
    node = _atom(node)
    kind = node.get("kind")
    if kind == "IntegerLiteral":
        return int(node["value"])
    if kind == "UnaryOperator" and len(node.get("inner", [])) == 1:
        val = _value(node["inner"][0])
        if val is not None:
            return {"-": lambda: -val, "+": lambda: val,
                    "~": lambda: ~val}.get(node.get("opcode"), lambda: None)()
    if kind == "BinaryOperator" and len(node.get("inner", [])) == 2:
        left, right = map(_value, node["inner"])
        if left is not None and right is not None:
            op = node.get("opcode")
            if op == "+": return left + right
            if op == "-": return left - right
            if op == "*": return left * right
            if op == "/" and right: return left // right
    return None


def _factor(node, source):
    node = _atom(node)
    val = _value(node)
    if val is not None:
        return ("int", val)
    if node.get("kind") == "UnaryExprOrTypeTraitExpr" and node.get("name") == "sizeof":
        arg_type = node.get("argType", {}).get("qualType")
        return ("sizeof_type", arg_type) if arg_type else ("sizeof_expr", _source_text(node, source))
    return None


def _size_arg(sink):
    args = _args(sink)
    return args[0] if _call_name(sink) == "malloc" else args[1]


def _arith(node, source):
    node = _atom(node)
    if node.get("kind") != "BinaryOperator" or node.get("opcode") not in {"*", "+"}:
        return None
    left, right = node.get("inner", [{}, {}])[:2]
    for variable, constant in ((left, right), (right, left)):
        ref, factor = _ref(variable), _factor(constant, source)
        if ref and factor and (factor[0] != "int" or factor[1] >= (2 if node["opcode"] == "*" else 1)):
            return ref, factor, node["opcode"], node
    return None


def find_sinks(fn, source):
    calls = [n for n in _walk(fn) if n.get("kind") == "CallExpr"
             and _call_name(n) in {"malloc", "realloc"}
             and len(_args(n)) >= (1 if _call_name(n) == "malloc" else 2)]
    return [n for n in calls if any(x.get("kind") in {"DeclRefExpr", "BinaryOperator"}
                                    and (x.get("kind") != "DeclRefExpr" or _ref(x))
                                    for x in _walk(_size_arg(n)))]


def _body(fn):
    return next(n.get("inner", []) for n in fn.get("inner", [])
                if n.get("kind") == "CompoundStmt")


def _width(qual):
    if "size_t" in qual or "uint64_t" in qual or "unsigned long long" in qual or "unsigned long" in qual:
        return 64
    if "uint32_t" in qual or "unsigned int" in qual or qual == "unsigned":
        return 32
    if "uint16_t" in qual or "unsigned short" in qual:
        return 16
    if "uint8_t" in qual or "unsigned char" in qual:
        return 8
    return None


def _types(fn):
    return {n.get("id"): n.get("type", {}).get("qualType", "")
            for n in _walk(fn) if n.get("kind") in {"ParmVarDecl", "VarDecl"}}


def _limit(node, factor, op, width, source):
    node = _atom(node)
    maximum = (1 << width) - 1
    if node.get("kind") == "BinaryOperator" and len(node.get("inner", [])) == 2:
        left, right = node["inner"]
        if (_value(left) == maximum and _factor(right, source) == factor
            and node.get("opcode") == ("/" if op == "*" else "-")):
            return True
    value = _value(node)
    if value is None:
        return False
    k = factor[1] if factor[0] == "int" else None
    return k is not None and 0 <= value <= (maximum // k if op == "*" else maximum - k)


def _comparison(node, var):
    node = _atom(node)
    if node.get("kind") != "BinaryOperator" or len(node.get("inner", [])) != 2:
        return None
    left, right = node["inner"]
    if _ref(left) == var:
        return node.get("opcode"), right
    if _ref(right) == var:
        flip = {">":"<",">=":"<=","<":">","<=":">="}
        return flip.get(node.get("opcode")), left
    return None


def _safe_condition(node, var, factor, op, width, source, *, exit_guard):
    node = _atom(node)
    if node.get("kind") == "BinaryOperator" and node.get("opcode") in {"&&","||"}:
        parts=[_safe_condition(c,var,factor,op,width,source,exit_guard=exit_guard)
               for c in node.get("inner", [])]
        return (any(parts) if node["opcode"] == ("||" if exit_guard else "&&")
                else all(parts))
    comp = _comparison(node, var)
    if not comp:
        return False
    relation, bound = comp
    valid = {">",">="} if exit_guard else {"<","<="}
    return relation in valid and _limit(bound,factor,op,width,source)


def _terminates(branch, *, goto=False):
    items = branch.get("inner", []) if branch.get("kind") == "CompoundStmt" else [branch]
    if goto:
        return items[0] if len(items)==1 and items[0].get("kind")=="GotoStmt" else None
    control={"IfStmt","ForStmt","WhileStmt","DoStmt","SwitchStmt","GotoStmt"}
    return bool(items and items[-1].get("kind")=="ReturnStmt"
                and not any(n.get("kind") in control for stmt in items[:-1]
                            for n in _walk(stmt)))


def _goto_after(branch, statements, holder):
    jump=_terminates(branch,goto=True)
    return bool(jump and any(x.get("kind")=="LabelStmt"
                            and x.get("declId")==jump.get("targetLabelDeclId")
                            for x in statements[holder+1:]))


def _escapes_or_writes(fn, refs, allowed_address=None, allowed_write=None):
    for node in _walk(fn):
        if node is allowed_address or node is allowed_write:
            continue
        kind = node.get("kind")
        if kind == "UnaryOperator" and node.get("opcode") in {"&","++","--"}:
            if any(_ref(c) in refs for c in node.get("inner", [])):
                return True
        if kind == "BinaryOperator" and node.get("opcode") in {"=","+=","-=","*=","/="}:
            if node.get("inner") and _ref(node["inner"][0]) in refs:
                return True
    return False


def _builtin(node, bytes_ref, source):
    node = _atom(node)
    name = _call_name(node)
    if name not in {"__builtin_mul_overflow", "__builtin_add_overflow"} or len(_args(node)) != 3:
        return None
    arg0, arg1, arg2 = _args(node)
    arg2 = _atom(arg2)
    if arg2.get("kind") != "UnaryOperator" or arg2.get("opcode") != "&":
        return None
    if _ref((arg2.get("inner") or [{}])[0]) != bytes_ref:
        return None
    return arg2


def _static_proof(fn, sink, source, language, tree=None):
    bad = "outside_narrow_whitelist"
    if not _macro_safe(fn) or _call_name(sink) not in {"malloc","realloc"}:
        return bad
    statements = _body(fn)
    holder = next((i for i,s in enumerate(statements) if _contains(s,sink)), None)
    if holder is None:
        return bad
    arg = _size_arg(sink)
    unit_types={"char", "signed char", "unsigned char", "uint8_t", "int8_t", "_Bool"}
    peel={"ParenExpr", "ConstantExpr", "ImplicitCastExpr"}
    mul=arg
    outer=[]
    while mul.get("kind") in peel and len(mul.get("inner", []))==1:
        outer.append(mul)
        mul=mul["inner"][0]
    if mul.get("kind")=="BinaryOperator" and mul.get("opcode")=="*" and len(mul.get("inner", []))==2:
        for var_node, factor_node in ((mul["inner"][0],mul["inner"][1]),
                                      (mul["inner"][1],mul["inner"][0])):
            var_expr=var_node
            inner=[]
            while var_expr.get("kind") in peel and len(var_expr.get("inner", []))==1:
                inner.append(var_expr)
                var_expr=var_expr["inner"][0]
            if var_expr.get("kind")!="DeclRefExpr":
                continue
            decl=var_expr.get("referencedDecl",{})
            if decl.get("kind") not in {"VarDecl","ParmVarDecl"}:
                continue
            width=_width(_types(fn).get(decl.get("id"),""))
            if not width or any((_width(x.get("type",{}).get("qualType","")) or 0)<width
                                for x in outer+inner+[mul]):
                continue
            factor=_atom(factor_node)
            unit=_value(factor_node)==1
            if factor.get("kind")=="UnaryExprOrTypeTraitExpr" and factor.get("name")=="sizeof":
                target=factor.get("argType") or ((factor.get("inner") or [{}])[0].get("type",{}))
                names={" ".join(w for w in target.get(key,"").split()
                                if w not in {"const","volatile"})
                       for key in ("desugaredQualType","qualType")}
                unit=bool(names & unit_types)
            if unit:
                return "narrow_ast_unit_factor_mul"
    arith = _arith(arg, source)
    if arith:
        var, factor, op, expr = arith
        width = _width(_types(fn).get(var, ""))
        if not width or _escapes_or_writes(fn,{var}):
            # A single clamp assignment is examined separately below.
            if not width:
                return bad
        for i, stmt in enumerate(statements):
            if stmt.get("kind") != "IfStmt" or len(stmt.get("inner", [])) < 2:
                continue
            condition, branch = stmt["inner"][:2]
            if i < holder and _safe_condition(condition,var,factor,op,width,source,exit_guard=True):
                if _terminates(branch) and not _escapes_or_writes(fn,{var}):
                    return "narrow_ast_early_return_ovf_guard"
                if (_goto_after(branch,statements,holder) and
                    not _escapes_or_writes(fn,{var})):
                    return "narrow_ast_early_goto_ovf_guard"
            if (i == holder and _contains(branch,sink) and
                (len(stmt["inner"]) == 2 or not _contains(stmt["inner"][2],sink))):
                if (_safe_condition(condition,var,factor,op,width,source,exit_guard=False)
                    and not _escapes_or_writes(fn,{var})):
                    return "narrow_ast_positive_bound_branch"
            if i < holder and _safe_condition(condition,var,factor,op,width,source,exit_guard=True):
                body = branch.get("inner",[]) if branch.get("kind")=="CompoundStmt" else [branch]
                if len(body)==1 and body[0].get("kind")=="BinaryOperator" and body[0].get("opcode")=="=":
                    assign=body[0]
                    left,right=assign.get("inner",[{},{}])[:2]
                    bound=_value(right)
                    if (_ref(left)==var and bound is not None and
                        _limit(right,factor,op,width,source) and
                        not _escapes_or_writes(fn,{var},allowed_write=assign)):
                        return "narrow_ast_clamp_size_before_alloc"
        return bad
    bytes_ref = _ref(arg)
    if not bytes_ref:
        return bad
    decls=[n for n in _walk(fn) if n.get("kind")=="VarDecl" and n.get("id")==bytes_ref]
    if len(decls)!=1 or _width(decls[0].get("type",{}).get("qualType","")) is None:
        return bad
    for i,stmt in enumerate(statements):
        if stmt.get("kind")!="IfStmt" or len(stmt.get("inner",[]))<2:
            continue
        condition,branch=stmt["inner"][:2]
        direct=_atom(condition)
        negated=direct.get("kind")=="UnaryOperator" and direct.get("opcode")=="!"
        call=_atom((direct.get("inner") or [{}])[0]) if negated else direct
        address=_builtin(call,bytes_ref,source)
        if not address:
            continue
        if _escapes_or_writes(fn,{bytes_ref},allowed_address=address):
            continue
        if i<holder and not negated and _terminates(branch):
            return "narrow_ast_builtin_overflow_check"
        if i<holder and not negated and _goto_after(branch,statements,holder):
            return "narrow_ast_builtin_overflow_check"
        if (i==holder and negated and _contains(branch,sink) and
            (len(stmt["inner"]) == 2 or not _contains(stmt["inner"][2],sink))):
            return "narrow_ast_builtin_overflow_check"
    return bad


def _axis(fn, proof, sinks=None):
    if proof.startswith("narrow_ast_"):
        return proof[len("narrow_ast_"):]
    sink=(sinks or [None])[0]
    if sink is None:
        return "unclassified"
    if _call_name(sink)=="realloc":
        return "realloc_size_overflow"
    arg=_atom(_size_arg(sink))
    arith=arg if arg.get("kind")=="BinaryOperator" and arg.get("opcode") in {"*","+"} else None
    refs={_ref(n) for n in _walk(arg) if _ref(n)}
    statements=_body(fn)
    holder=next((i for i,s in enumerate(statements) if _contains(s,sink)),0)
    for stmt in statements[:holder]:
        if stmt.get("kind")!="IfStmt" or len(stmt.get("inner",[]))<2:
            continue
        condition,branch=stmt["inner"][:2]
        if (any(_ref(n) in refs for n in _walk(condition)) and
            any(n.get("kind")=="BinaryOperator" and n.get("opcode") in {">",">="}
                for n in _walk(condition)) and
            not any(n.get("kind") in TERMINATORS for n in _walk(branch)) and
            not any(n.get("kind")=="BinaryOperator" and n.get("opcode")=="="
                    and n.get("inner") and _ref(n["inner"][0]) in refs
                    for n in _walk(branch))):
            return "non_exiting_ovf_check"
    if arith and _width(arith.get("type",{}).get("qualType","")) in {8,16,32}:
        return "narrow_type_trunc_alloc"
    if arith:
        return "mul_size_overflow" if arith.get("opcode")=="*" else "add_size_overflow"
    return "unclassified"
