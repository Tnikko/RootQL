"""Narrow Clang-18 AST proofs for C format-string witnesses."""
import hashlib
import json

from .common import _walk, _function, _span, _source_text, _name_refs, _macro_safe, _count

FORMAT_ARG_INDEX = {"printf": 0, "vprintf": 0, "fprintf": 1, "vfprintf": 1,
                    "sprintf": 1, "vsprintf": 1, "snprintf": 2, "vsnprintf": 2}
CASTS = {"ImplicitCastExpr", "CStyleCastExpr", "ParenExpr", "ConstantExpr"}
ASSIGNMENTS = {"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="}
WRITERS = {"memcpy", "memmove", "strcpy", "strncpy", "strcat", "sprintf", "snprintf"}
CONTROL = {"IfStmt", "ForStmt", "WhileStmt", "DoStmt", "SwitchStmt", "GotoStmt"}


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


def _fmt_arg(sink):
    return _args(sink)[FORMAT_ARG_INDEX[_call_name(sink)]]


def _is_string_literal_expr(node):
    node = _atom(node)
    if node.get("kind") == "StringLiteral":
        return True
    if node.get("kind") == "ConditionalOperator" and len(node.get("inner", [])) == 3:
        return all(_is_string_literal_expr(child) for child in node["inner"][1:])
    return False


def _contains(outer, inner):
    return any(node is inner for node in _walk(outer))


def find_sinks(fn, source):
    calls = [n for n in _walk(fn) if n.get("kind") == "CallExpr"
             and _call_name(n) in FORMAT_ARG_INDEX
             and len(_args(n)) > FORMAT_ARG_INDEX[_call_name(n)]]
    variable = [n for n in calls if not _is_string_literal_expr(_fmt_arg(n))]
    return variable if variable else calls


def _body(fn):
    return next(n.get("inner", []) for n in fn.get("inner", [])
                if n.get("kind") == "CompoundStmt")


def _decl(fn, ref):
    return next((n for n in _walk(fn) if n.get("kind") == "VarDecl"
                 and n.get("id") == ref), None)


def _initial(decl):
    return (decl.get("inner") or [None])[0] if decl else None


def _is_percent_char(node):
    node = _atom(node)
    return node.get("kind") in {"CharacterLiteral", "IntegerLiteral"} and str(node.get("value")) == "37"


def _is_null_const(node):
    node = _atom(node)
    return node.get("kind") == "GNUNullExpr" or (
        node.get("kind") == "IntegerLiteral" and str(node.get("value")) == "0")


def _is_strchr_percent(node, target_var):
    node = _atom(node)
    args = _args(node)
    return (_call_name(node) == "strchr" and len(args) == 2
            and _ref(args[0]) == target_var and _is_percent_char(args[1]))


def _percent_check(node, target_var, *, exit_guard):
    node = _atom(node)
    kind, op = node.get("kind"), node.get("opcode")
    children = node.get("inner", [])
    if kind == "UnaryOperator" and op == "!" and len(children) == 1:
        return _percent_check(children[0], target_var, exit_guard=not exit_guard)
    if kind == "BinaryOperator" and op in {"&&", "||"} and len(children) == 2:
        parts = [_percent_check(child, target_var, exit_guard=exit_guard)
                 for child in children]
        return (any(parts) if op == ("||" if exit_guard else "&&") else all(parts))
    if exit_guard and _is_strchr_percent(node, target_var):
        return True
    if kind == "BinaryOperator" and len(children) == 2:
        left, right = children
        if op == ("!=" if exit_guard else "=="):
            return ((_is_strchr_percent(left, target_var) and _is_null_const(right))
                    or (_is_strchr_percent(right, target_var) and _is_null_const(left)))
    return False


def _escapes_or_writes(fn, refs, allowed_write=None):
    for node in _walk(fn):
        if node is allowed_write:
            continue
        kind, op = node.get("kind"), node.get("opcode")
        if kind == "UnaryOperator" and op in {"&", "++", "--"}:
            if any(_ref(child) in refs for child in node.get("inner", [])):
                return True
        if kind in {"BinaryOperator", "CompoundAssignOperator"} and op in ASSIGNMENTS:
            if node.get("inner") and _ref(node["inner"][0]) in refs:
                return True
        if kind == "CallExpr" and _call_name(node) in WRITERS:
            args = _args(node)
            if args and _ref(args[0]) in refs:
                return True
    return False


def _literal_only(fn, var, decl):
    if not decl or not _is_string_literal_expr(_initial(decl)):
        return False
    for node in _walk(fn):
        if node.get("kind") == "UnaryOperator" and node.get("opcode") in {"&", "++", "--"}:
            if any(_ref(child) == var for child in node.get("inner", [])):
                return False
        if (node.get("kind") in {"BinaryOperator", "CompoundAssignOperator"}
            and node.get("opcode") in ASSIGNMENTS):
            children = node.get("inner", [])
            if children and _ref(children[0]) == var:
                if (node.get("opcode") != "=" or len(children) != 2
                    or not _is_string_literal_expr(children[1])):
                    return False
        if node.get("kind") == "CallExpr" and _call_name(node) in WRITERS:
            args = _args(node)
            if args and _ref(args[0]) == var:
                return False
    return True


def _branch_items(branch):
    return branch.get("inner", []) if branch.get("kind") == "CompoundStmt" else [branch]


def _returning(branch):
    items = _branch_items(branch)
    return bool(items and items[-1].get("kind") == "ReturnStmt"
                and not any(node.get("kind") in CONTROL
                            for item in items[:-1] for node in _walk(item)))


def _checked_var(fn, var):
    decl = _decl(fn, var)
    source_ref = _ref(_initial(decl)) if decl else None
    return source_ref or var


def _static_proof(fn, sink, source, language, tree=None):
    bad = "outside_narrow_whitelist"
    if not _macro_safe(fn):
        return bad
    expr = _fmt_arg(sink)
    if _is_string_literal_expr(expr):
        return "narrow_ast_const_format_literal"
    var = _ref(expr)
    if not var:
        return bad
    decl = _decl(fn, var)
    if _literal_only(fn, var, decl):
        return "narrow_ast_const_format_literal"
    checked = _checked_var(fn, var)
    refs = {var, checked}
    statements = _body(fn)
    holder = next((i for i, stmt in enumerate(statements) if _contains(stmt, sink)), None)
    if holder is None:
        return bad
    for i, stmt in enumerate(statements):
        if stmt.get("kind") != "IfStmt" or len(stmt.get("inner", [])) < 2:
            continue
        cond, branch = stmt["inner"][:2]
        if i < holder and any(_percent_check(cond, target, exit_guard=True)
                              for target in refs):
            if _returning(branch) and not _escapes_or_writes(fn, refs):
                return "narrow_ast_early_return_percent_guard"
            items = _branch_items(branch)
            if (len(items) == 1 and items[0].get("kind") == "GotoStmt"
                and any(label.get("kind") == "LabelStmt"
                        and label.get("declId") == items[0].get("targetLabelDeclId")
                        for label in statements[holder+1:])
                and not _escapes_or_writes(fn, refs)):
                return "narrow_ast_early_goto_percent_guard"
            if len(items) == 1:
                assign = items[0]
                children = assign.get("inner", [])
                if (assign.get("kind") == "BinaryOperator"
                    and assign.get("opcode") == "=" and len(children) == 2
                    and _ref(children[0]) == var and _is_string_literal_expr(children[1])
                    and not _escapes_or_writes(fn, refs, allowed_write=assign)):
                    return "narrow_ast_literal_fmt_fallback_rebind"
        if (i == holder and _contains(branch, sink)
            and (len(stmt["inner"]) == 2 or not _contains(stmt["inner"][2], sink))
            and any(_percent_check(cond, target, exit_guard=False)
                    for target in refs)
            and not _escapes_or_writes(fn, refs)):
            return "narrow_ast_positive_safe_fmt_branch"
    return bad


def _axis(fn, proof, sinks=None):
    if proof.startswith("narrow_ast_"):
        return proof[len("narrow_ast_"):]
    sink = sinks[0] if sinks else None
    if sink is None:
        return "unclassified"
    statements = _body(fn)
    holder = next((i for i, stmt in enumerate(statements) if _contains(stmt, sink)), 0)
    expr = _fmt_arg(sink)
    var = _ref(expr)
    checked = _checked_var(fn, var) if var else None
    checked_refs = {r for r in (var, checked) if r}
    for stmt in statements[:holder]:
        if stmt.get("kind") != "IfStmt" or len(stmt.get("inner", [])) < 2:
            continue
        cond, branch = stmt["inner"][:2]
        if (checked_refs and any(_is_strchr_percent(n, t)
                                 for t in checked_refs for n in _walk(cond))
            and not any(n.get("kind") in {"ReturnStmt", "GotoStmt"} for n in _walk(branch))
            and not any(n.get("kind") in {"BinaryOperator", "CompoundAssignOperator"}
                        and n.get("opcode") in ASSIGNMENTS
                        and n.get("inner") and _ref(n["inner"][0]) == var
                        for n in _walk(branch))):
            return "non_exiting_percent_check"
    decl = _decl(fn, var) if var else None
    if (any(n.get("kind") == "ConditionalOperator" for n in _walk(expr))
        or decl and _initial(decl) and any(n.get("kind") == "ConditionalOperator"
                                                for n in _walk(_initial(decl)))):
        return "conditional_tainted_fmt"
    if (decl and "[" in decl.get("type", {}).get("qualType", "")
        or var and any(n.get("kind") == "CallExpr" and _call_name(n) in WRITERS
                       and _args(n) and _ref(_args(n)[0]) == var for n in _walk(fn))):
        return "local_copy_fmt"
    name = _call_name(sink)
    if name in {"printf", "fprintf", "vprintf", "vfprintf"}:
        return "direct_printf_var"
    if name in {"snprintf", "sprintf", "vsnprintf", "vsprintf"}:
        return "direct_snprintf_var"
    return "unclassified"
