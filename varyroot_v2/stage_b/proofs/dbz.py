"""Narrow Clang-18 AST proofs for integer division and remainder by zero."""
import hashlib
import json

from .common import _walk, _function, _span, _source_text, _name_refs, _macro_safe, _count

CASTS = {"ImplicitCastExpr", "CStyleCastExpr", "ParenExpr", "ConstantExpr"}
UNEVALUATED = {"UnaryExprOrTypeTraitExpr", "SizeofOperator", "AlignofOperator"}
ASSIGNMENTS = {"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="}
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
        if decl.get("kind") in {"ParmVarDecl", "VarDecl"}:
            return decl.get("id")
    return None


def _value(node):
    node = _atom(node)
    if node.get("kind") == "IntegerLiteral":
        return int(node["value"])
    children = node.get("inner", [])
    if node.get("kind") == "UnaryOperator" and len(children) == 1:
        val = _value(children[0])
        if val is not None:
            return {"+": val, "-": -val, "~": ~val}.get(node.get("opcode"))
    if node.get("kind") == "BinaryOperator" and len(children) == 2:
        left, right = map(_value, children)
        if left is not None and right is not None:
            op = node.get("opcode")
            if op == "+": return left + right
            if op == "-": return left - right
            if op == "*": return left * right
            if op == "/" and right: return int(left / right)
            if op == "%" and right: return left % right
    return None


def _contains(outer, inner):
    return any(node is inner for node in _walk(outer))


def _divisor(sink):
    return sink["inner"][1]


def _floating(node):
    typ = node.get("type", {})
    return any(word in typ.get(key, "").lower()
               for key in ("qualType", "desugaredQualType")
               for word in ("float", "double"))


def find_sinks(fn, source):
    sinks = []
    def visit(node):
        if node.get("kind") in UNEVALUATED:
            return
        kind, op = node.get("kind"), node.get("opcode")
        if ((kind == "BinaryOperator" and op in {"/", "%"})
            or (kind == "CompoundAssignOperator" and op in {"/=", "%="})):
            children = node.get("inner", [])
            if len(children) == 2:
                divisor = _divisor(node)
                if (not _floating(node) and not _floating(divisor)
                    and (_value(divisor) is None or _value(divisor) == 0)
                    and _atom(divisor).get("kind") not in UNEVALUATED):
                    sinks.append(node)
        for child in node.get("inner", []):
            visit(child)
    visit(fn)
    return sinks


def _body(fn):
    return next(node.get("inner", []) for node in fn.get("inner", [])
                if node.get("kind") == "CompoundStmt")


def _nonzero_cond(node, var, *, exit_guard):
    node = _atom(node)
    kind, op = node.get("kind"), node.get("opcode")
    if kind == "UnaryOperator" and op == "!" and len(node.get("inner", [])) == 1:
        return _nonzero_cond(node["inner"][0], var, exit_guard=not exit_guard)
    if not exit_guard and _ref(node) == var:
        return True
    if kind != "BinaryOperator" or len(node.get("inner", [])) != 2:
        return False
    left, right = node["inner"]
    if op in {"&&", "||"}:
        parts = [_nonzero_cond(child, var, exit_guard=exit_guard)
                 for child in (left, right)]
        return (any(parts) if op == ("||" if exit_guard else "&&")
                else all(parts))
    if _ref(left) == var:
        value = _value(right)
    elif _ref(right) == var:
        value = _value(left)
        op = {">": "<", ">=": "<=", "<": ">", "<=": ">="}.get(op, op)
    else:
        return False
    valid = ({("==", 0), ("<=", 0), (">=", 0), ("<", 1), (">", -1)}
             if exit_guard else
             {("!=", 0), (">", 0), ("<", 0), (">=", 1), ("<=", -1)})
    return (op, value) in valid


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
    return False


def _branch_items(branch):
    return branch.get("inner", []) if branch.get("kind") == "CompoundStmt" else [branch]


def _returning(branch):
    items = _branch_items(branch)
    return bool(items and items[-1].get("kind") == "ReturnStmt"
                and not any(node.get("kind") in CONTROL
                            for item in items[:-1] for node in _walk(item)))


def _static_proof(fn, sink, source, language, tree=None):
    bad = "outside_narrow_whitelist"
    if not _macro_safe(fn):
        return bad
    var = _ref(_divisor(sink))
    if not var:
        return bad
    statements = _body(fn)
    holder = next((i for i, stmt in enumerate(statements) if _contains(stmt, sink)), None)
    if holder is None:
        return bad
    for i, stmt in enumerate(statements):
        if stmt.get("kind") != "IfStmt" or len(stmt.get("inner", [])) < 2:
            continue
        condition, branch = stmt["inner"][:2]
        if i < holder and _nonzero_cond(condition, var, exit_guard=True):
            if _returning(branch) and not _escapes_or_writes(fn, {var}):
                return "narrow_ast_early_return_zero_guard"
            items = _branch_items(branch)
            if (len(items) == 1 and items[0].get("kind") == "GotoStmt"
                and any(lab.get("kind") == "LabelStmt"
                        and lab.get("declId") == items[0].get("targetLabelDeclId")
                        for lab in statements[holder+1:])
                and not _escapes_or_writes(fn, {var})):
                return "narrow_ast_early_goto_zero_guard"
            if len(items) == 1:
                assign = items[0]
                children = assign.get("inner", [])
                if (assign.get("kind") == "BinaryOperator"
                    and assign.get("opcode") == "=" and len(children) == 2
                    and _ref(children[0]) == var
                    and _value(children[1]) not in {None, 0}
                    and not _escapes_or_writes(fn, {var}, allowed_write=assign)):
                    return "narrow_ast_clamp_or_default_divisor"
        if (i == holder and _contains(branch, sink)
            and (len(stmt["inner"]) == 2 or not _contains(stmt["inner"][2], sink))
            and _nonzero_cond(condition, var, exit_guard=False)
            and not _escapes_or_writes(fn, {var})):
            return "narrow_ast_positive_nonzero_branch"
    if not _escapes_or_writes(fn, {var}):
        for node in _walk(statements[holder]):
            children = node.get("inner", [])
            if len(children) < 2:
                continue
            if node.get("kind") == "BinaryOperator":
                op = node.get("opcode")
                if (op == "&&" and _contains(children[1], sink)
                    and _nonzero_cond(children[0], var, exit_guard=False)):
                    return "narrow_ast_short_circuit_zero_guard"
                if (op == "||" and _contains(children[1], sink)
                    and _nonzero_cond(children[0], var, exit_guard=True)):
                    return "narrow_ast_short_circuit_zero_guard"
            if node.get("kind") == "ConditionalOperator" and len(children) == 3:
                cond, yes, no = children
                if ((_contains(yes, sink) and not _contains(no, sink)
                     and _nonzero_cond(cond, var, exit_guard=False))
                    or (_contains(no, sink) and not _contains(yes, sink)
                        and _nonzero_cond(cond, var, exit_guard=True))):
                    return "narrow_ast_short_circuit_zero_guard"
    return bad


def _axis(fn, proof, sinks=None):
    if proof.startswith("narrow_ast_"):
        return proof[len("narrow_ast_"):]
    sink = sinks[0] if sinks else None
    if sink is None:
        return "unclassified"
    statements = _body(fn)
    holder = next((i for i, stmt in enumerate(statements) if _contains(stmt, sink)), 0)
    refs = set(_name_refs(_divisor(sink)))
    for stmt in statements[:holder]:
        if stmt.get("kind") != "IfStmt" or not stmt.get("inner"):
            continue
        cond, branch = stmt["inner"][:2]
        if (refs & set(_name_refs(cond))
            and any(n.get("opcode") in {"==", "<=", "!=", "!"} for n in _walk(cond))
            and not any(n.get("kind") in {"ReturnStmt", "GotoStmt"} for n in _walk(branch))
            and not any(n.get("kind") in {"BinaryOperator", "CompoundAssignOperator"}
                        and n.get("opcode") in ASSIGNMENTS
                        and n.get("inner") and bool(set(_name_refs(n["inner"][0])) & refs)
                        for n in _walk(branch))):
            return "non_exiting_zero_check"
    if sink.get("kind") == "CompoundAssignOperator":
        return "assign_div_rem_zero"
    if not _ref(_divisor(sink)):
        return "expr_divisor_zero"
    if sink.get("opcode") == "%":
        return "direct_rem_zero"
    if sink.get("opcode") == "/":
        return "direct_div_zero"
    return "unclassified"
