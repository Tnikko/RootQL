"""Narrow Clang-18 AST proofs for C uninitialized pointer witnesses."""
import hashlib
import json

from .common import _walk, _function, _span, _source_text, _name_refs, _macro_safe, _count

RELEASE_ARGS = {"free": 0, "realloc": 0}
LIB_DEREF_ARGS = {"strlen": (0,), "memset": (0,), "memcpy": (0, 1),
                  "memmove": (0, 1), "strcpy": (0, 1), "strncpy": (0, 1),
                  "strcmp": (0, 1), "strncmp": (0, 1), "memcmp": (0, 1)}
UNEVALUATED = {"UnaryExprOrTypeTraitExpr", "SizeofOperator", "AlignofOperator"}
CONTROL = {"IfStmt", "ForStmt", "WhileStmt", "DoStmt", "SwitchStmt", "GotoStmt"}
ASSIGNMENTS = {"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="}
CASTS = {"ImplicitCastExpr", "CStyleCastExpr", "ParenExpr", "ConstantExpr"}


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


def _root(node):
    node = _atom(node)
    if node.get("kind") == "MemberExpr" and node.get("inner"):
        return _root(node["inner"][0])
    return _ref(node)



def _is_null_expr(node):
    atom = _atom(node)
    return (atom.get("kind") == "GNUNullExpr"
            or (atom.get("kind") == "IntegerLiteral" and atom.get("value") == "0"))


def _null_cond(node, var, *, exit_guard):
    atom = _atom(node)
    if atom.get("kind") == "UnaryOperator" and atom.get("opcode") == "!":
        return bool(atom.get("inner") and
                    _null_cond(atom["inner"][0], var, exit_guard=not exit_guard))
    if _ref(atom) == var:
        return not exit_guard
    if atom.get("kind") != "BinaryOperator" or len(atom.get("inner", [])) != 2:
        return False
    op = atom.get("opcode")
    if op not in {"==", "!="}:
        return False
    left, right = atom["inner"]
    compares_null = ((_ref(left) == var and _is_null_expr(right))
                     or (_ref(right) == var and _is_null_expr(left)))
    return compares_null and ((op == "==") == exit_guard)


def _writes_var(nodes, var):
    for stmt in nodes:
        for node in _walk(stmt):
            kind, op = node.get("kind"), node.get("opcode")
            if kind in {"BinaryOperator", "CompoundAssignOperator"} and op in ASSIGNMENTS:
                children = node.get("inner", [])
                if children and _ref(children[0]) == var:
                    return True
            if kind == "UnaryOperator" and op in {"++", "--"}:
                if any(_ref(child) == var for child in node.get("inner", [])):
                    return True
    return False


def _has_label(nodes):
    return any(node.get("kind") == "LabelStmt" for stmt in nodes for node in _walk(stmt))


def _call_name(node):
    if node.get("kind") != "CallExpr" or not node.get("inner"):
        return None
    refs = _name_refs(node["inner"][0])
    return refs[0] if refs else None


def _args(node):
    return node.get("inner", [])[1:]


def _decls(fn):
    return {n["id"]: n for n in _walk(fn) if n.get("kind") == "VarDecl"}


def _uninit(decls):
    return {ident for ident, d in decls.items()
            if d.get("storageClass") != "static"
            and d.get("init") is None and not d.get("inner")}


def _pointer_exprs(sink):
    kind = sink.get("kind")
    if kind == "MemberExpr" and sink.get("isArrow") and sink.get("inner"):
        return sink["inner"][:1]
    if kind == "UnaryOperator" and sink.get("opcode") == "*":
        return sink.get("inner", [])[:1]
    if kind == "ArraySubscriptExpr" and sink.get("inner"):
        base = sink["inner"][0]
        qual = base.get("type", {}).get("qualType", "")
        return [base] if "*" in qual and "[" not in qual else []
    if kind == "CallExpr":
        name = _call_name(sink)
        indexes = ((RELEASE_ARGS[name],) if name in RELEASE_ARGS else
                   LIB_DEREF_ARGS.get(name, ()))
        args = _args(sink)
        return [args[i] for i in indexes if i < len(args)]
    return []


def _ptr_expr(fn, sink):
    decls = _decls(fn)
    candidates = [expr for expr in _pointer_exprs(sink) if _root(expr) in decls]
    uninit = _uninit(decls)
    return next((expr for expr in candidates if _root(expr) in uninit),
                candidates[0] if candidates else None)


def find_sinks(fn, source):
    decls = _decls(fn)
    uninit = _uninit(decls)
    init_ptr = {ident for ident, d in decls.items() if ident not in uninit
                and "*" in d.get("type", {}).get("qualType", "")}
    candidates = []
    def visit(node):
        if node.get("kind") in UNEVALUATED:
            return
        expr = _ptr_expr(fn, node)
        if expr is not None:
            candidates.append((node, _root(expr)))
        for child in node.get("inner", []):
            visit(child)
    visit(fn)
    selected = [node for node, root in candidates if root in uninit]
    return selected if selected else [node for node, root in candidates if root in init_ptr]


def _body(fn):
    return next(n.get("inner", []) for n in fn.get("inner", [])
                if n.get("kind") == "CompoundStmt")


def _contains(outer, inner):
    return any(node is inner for node in _walk(outer))


def _valid_rhs(rhs, var, uninit_vars):
    if rhs is None:
        return False
    ref = _ref(rhs)
    return ref != var and ref not in uninit_vars


def _no_bad_writes(fn, var, uninit_vars, *, allowed_address=None):
    for node in _walk(fn):
        kind, op = node.get("kind"), node.get("opcode")
        if kind == "UnaryOperator" and op in {"&", "++", "--"}:
            if node is not allowed_address and any(
                    _ref(child) == var for child in node.get("inner", [])):
                return False
        if kind in {"BinaryOperator", "CompoundAssignOperator"} and op in ASSIGNMENTS:
            children = node.get("inner", [])
            if children and _ref(children[0]) == var:
                if op != "=" or len(children) != 2 or not _valid_rhs(children[1], var, uninit_vars):
                    return False
    return True


def _items(branch):
    return branch.get("inner", []) if branch.get("kind") == "CompoundStmt" else [branch]


def _branch_assigns(branch, var, uninit_vars):
    for stmt in _items(branch):
        if stmt.get("kind") in CONTROL:
            return False
        if (stmt.get("kind") == "BinaryOperator" and stmt.get("opcode") == "="
            and len(stmt.get("inner", [])) == 2 and _ref(stmt["inner"][0]) == var
            and _valid_rhs(stmt["inner"][1], var, uninit_vars)):
            return True
    return False


def _assigned_copy_in_branch(fn, statements, holder, var, decls, uninit):
    allowed_assign_ids = set()
    for stmt in statements[:holder]:
        if stmt.get("kind") != "IfStmt":
            continue
        for branch in stmt.get("inner", [])[1:]:
            if any(n.get("kind") in CONTROL for n in _walk(branch)):
                continue
            items = _items(branch)
            for j, node in enumerate(items):
                children = node.get("inner", [])
                if (node.get("kind") != "BinaryOperator" or node.get("opcode") != "="
                    or len(children) != 2 or _ref(children[0]) != var):
                    continue
                t = _ref(children[1])
                if not t or t not in uninit or t == var or not _no_bad_writes(fn, t, uninit):
                    continue
                for prior in items[:j]:
                    prior_children = prior.get("inner", [])
                    if (prior.get("kind") != "BinaryOperator" or prior.get("opcode") != "="
                        or len(prior_children) != 2 or _ref(prior_children[0]) != t):
                        continue
                    rhs_t = prior_children[1]
                    if not _valid_rhs(rhs_t, t, uninit):
                        continue
                    r = _ref(rhs_t)
                    if r in decls and not _no_bad_writes(fn, r, uninit):
                        continue
                    allowed_assign_ids.add(id(node))
                    break
    if not allowed_assign_ids:
        return False
    for node in _walk(fn):
        kind, op = node.get("kind"), node.get("opcode")
        if kind == "UnaryOperator" and op in {"&", "++", "--"}:
            if any(_ref(child) == var for child in node.get("inner", [])):
                return False
        if kind in {"BinaryOperator", "CompoundAssignOperator"} and op in ASSIGNMENTS:
            children = node.get("inner", [])
            if children and _ref(children[0]) == var:
                if (id(node) not in allowed_assign_ids
                    and (op != "=" or len(children) != 2
                         or not _valid_rhs(children[1], var, uninit))):
                    return False
    return True


def _returning(branch):
    items = _items(branch)
    return bool(items and items[-1].get("kind") == "ReturnStmt"
                and not any(node.get("kind") in CONTROL
                            for item in items[:-1] for node in _walk(item)))


def _goto_after(branch, statements, holder):
    items = _items(branch)
    return bool(len(items) == 1 and items[0].get("kind") == "GotoStmt"
                and any(label.get("kind") == "LabelStmt"
                        and label.get("declId") == items[0].get("targetLabelDeclId")
                        for label in statements[holder+1:]))


def _helper_call(cond, var):
    for call in _walk(cond):
        if call.get("kind") != "CallExpr":
            continue
        args = _args(call)
        for i, arg in enumerate(args):
            atom = _atom(arg)
            if (atom.get("kind") == "UnaryOperator" and atom.get("opcode") == "&"
                and atom.get("inner") and _ref(atom["inner"][0]) == var):
                return call, i, atom
    return None


def _failure_check(cond, call):
    node = _atom(cond)
    if node is call:
        return True
    if node.get("kind") != "BinaryOperator" or len(node.get("inner", [])) != 2:
        return False
    left, right = node["inner"]
    is_zero = lambda n: _atom(n).get("kind") == "IntegerLiteral" and _atom(n).get("value") == "0"
    op = node.get("opcode")
    return ((op in {"!=", "<"} and _contains(left, call) and is_zero(right))
            or (op in {"!=", ">"} and is_zero(left) and _contains(right, call)))


def _return_number(stmt):
    if stmt.get("kind") != "ReturnStmt" or not stmt.get("inner"):
        return None
    node = _atom(stmt["inner"][0])
    if node.get("kind") == "IntegerLiteral":
        return int(node["value"])
    if node.get("kind") == "UnaryOperator" and node.get("opcode") == "-":
        child = _atom(node["inner"][0])
        if child.get("kind") == "IntegerLiteral":
            return -int(child["value"])
    return None


def _verify_out_helper(tree, helper_name, out_arg_idx):
    if tree is None:
        return False
    helpers = [n for n in tree.get("inner", [])
               if n.get("kind") == "FunctionDecl" and n.get("name") == helper_name
               and n.get("storageClass") == "static"
               and any(c.get("kind") == "CompoundStmt" for c in n.get("inner", []))]
    if len(helpers) != 1 or not _macro_safe(helpers[0]):
        return False
    helper = helpers[0]
    params = [n for n in helper.get("inner", []) if n.get("kind") == "ParmVarDecl"]
    if out_arg_idx >= len(params) or params[out_arg_idx].get("type", {}).get("qualType", "").count("*") < 2:
        return False
    out_id = params[out_arg_idx].get("id")
    statements = _body(helper)
    for i, stmt in enumerate(statements):
        if stmt.get("kind") != "BinaryOperator" or stmt.get("opcode") != "=":
            continue
        lhs, rhs = stmt.get("inner", [{}, {}])[:2]
        lhs = _atom(lhs)
        if (lhs.get("kind") != "UnaryOperator" or lhs.get("opcode") != "*"
            or not lhs.get("inner") or _ref(lhs["inner"][0]) != out_id
            or _ref(rhs) in _uninit(_decls(helper))):
            continue
        if (i+1 == len(statements)-1 and _return_number(statements[i+1]) == 0
            and all(prior.get("kind") == "IfStmt"
                    and len(prior.get("inner", [])) == 2
                    and _returning(prior["inner"][1])
                    and _return_number(_items(prior["inner"][1])[-1]) not in {None, 0}
                    for prior in statements[:i])):
            return True
    return False


def _static_proof(fn, sink, source, language, tree=None):
    bad = "outside_narrow_whitelist"
    if not _macro_safe(fn):
        return bad
    expr = _ptr_expr(fn, sink)
    var = _ref(expr) if expr is not None else None
    decls = _decls(fn)
    if var not in decls:
        return bad
    decl = decls[var]
    uninit = _uninit(decls)
    statements = _body(fn)
    holder = next((i for i, stmt in enumerate(statements) if _contains(stmt, sink)), None)
    if holder is None:
        return bad
    if var not in uninit:
        initialized_to_null=("*" in decl.get("type", {}).get("qualType", "")
                             and ((decl.get("init") is not None and decl.get("inner")
                                   and _is_null_expr(decl["inner"][0]))
                                  or (decl.get("storageClass") == "static"
                                      and (decl.get("init") is None or
                                           (decl.get("inner") and _is_null_expr(decl["inner"][0]))))))
        if initialized_to_null and _no_bad_writes(fn, var, uninit):
            for i, stmt in enumerate(statements[:holder]):
                children=stmt.get("inner", [])
                if (stmt.get("kind") == "IfStmt" and len(children) == 2
                    and _null_cond(children[0], var, exit_guard=True)
                    and (_returning(children[1]) or _goto_after(children[1], statements, holder))
                    and not _writes_var(statements[i+1:holder+1], var)
                    and not _has_label(statements[i+1:holder+1])):
                    return "narrow_ast_init_to_null_and_guard"
            holder_stmt=statements[holder]
            children=holder_stmt.get("inner", [])
            if (holder_stmt.get("kind") == "IfStmt" and len(children) >= 2
                and _null_cond(children[0], var, exit_guard=False)
                and _contains(children[1], sink)
                and (len(children) == 2 or not _contains(children[2], sink))
                and not _writes_var([children[1]], var)
                and not _has_label([children[1]])):
                return "narrow_ast_init_to_null_and_guard"
        if (((decl.get("init") is not None and decl.get("inner")
              and _valid_rhs(decl["inner"][0], var, uninit))
             or decl.get("storageClass") == "static")
            and _assigned_copy_in_branch(fn, statements, holder, var, decls, uninit)):
            return "narrow_ast_assigned_copy_in_branch"
        return bad
    if _no_bad_writes(fn, var, uninit):
        for i, stmt in enumerate(statements[:holder]):
            if stmt.get("kind") != "IfStmt" or len(stmt.get("inner", [])) < 2:
                continue
            children = stmt["inner"]
            then = children[1]
            if len(children) >= 3:
                other = children[2]
                assigns_then = _branch_assigns(then, var, uninit)
                assigns_else = _branch_assigns(other, var, uninit)
                if assigns_then and assigns_else:
                    return "narrow_ast_both_branches_init"
                if ((assigns_then and _returning(other))
                    or (assigns_else and _returning(then))):
                    return "narrow_ast_early_return_uninit_branch"
                if ((assigns_then and _goto_after(other, statements, holder))
                    or (assigns_else and _goto_after(then, statements, holder))):
                    return "narrow_ast_early_goto_uninit_branch"
            if _returning(then) and any(
                    n.get("kind") == "BinaryOperator" and n.get("opcode") == "="
                    and len(n.get("inner", [])) == 2 and _ref(n["inner"][0]) == var
                    and _valid_rhs(n["inner"][1], var, uninit)
                    for n in statements[i+1:holder]):
                return "narrow_ast_early_return_uninit_branch"
            if _goto_after(then, statements, holder) and any(
                    n.get("kind") == "BinaryOperator" and n.get("opcode") == "="
                    and len(n.get("inner", [])) == 2 and _ref(n["inner"][0]) == var
                    and _valid_rhs(n["inner"][1], var, uninit)
                    for n in statements[i+1:holder]):
                return "narrow_ast_early_goto_uninit_branch"
    for stmt in statements[:holder]:
        if stmt.get("kind") != "IfStmt" or len(stmt.get("inner", [])) < 2:
            continue
        cond, then = stmt["inner"][:2]
        found = _helper_call(cond, var)
        if not found:
            continue
        call, idx, addr = found
        if (not (_returning(then) or _goto_after(then, statements, holder))
            or not _failure_check(cond, call)
            or not _no_bad_writes(fn, var, uninit, allowed_address=addr)):
            continue
        name = _call_name(call)
        if _verify_out_helper(tree, name, idx):
            return "narrow_ast_out_param_helper_init"
    return bad


def _axis(fn, proof, sinks=None):
    if proof.startswith("narrow_ast_"):
        return proof[len("narrow_ast_"):]
    sink = sinks[0] if sinks else None
    if sink is None:
        return "unclassified"
    expr = _ptr_expr(fn, sink)
    if expr is None:
        return "unclassified"
    var = _root(expr)
    uninit = _uninit(_decls(fn))
    if var not in uninit:
        return "unclassified"
    if _atom(expr).get("kind") == "MemberExpr":
        return "uninit_struct_ptr_field"
    name = _call_name(sink)
    if sink.get("kind") == "CallExpr" and name in RELEASE_ARGS:
        return "uninit_ptr_free"
    if sink.get("kind") == "CallExpr" and name in LIB_DEREF_ARGS:
        return "uninit_ptr_lib_arg"
    statements = _body(fn)
    holder = next((i for i, stmt in enumerate(statements) if _contains(stmt, sink)), 0)
    for stmt in statements[:holder]:
        if stmt.get("kind") != "IfStmt" or len(stmt.get("inner", [])) < 3:
            continue
        then, other = stmt["inner"][1:3]
        a, b = _branch_assigns(then, var, uninit), _branch_assigns(other, var, uninit)
        if ((a and not b and not any(n.get("kind") in {"ReturnStmt", "GotoStmt"} for n in _walk(other)))
            or (b and not a and not any(n.get("kind") in {"ReturnStmt", "GotoStmt"} for n in _walk(then)))):
            return "non_exiting_uninit_branch"
    if sink.get("kind") in {"MemberExpr", "UnaryOperator", "ArraySubscriptExpr"}:
        return "conditional_uninit_deref"
    return "unclassified"
