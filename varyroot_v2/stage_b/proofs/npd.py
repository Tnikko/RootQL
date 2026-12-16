"""Narrow NPD sink and static proof rules, moved without changing decisions."""
import hashlib
import json
import re
from .common import _walk, _function, _point, _span, _source_text, _name_refs, _macro_safe, _count

CONTROL = {"IfStmt","ForStmt","WhileStmt","DoStmt","SwitchStmt","GotoStmt"}
NONNULL_LIB_FUNCS = {"memcpy","memmove","memset","strcpy","strncpy","strcat",
                     "strcmp","strncmp","strlen"}

def _nonnull_lib_call(node):
    if node.get("kind")!="CallExpr":
        return False
    callee=(node.get("inner") or [{}])[0]
    refs=_name_refs(callee)
    return bool(refs and refs[0] in NONNULL_LIB_FUNCS)

def _sink(node):
    return (_nonnull_lib_call(node) or node.get("kind")=="MemberExpr" and node.get("isArrow") is True
            or node.get("kind")=="UnaryOperator" and node.get("opcode")=="*"
            or node.get("kind")=="ArraySubscriptExpr")

def _fingerprint(node):
    excluded={"id","loc","range","mangledName","referencedDecl","referencedMemberDecl","previousDecl"}
    def clean(item):
        if isinstance(item,dict):
            return {k:clean(v) for k,v in item.items() if k not in excluded}
        if isinstance(item,list):
            return [clean(v) for v in item]
        return item
    normalized=clean(node)
    normalized.pop("name",None)
    return hashlib.sha256(json.dumps(normalized,sort_keys=True,separators=(",",":")).encode()).hexdigest()

def _null_check(text, pointer):
    p=re.escape(pointer)
    t=re.sub(r"\s+","",text)
    return bool(re.fullmatch(r"!?"+p,t) and t=="!"+pointer or
                re.fullmatch(rf"(?:{p}==(?:NULL|0)|(?:NULL|0)=={p})",t))

def _positive_null_check(text,pointer):
    p=re.escape(pointer)
    t=re.sub(r"\s+","",text)
    return bool(t==pointer or re.fullmatch(
        rf"(?:{p}!=(?:NULL|0)|(?:NULL|0)!={p})",t))

def _defensive_getter(fn,tree,decl,pointer,top,sink_stmt,source):
    if tree is None or any(n.get("kind") in CONTROL-{"IfStmt"} for n in _walk(fn)):
        return False
    pidx=next((i for i,s in enumerate(top[:sink_stmt]) if any(n is decl for n in _walk(s))),None)
    if pidx is None:
        return False
    calls=[n for n in _walk(decl) if n.get("kind")=="CallExpr"]
    if len(calls)!=1 or len(calls[0].get("inner",[]))!=2:
        return False
    refs=_name_refs(calls[0]["inner"][0])
    args=_name_refs(calls[0]["inner"][1])
    if len(refs)!=1 or len(args)!=1:
        return False
    helper_name,arg=refs[0],args[0]
    earlier=[(i,n) for i,s in enumerate(top[:pidx]) for n in _walk(s)
             if n.get("kind")=="VarDecl" and n.get("name")==arg]
    if len(earlier)!=1 or "*" not in earlier[0][1].get("type",{}).get("qualType",""):
        return False
    ai=earlier[0][0]
    if any(n.get("kind")=="UnaryOperator" and n.get("opcode")=="&" and arg in _name_refs(n)
           for n in _walk(fn)):
        return False
    guards=[(i,n) for i,n in enumerate(top[ai+1:pidx],ai+1)
            if n.get("kind")=="IfStmt" and n.get("inner")
            and _null_check(_source_text(n["inner"][0],source),arg)]
    if len(guards)!=1 or sum(n.get("kind")=="IfStmt" for n in _walk(fn))!=1:
        return False
    gi,guard=guards[0]
    children=guard.get("inner",[])
    branch=children[1].get("inner",[]) if len(children)==2 and children[1].get("kind")=="CompoundStmt" else []
    if not branch or branch[-1].get("kind")!="ReturnStmt" or any(
            n.get("kind") in CONTROL for statement in branch for n in _walk(statement)):
        return False
    if any(n.get("kind")=="CallExpr" or _assignment_to(n,arg)
           for statement in top[ai+1:pidx] if statement is not guard for n in _walk(statement)):
        return False
    if any(n.get("kind")=="CallExpr" or _assignment_to(n,pointer)
           for statement in top[pidx+1:sink_stmt] for n in _walk(statement)):
        return False
    helpers=[n for n in tree.get("inner",[]) if n.get("kind")=="FunctionDecl"
             and n.get("name")==helper_name and any(c.get("kind")=="CompoundStmt" for c in n.get("inner",[]))]
    if len(helpers)!=1 or not _macro_safe(helpers[0]) or any(
            n.get("kind") in CONTROL-{"IfStmt"} for n in _walk(helpers[0])):
        return False
    helper=helpers[0]
    params=[n for n in helper.get("inner",[]) if n.get("kind")=="ParmVarDecl"]
    if len(params)!=1 or "*" not in params[0].get("type",{}).get("qualType",""):
        return False
    x=params[0]["name"]
    hbody=next(n for n in helper["inner"] if n.get("kind")=="CompoundStmt")
    htop=hbody.get("inner",[])
    if len(htop)!=2 or htop[0].get("kind")!="IfStmt" or htop[1].get("kind")!="ReturnStmt":
        return False
    check=htop[0].get("inner",[])
    if len(check)!=2 or not _null_check(_source_text(check[0],source),x) or check[1].get("kind")!="CompoundStmt":
        return False
    def returned_atom(stmt):
        if stmt.get("kind")!="ReturnStmt" or len(stmt.get("inner",[]))!=1:
            return {}
        expr=stmt["inner"][0]
        while expr.get("kind") in {"ImplicitCastExpr","CStyleCastExpr","ParenExpr","ConstantExpr"}:
            if len(expr.get("inner",[]))!=1:
                return {}
            expr=expr["inner"][0]
        return expr
    def null_return(stmt):
        atom=returned_atom(stmt)
        return atom.get("kind")=="GNUNullExpr" or (
            atom.get("kind")=="IntegerLiteral" and atom.get("value")=="0")
    all_null=[n for n in _walk(hbody) if null_return(n)]
    guarded_null=[n for n in _walk(check[1]) if null_return(n)]
    atom=returned_atom(htop[1])
    return bool(all_null and len(all_null)==len(guarded_null) and
                atom.get("kind")=="DeclRefExpr" and
                atom.get("referencedDecl",{}).get("name")==x)

def _assignment_to(node,pointer):
    return (node.get("kind")=="BinaryOperator" and node.get("opcode")=="="
            and pointer in _name_refs((node.get("inner") or [{}])[0]))

def _static_proof(fn, sink, source, language, tree=None):
    if language!="c":
        return "outside_narrow_whitelist"
    if _nonnull_lib_call(sink):
        return "outside_narrow_whitelist"
    sinks=[n for n in _walk(fn) if _sink(n)]
    if len(sinks)!=1 or not _macro_safe(fn):
        return "outside_narrow_whitelist"
    refs=_name_refs(sink)
    if len(set(refs))!=1 or not refs[0]:
        return "outside_narrow_whitelist"
    pointer=refs[0]
    vars=[n for n in _walk(fn) if n.get("kind")=="VarDecl" and n.get("name")==pointer]
    params=[n for n in _walk(fn) if n.get("kind")=="ParmVarDecl" and n.get("name")==pointer]
    if len(vars)+len(params)!=1:
        return "outside_narrow_whitelist"
    decl=(vars+params)[0]
    if "*" not in decl.get("type",{}).get("qualType",""):
        return "outside_narrow_whitelist"
    body=next(n for n in fn.get("inner",[]) if n.get("kind")=="CompoundStmt")
    top=body.get("inner",[])
    sink_start=_span(sink,source)[0]
    sink_stmt=next((i for i,n in enumerate(top) if _span(n,source) and _span(n,source)[0]<=sink_start<=_span(n,source)[1]),None)
    if sink_stmt is None:
        return "outside_narrow_whitelist"
    if any(n.get("kind")=="UnaryOperator" and n.get("opcode")=="&" and pointer in _name_refs(n)
           for n in _walk(body)):
        return "outside_narrow_whitelist"
    if _defensive_getter(fn,tree,decl,pointer,top,sink_stmt,source):
        return "narrow_ast_defensive_getter"
    if not any(n.get("kind") in CONTROL-{"IfStmt"} for n in _walk(fn)):
        if (top[sink_stmt].get("kind")=="IfStmt"
            and sum(n.get("kind")=="IfStmt" for n in _walk(fn))==1):
            children=top[sink_stmt].get("inner",[])
            then=children[1].get("inner",[]) if len(children)==2 and children[1].get("kind")=="CompoundStmt" else []
            if (then and _positive_null_check(_source_text(children[0],source),pointer)
                and any(n is sink for n in _walk(children[1]))
                and not any(n.get("kind") in CONTROL for stmt in then for n in _walk(stmt))):
                prior=top[:sink_stmt]+then[:next(i for i,n in enumerate(then) if any(x is sink for x in _walk(n)))]
                if not any(n.get("kind")=="CallExpr" or _assignment_to(n,pointer)
                           for stmt in prior if not any(x is decl for x in _walk(stmt))
                           for n in _walk(stmt)):
                    return "narrow_ast_positive_branch"
    if any(n.get("kind") in CONTROL-{"IfStmt","GotoStmt"} for n in _walk(fn)):
        return "outside_narrow_whitelist"
    guards=[(i,n) for i,n in enumerate(top[:sink_stmt]) if n.get("kind")=="IfStmt"
            and n.get("inner") and _null_check(_source_text(n["inner"][0],source),pointer)]
    if len(guards)!=1 or any(n.get("kind")=="IfStmt" for i,n in enumerate(top[:sink_stmt]) if i!=guards[0][0]):
        return "outside_narrow_whitelist"
    gi,guard=guards[0]
    children=guard.get("inner",[])
    if len(children)!=2 or children[1].get("kind")!="CompoundStmt":
        return "outside_narrow_whitelist"
    branch=children[1].get("inner",[])
    if not branch or any(n.get("kind") in CONTROL-{"GotoStmt"} for statement in branch for n in _walk(statement)):
        return "outside_narrow_whitelist"
    init_calls=[n for n in _walk(decl) if n.get("kind")=="CallExpr"]
    if len(init_calls)>1:
        return "outside_narrow_whitelist"
    for statement in top[:sink_stmt]:
        if statement is guard or any(decl is n for n in _walk(statement)):
            continue
        if any(n.get("kind")=="CallExpr" or _assignment_to(n,pointer) for n in _walk(statement)):
            return "outside_narrow_whitelist"
    gotos=[n for n in _walk(fn) if n.get("kind")=="GotoStmt"]
    if branch[-1].get("kind")=="GotoStmt":
        labels=[n for statement in top[sink_stmt+1:] for n in _walk(statement)
                if n.get("kind")=="LabelStmt" and n.get("declId")==branch[-1].get("targetLabelDeclId")]
        if (len(gotos)==1 and labels and not any(n.get("kind")=="CallExpr" for n in _walk(guard))):
            return "narrow_ast_dom_early_goto"
        return "outside_narrow_whitelist"
    if gotos:
        return "outside_narrow_whitelist"
    if branch[-1].get("kind")=="ReturnStmt":
        return "narrow_ast_dom_early_return"
    if len(branch)==1:
        assign=branch[0]
    elif (len(branch)==2 and branch[0].get("kind")=="DeclStmt"
          and all(n.get("storageClass")=="static" for n in branch[0].get("inner",[]) if n.get("kind")=="VarDecl")):
        assign=branch[1]
    else:
        return "outside_narrow_whitelist"
    if not _assignment_to(assign,pointer):
        return "outside_narrow_whitelist"
    rhs=(assign.get("inner") or [None,None])[-1]
    if not rhs or not any(n.get("kind")=="UnaryOperator" and n.get("opcode")=="&" for n in _walk(rhs)):
        return "outside_narrow_whitelist"
    if any(n.get("kind")=="CallExpr" for n in _walk(guard)):
        return "outside_narrow_whitelist"
    rhs_refs=set(_name_refs(rhs))
    outer_vars={n.get("name") for statement in top[:gi] for n in statement.get("inner",[]) if n.get("kind")=="VarDecl"}
    static_vars={n.get("name") for n in _walk(fn) if n.get("kind")=="VarDecl" and n.get("storageClass")=="static"}
    if not rhs_refs or not rhs_refs <= outer_vars|static_vars:
        return "outside_narrow_whitelist"
    return "narrow_ast_dom_outer_rebind"

def _axis(fn, proof, sinks=()):
    if proof=="narrow_ast_dom_early_return":
        return "early_return_guard"
    if proof=="narrow_ast_dom_outer_rebind":
        return "dominating_outer_rebind"
    if proof=="narrow_ast_dom_early_goto":
        return "early_goto_guard"
    if proof=="narrow_ast_positive_branch":
        return "positive_branch_guard"
    if proof=="narrow_ast_defensive_getter":
        return "defensive_param_getter"
    if any(_nonnull_lib_call(s) for s in sinks):
        return "nonnull_lib_sink"
    nodes=list(_walk(fn))
    if not any(n.get("kind")=="IfStmt" for n in nodes):
        return "direct_unguarded"
    if any(n.get("kind")=="BinaryOperator" and n.get("opcode")=="=" for n in nodes):
        return "conditional_rebind"
    if sum(n.get("kind")=="IfStmt" for n in nodes)>1:
        return "alias_or_branch"
    if any(child.get("kind")=="ReturnStmt"
           for branch in nodes if branch.get("kind")=="IfStmt"
           for child in _walk(branch)):
        return "alias_or_branch"
    return "non_exiting_check"
