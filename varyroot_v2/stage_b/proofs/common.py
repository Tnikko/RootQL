"""Shared Clang AST helpers for family proof modules."""
SYSTEM_PREFIX = ("/usr/include/","/usr/lib/llvm-18/")

def _walk(node):
    if isinstance(node,dict):
        yield node
        for child in node.get("inner",[]):
            yield from _walk(child)

def _function(tree, name):
    found=[n for n in tree.get("inner",[]) if n.get("kind") in ("FunctionDecl","CXXMethodDecl","CXXConstructorDecl","CXXDestructorDecl")
           and n.get("name")==name and any(c.get("kind")=="CompoundStmt" for c in n.get("inner",[]))]
    if len(found)!=1:
        raise ValueError("target_function_binding_not_unique")
    return found[0]

def _point(node, end, source, inherited_line=None):
    part=(node.get("range") or {}).get("end" if end else "begin",{})
    part=part.get("expansionLoc",part)
    if "offset" in part:
        off=part["offset"]+(part.get("tokLen",1)-1 if end else 0)
        off=max(0,min(off,len(source)-1))
        return (source.count("\n",0,off)+1,off-source.rfind("\n",0,off))
    return (part.get("line",inherited_line),part.get("col"))

def _span(node, source):
    points=[]
    for item in _walk(node):
        for end in (False,True):
            point=_point(item,end,source)
            if None not in point:
                points.append(point)
    return (min(points),max(points)) if points else None

def _source_text(node, source):
    begin=(node.get("range") or {}).get("begin",{})
    end=(node.get("range") or {}).get("end",{})
    begin=begin.get("expansionLoc",begin)
    end=end.get("expansionLoc",end)
    if "offset" in begin and "offset" in end:
        return source[begin["offset"]:end["offset"]+end.get("tokLen",1)]
    return ""

def _name_refs(node):
    return [n.get("referencedDecl",{}).get("name") for n in _walk(node) if n.get("kind")=="DeclRefExpr"]

def _macro_safe(node):
    for item in _walk(node):
        for location in (item.get("loc",{}),*(item.get("range") or {}).values()):
            if not isinstance(location,dict) or "expansionLoc" not in location:
                continue
            spell=location.get("spellingLoc",{})
            if not any(str(spell.get("file","")).startswith(prefix) for prefix in SYSTEM_PREFIX):
                return False
    return True

def _count(regions,line):
    matching=[r for r in regions if r[0]<=line<=r[2]]
    if not matching:
        return None
    return min(matching,key=lambda r:(r[2]-r[0],r[3]-r[1]))[4]
