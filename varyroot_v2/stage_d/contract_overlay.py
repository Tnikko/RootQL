"""Render conservative project contracts from eight-column discovery rows."""
import csv
import json
import re
from pathlib import Path

COLUMNS = ("kind","func_name","file","line","num_params","arg_indices_spec","flags","witness")
KIND_MAP = {
    "allocator":("customAllocCall","customSafeAllocCall","customNullableReturn"),
    "safe_allocator":("customAllocCall","customSafeAllocCall","customNullableReturn"),
    "guarded_allocator":("customSafeAllocCall",),
    "realloc_wrapper":("customReallocCall","customAllocCall","customNullableReturn"),
    "nullable_resource":("customNullableReturn",),
    "free_wrapper":("customFreeCall",),
    "format_wrapper":("customFormatCall","customFormatWrapperParam"),
    "safe_format_transform":("customSafeFormatTransform",),
    "bounded_copy":("customBoundedCopyCall",),
    "fixed_write":("customAllocWriteSink","customFixedBufWriteCall"),
    "string_view_ctor":("customStringViewCtor",),
    "vec_mutator":("customVecMutateCall",),
}
IDENT = re.compile(r"^[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*$")

def _flags(text):
    result = {}
    for item in str(text).split(","):
        if item:
            key, sep, value = item.partition("=")
            result[key] = value if sep else True
    return result

def _indices(row, predicate):
    index = [int(x) for x in row["arg_indices_spec"].split(",") if x]
    if row["kind"]=="realloc_wrapper":
        return index[:1] if predicate=="customReallocCall" else index[1:] if predicate=="customAllocCall" else []
    if predicate in ("customNullableReturn","customSafeAllocCall"):
        return []
    return index

def _symbols(rows, row):
    matches = [s for s in rows if s["kind"]=="defined_symbol" and
               s["func_name"]==row["func_name"] and s["file"]==row["file"] and
               s["line"]==row["line"] and s["num_params"]==row["num_params"]]
    return matches

def _clause(row, predicate, signature):
    flags = _flags(row["flags"])
    member = bool(flags.get("member"))
    name = row["func_name"]
    if not IDENT.fullmatch(name) or name.startswith(("std::","__gnu_cxx::")):
        raise ValueError("invalid_helper_name")
    variable = "p.getFunction()" if predicate=="customFormatWrapperParam" else "call.getTarget()"
    if member:
        tests = [variable+" instanceof MemberFunction",
                 "not "+variable+".(MemberFunction).isVirtual()",
                 variable+".getQualifiedName() = "+json.dumps(name),
                 variable+".getNumberOfParameters() = "+row["num_params"]]
        if flags.get("ctor"):
            tests.append(variable+" instanceof Constructor")
        for n, category in enumerate(str(flags.get("psig","")).split("-")):
            cls = {"ptr":"PointerType","int":"IntegralType"}.get(category)
            if cls:
                tests.append(variable+f".getParameter({n}).getType().getUnderlyingType() instanceof "+cls)
            elif category=="strref":
                tests.append(f'exists(Type bt | bt = {variable}.getParameter({n}).getType().getUnderlyingType().(ReferenceType).getBaseType().getUnderlyingType().getUnspecifiedType() and bt.(Class).hasQualifiedName("std", "basic_string"))')
            elif category=="sv":
                tests.append(f'exists(Class vc | (vc = {variable}.getParameter({n}).getType().getUnderlyingType().getUnspecifiedType() or vc = {variable}.getParameter({n}).getType().getUnderlyingType().(ReferenceType).getBaseType().getUnderlyingType().getUnspecifiedType()) and vc.hasQualifiedName("std", "basic_string_view"))')
            elif category=="vecref":
                tests.append(f'exists(Type bt | bt = {variable}.getParameter({n}).getType().getUnderlyingType().(ReferenceType).getBaseType().getUnderlyingType().getUnspecifiedType() and bt.(Class).hasQualifiedName("std", "vector"))')
    else:
        tests = [variable+".hasName("+json.dumps(name)+")",
                 "not "+variable+" instanceof MemberFunction"]
    indexes = _indices(row,predicate)
    integer_vars = [part.strip().split()[-1] for part in signature.split(",")
                    if part.strip().startswith("int ")]
    if predicate=="customFormatWrapperParam":
        if len(indexes)!=1:
            raise ValueError("index_arity_mismatch")
        tests.append("p.getIndex() = "+str(indexes[0]))
    elif len(indexes)!=len(integer_vars):
        raise ValueError("index_arity_mismatch")
    else:
        tests += [f"{var} = {value}" for var,value in zip(integer_vars,indexes)]
    if predicate=="customFormatWrapperParam":
        return " and ".join(tests)
    if predicate=="customNullableOutputValue":
        tests[:0] = ["value = call","slot = "+json.dumps(flags.get("slot",""))]
        return "exists(FunctionCall call | "+" and ".join(tests)+")"
    return " and ".join(tests)

def render_overlay(pack, discovery_csv):
    path = Path(pack["path"])
    (path/pack["contract_file"]).read_text()  # Check the declared baseline exists inside this pack.
    with Path(discovery_csv).open(newline="") as source:
        reader = csv.DictReader(source)
        if tuple(reader.fieldnames or ()) != COLUMNS:
            raise ValueError("invalid_discovery_csv")
        rows = list(reader)
    signatures = pack["contract_signatures"]
    clauses = {name:[] for name in signatures}
    for row in rows:
        for predicate in KIND_MAP.get(row["kind"],()):
            if predicate not in signatures:
                continue
            flags = _flags(row["flags"])
            if predicate=="customNullableReturn" and flags.get("oom_fatal"):
                continue
            if predicate=="customSafeAllocCall" and row["kind"]=="allocator" and not flags.get("overflow_safe"):
                continue
            if predicate=="customFixedBufWriteCall" and _indices(row,predicate)[:1] != [0]:
                continue
            symbols = _symbols(rows,row)
            if len(symbols)!=1 or not all(_flags(s["flags"]).get("psig","")==flags.get("psig","") and bool(_flags(s["flags"]).get("member"))==bool(flags.get("member")) for s in symbols):
                continue
            same_name=[s for s in rows if s["kind"]=="defined_symbol" and s["func_name"]==row["func_name"]]
            if flags.get("member"):
                if sum(s["num_params"]==row["num_params"] and _flags(s["flags"]).get("psig","")==flags.get("psig","") for s in same_name)>1:
                    continue
            elif len(same_name)>1 and (any(_flags(s["flags"]).get("static") for s in same_name) or len({s["num_params"] for s in same_name})>1):
                continue
            if not all(0<=int(x)<int(row["num_params"]) for x in _indices(row,predicate)):
                continue
            clauses[predicate].append(_clause(row,predicate,signatures[predicate]))
    lines = ["import cpp", ""]
    for predicate, signature in signatures.items():
        body = " or\n    ".join("("+c+")" for c in sorted(set(clauses[predicate]))) or "none()"
        lines += [f"predicate {predicate}({signature}) {{", "  "+body, "}", ""]
    return "\n".join(lines)
