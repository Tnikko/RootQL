"""C1: deterministic CodeQL shell and parameterized contract sockets."""
import re
from pathlib import Path
from varyroot_v2.core.schemas import ALLOWED_CONTRACT_HOOKS
from varyroot_v2.core.families import ALL_HOOK_SIGNATURES, FAMILIES, get_family

HOOK_SIGNATURES=ALL_HOOK_SIGNATURES
_NPD=FAMILIES["npd"]
DECLARED_SLOTS=_NPD.declared_slots
CONTRACT_SLOTS=_NPD.contract_slots
SLOT_PRIORITIES=_NPD.slot_priorities
DEFAULT_PRIORITY=_NPD.default_priority


def _entry(stem,mode):
    return f"""import cpp
import generic_{stem}_{mode}_lib

string sourceCallName(Expr source) {{
  result = source.(FunctionCall).getTarget().getName()
  or
  not exists(source.(FunctionCall).getTarget()) and result = ""
}}

predicate inUnevaluatedContext(Expr e) {{
  exists(Expr anc |
    anc.getAChild*() = e and
    (anc instanceof SizeofOperator or anc instanceof AlignofOperator)
  )
}}

from Expr source, Expr sink, string slotValue, string kindValue
where site(source, sink, slotValue) and
  not inUnevaluatedContext(sink) and
  (kindValue = "alert" and alert(source, sink) or
   kindValue = "gap" and gap(source, sink))
select sink.getFile().getRelativePath() as path,
  sink.getLocation().getStartLine() as sl,
  sink.getLocation().getStartColumn() as sc,
  sink.getLocation().getEndLine() as el,
  sink.getLocation().getEndColumn() as ec,
  kindValue as kind,
  sourceCallName(source) as source_call,
  slotValue as slot,
  count(Expr s | site(s, sink, _)) as multiplicity,
  sink.getEnclosingFunction().getName() as function,
  source.getLocation().getStartLine() as source_sl,
  source.getLocation().getStartColumn() as source_sc,
  source.getLocation().getEndLine() as source_el,
  source.getLocation().getEndColumn() as source_ec
"""


def render_scaffold(out, s_star, *, family="npd", stem=None):
    profile=get_family(family)
    stem=profile.stem if stem is None else stem
    if not isinstance(stem,str) or not re.fullmatch(r"[a-z0-9]+",stem):
        raise ValueError("invalid_pack_stem")
    roles=s_star.get("contract_roles") if isinstance(s_star,dict) else None
    if (not isinstance(roles,list) or (profile.contract_hooks and not roles)
        or len(roles)!=len(set(roles))
        or not set(roles)<=ALLOWED_CONTRACT_HOOKS&set(profile.contract_hooks)):
        raise ValueError("invalid_contract_roles")
    roles=sorted(roles)
    out=Path(out)
    out.mkdir(parents=True,exist_ok=True)
    (out/"qlpack.yml").write_text(
        f"name: varyroot/generic-{stem}\nversion: 0.0.1\ndependencies:\n  codeql/cpp-all: 12.2.0\n")
    contract=out/f"generic_{stem}_contract.qll"
    contract.write_text(("import cpp\n\n" if roles else "import cpp\n")+"".join(
        f"predicate {role}({HOOK_SIGNATURES[role]}) {{ none() }}\n" for role in roles))
    entries={}
    for mode in ("q0","qstar"):
        path=out/f"generic_{stem}_{mode}.ql"
        path.write_text(_entry(stem,mode))
        entries[mode]=path
    card=(
        "CodeQL 2.27.2 C/C++ API: import cpp and generic_"+stem+"_contract. "
        "Export predicate site(Expr source, Expr sink, string slot), "
        "predicate alert(Expr source, Expr sink), predicate gap(Expr source, Expr sink); "
        "alert and gap must be subsets of site on (source,sink). "
        "Use only declared slots: "+", ".join(profile.declared_slots)+". "
        +profile.slot_descriptions+
        "Declared contract hooks: "+(", ".join(roles) if roles else "none")+". "
        "Do not hardcode witness names, functions, files, or lines. Keep QLL concise "
        "(about 50-120 lines); avoid global DataFlow::ConfigSig boilerplate. "
        "Imports: import cpp; import generic_"+stem+"_contract; import "
        "semmle.code.cpp.dataflow.new.DataFlow; import "
        "semmle.code.cpp.controlflow.Guards; import "
        "semmle.code.cpp.controlflow.Dereferenced; import "
        "semmle.code.cpp.controlflow.Dominance; import "
        "semmle.code.cpp.controlflow.Nullness. "
        "DataFlow::localExprFlow(source, dest) handles function-local SSA flow, casts, "
        "local aliases, and reassignment cutoff without cross-function or Field flow; "
        "in site require source.getEnclosingFunction() = sink.getEnclosingFunction(). "
        "GuardCondition extends Element (not Expr) and has no getEnclosingFunction(); "
        "guard.ensuresEq(expr, k, block, areEqual) means expr == k at block when "
        "areEqual is true and expr != k when false. "
        "In guard.ensuresEq(expr, k, block, areEqual), expr must be an expression "
        "evaluated inside guard (e.g., linked from a value via "
        "DataFlow::localExprFlow(value, expr)), not a separate AST expression inside block. "
        "directDereferencedByOperation(op, ptr) relates a direct operation to its pointer. "
        "bbDominates(BasicBlock dom, BasicBlock node) states basic-block dominance. "
        "NullValue comes from Nullness; cpp also exports NULL and Literal.getValue() "
        "(getValue() = \"0\"). "
        "Function.getType() directly returns the function return type (no FunctionType "
        "class; not getReturnType()); a pointer return type check is "
        "f.getType().getUnspecifiedType() instanceof PointerType. "
        "Function.getDefinition() returns a FunctionDeclarationEntry, not a Function; "
        "relate returns via r.getEnclosingFunction() = f. "
        "Variable includes Field and GlobalVariable; local values use LocalScopeVariable. "
        "Core classes include FunctionCall, PointerDereferenceExpr, PointerFieldAccess, "
        "ArrayExpr, LocalScopeVariable, VariableAccess, Parameter, PointerType, AssignExpr, "
        "ReturnStmt, BasicBlock, and ControlFlowNode. "
        "VariableAccess.getTarget() (not getVariable()); AssignExpr is an Expr, wrapped "
        "in a BlockStmt by ExprStmt with es.getExpr() = a; use AssignExpr.getLValue() "
        "and getRValue() (not getLhs()/getRhs()). "
        "Initializer.getDeclaration() and getExpr() (not getVariable()); "
        "NotExpr.getOperand() (not LogicalNotExpr); EQExpr/NEExpr use "
        "getLeftOperand()/getRightOperand() (not EqualsExpr); "
        "AddressOfExpr.getOperand(), PointerDereferenceExpr.getOperand(), "
        "PointerFieldAccess.getQualifier(), ArrayExpr.getArrayBase(); "
        "IfStmt.getCondition()/getThen()/getElse(), BlockStmt "
        "getAStmt()/getStmt(int)/getLastStmt(), ReturnStmt.getExpr(), "
        "Expr.getUnconverted(), ControlFlowNode.getBasicBlock(). "
        "A .qll library file must contain only imports and predicate definitions, "
        "never top-level from/where/select clauses. Except exported site, alert, gap, "
        "declare every helper as private predicate to avoid import cpp name conflicts. "
        "Avoid getASuccessor+(, getAPredecessor+(, bindingset[ with pragma[noinline], "
        "and free variables introduced by not. Never write recursive predicates "
        "over unbounded Expr (such as e.getAChild() recursion without anchoring e "
        "to target sinks, array offsets, or call arguments), as unbounded Expr "
        "recursion causes memory and runtime blowup on large databases. "
        "Return complete QLL text."
    )
    card+=(" QL reserved words from, where, select, in, as, result, none, any, "
           "min, max, sum, avg, count, rank must not be predicate parameters or "
           "local variable names; use src/dst or b1/b2. "
           "An int parameter of a helper predicate cannot be bound by inequalities "
           "(<, <=, >, >=) alone; prefer passing a finite AST entity such as the "
           "container Expr and deriving the int inside the predicate, or if "
           "bindingset[param] is used, omit pragma[noinline] everywhere in the "
           "same .qll file. SizeofOperator and AlignofOperator have no "
           "getOperand(); use SizeofExprOperator.getExprOperand() or "
           "AlignofExprOperator.getExprOperand() for expression operands. "
           "Element has no getParent(); check unevaluated operands via "
           "anc.getAChild*() = e where anc instanceof SizeofOperator or "
           "anc instanceof AlignofOperator. Declaration has no getVariable(); "
           "unify Variable v = init.getDeclaration() directly. "
           "Expr directly extends ControlFlowNode; Expr.getAControlFlowNode() does not exist. Use e.getBasicBlock() and bb.getNode(int pos) = e.getUnconverted() with pos1 < pos2 for order within a basic block. "
           "Location provides getStartLine()/getStartColumn()/getEndLine()/getEndColumn(); getStartOffset() is unavailable.")
    if family=="uaf_df":
        card+=(" CodeQL 2.27.2 semmle.code.cpp.controlflow.BasicBlocks: "
               "BasicBlock.getNode(int pos), getASuccessor(), getATrueSuccessor(), "
               "getAFalseSuccessor(); SizeofOperator and AlignofOperator have "
               "unevaluated operands.")
    if family=="oob":
        card+=(" CodeQL 2.27.2 C/C++ API: ArrayType.getArraySize() gives element "
               "count and ArrayType.getByteSize() gives byte capacity; "
               "ArrayExpr.getArrayBase() and ArrayExpr.getArrayOffset() (not getIndex()); "
               "IntegralType.isSigned() and IntegralType.isUnsigned(); "
               "GuardCondition.ensuresLt(Expr e, int k, BasicBlock block, boolean isLessThan) "
               "means e < k when true and e >= k when false; "
               "ForStmt.getInitialization(), getCondition(), getUpdate(), getStmt(); "
               "BasicBlock.getNode(int pos), getASuccessor(), getATrueSuccessor(), "
               "getAFalseSuccessor(); SizeofOperator and AlignofOperator have "
               "unevaluated operands. BitwiseAndExpr and RemExpr expose "
               "getLeftOperand()/getRightOperand(); IntegralType.getSize() gives "
               "byte width (for example, 1 for 8-bit types); "
               "Expr.getValue().toInt() evaluates compile-time constant expressions "
               "including literals, enum constants, sizeof expressions, and "
               "constant arithmetic, not only Literal.")
    if family=="alloc_ovf":
        card+=(" CodeQL int is signed 32-bit; Expr.getValue().toInt() and "
               "GuardCondition.ensuresLt cannot represent 64-bit SIZE_MAX "
               "(18446744073709551615). Calling toInt() on SIZE_MAX / K or "
               "SIZE_MAX - K returns none(); use Expr.getValue().toFloat() for "
               "large constants. Match DivExpr, SubExpr, RelationalOperation "
               "and GuardCondition.controls(BasicBlock bb, boolean branch) "
               "directly for division/subtraction overflow guards. Available "
               "arithmetic classes are MulExpr, AddExpr, DivExpr and SubExpr, "
               "with getLeftOperand()/getRightOperand(); also use SizeofOperator, "
               "IntegralType.isUnsigned()/isSigned()/getSize(), "
               "Expr.getUnconverted(), and DataFlow::localExprFlow(Expr source, "
               "Expr sink). FunctionCall targets include malloc, realloc, "
               "calloc, reallocarray, __builtin_mul_overflow and "
               "__builtin_add_overflow; builtin argument 2 is an AddressOfExpr "
               "obtained through getArgument(2). For custom allocators require "
               "customAllocCall(call, sizeIndex) and not customSafeAllocCall(call).")
    if family=="dbz":
        card+=(" CodeQL 2.27.2 DBZ API: DivExpr and RemExpr use "
               "getRightOperand() for the divisor; AssignDivExpr and "
               "AssignRemExpr are Assignment and use getRValue(), not "
               "getRightOperand(). Require sink.getType().getUnderlyingType() "
               "instanceof IntegralType and an IntegralType divisor. "
               "ConditionalExpr has getCondition(), getThen(), getElse(); "
               "LogicalAndExpr, LogicalOrExpr, BitwiseOrExpr, LShiftExpr, "
               "ForStmt.getInitialization()/getCondition()/getUpdate()/getStmt(), "
               "SizeofOperator and AlignofOperator are available. "
               "GuardCondition.ensuresEq(e, 0, block, false), "
               "ensuresLt(e, 0, block, true), and ensuresLt(e, 1, block, false) "
               "can express nonzero guards. Use DataFlow::localExprFlow(Expr "
               "source, Expr sink). For a compile-time nonzero constant use "
               "e.isConstant() and e.getValue() != \"\" and "
               "e.getValue() != \"0\" and e.getValue() != \"-0\"; "
               "avoid .toInt() on 64-bit constants. This family has no "
               "contract predicates: generic_dbz_contract.qll contains only "
               "import cpp.")
    if family=="fmtstr":
        card+=(" CodeQL 2.27.2 format API: printf/vprintf format index 0; "
               "fprintf/vfprintf/sprintf/vsprintf index 1; snprintf/vsnprintf "
               "index 2. customFormatCall(FunctionCall call, int fmtIndex) "
               "provides a custom sink; customFormatWrapperParam(Parameter p) "
               "marks a trusted wrapper parameter; customSafeFormatTransform("
               "FunctionCall call, int srcArgIndex) marks a safe transform "
               "when its source argument is safe. Use StringLiteral, CharLiteral "
               "(percent getValue() = \"37\"), ConditionalExpr.getCondition()/"
               "getThen()/getElse(), Parameter, VariableAccess, "
               "FunctionCall.getArgument(int i), DataFlow::localExprFlow(Expr "
               "source, Expr sink), and GuardCondition.controls(BasicBlock bb, "
               "boolean branch).")
    if family=="uninit_ptr":
        card+=(" CodeQL 2.27.2 uninitialized pointer API: qualifying "
               "LocalVariable v has not v.hasInitializer(), not v.isStatic(), "
               "not v.isThreadLocal(), not v.hasSpecifier(\"extern\"), "
               "and v.getFunction(). Never use "
               "LocalScopeVariable here: Parameter inherits from it and "
               "has no initializer, so that type admits initialized-by-call "
               "function arguments as false uninitialized locals. Distinguish "
               "PointerType (not FunctionPointerType) from Struct (not Union). "
               "Pointer dereference sinks are PointerDereferenceExpr, "
               "PointerFieldAccess, and ArrayExpr with a pointer base; "
               "ValueFieldAccess (.) is a struct-value member access, not a "
               "pointer dereference sink. Use AssignExpr.getLValue() for writes. "
               "Any evaluated AddressOfExpr ao of v or local struct h outside "
               "SizeofOperator/AlignofOperator kills uninitialized state, "
               "including address aliases and casted out-parameters matched "
               "by c.getAnArgument().getUnconverted() = ao, such as "
               "memset((void *)&h, 0, sizeof(h)). For a struct field write, "
               "whole-struct AssignExpr, or address-taken kill, compare the "
               "target LocalVariable h, for example exists(VariableAccess lhv "
               "| lf.getQualifier() = lhv and lhv.getTarget() = h); do not "
               "compare the write qualifier to the particular VariableAccess "
               "AST node at the sink. customFreeCall(FunctionCall call, int "
               "argIndex) and customReallocCall(FunctionCall call, int "
               "ptrIndex) provide release sinks. site(Expr source, Expr sink, "
               "string slot) requires an Expr source such as VariableAccess "
               "or FieldAccess at the sink, never Variable or "
               "VariableDeclarationEntry. Restrict BasicBlock reachability "
               "to functions with a qualifying uninitialized local pointer "
               "or struct.")
    if profile.language=="c++":
        card=(
            "CodeQL 2.27.2 C++17 AST/CFG API. Export site(Expr source, Expr sink, string slot), "
            "alert(Expr source, Expr sink), and gap(Expr source, Expr sink). "
            "Alert and gap are subsets of site; source.getEnclosingFunction() = "
            "sink.getEnclosingFunction(). Declared slots: "+", ".join(profile.declared_slots)+". "
            +profile.slot_descriptions+
            "Declared contract hooks: "+(", ".join(roles) if roles else "none")+". "
            "Write imports on separate lines without semicolons: import cpp, import generic_"
            +stem+"_contract, import semmle.code.cpp.controlflow.Dominance. "
            "A .qll file contains imports and predicate definitions only; declare helpers "
            "other than site, alert, gap as private predicate. "
            "Restrict user functions with f.getFile().getRelativePath() != \"\" and not "
            "f.getFile().getRelativePath().matches(\"/usr/%\"). "
            "Function has no getReturnType(); use Function.getType() for its return type. "
            "There are no FunctionType, ConversionCall, or MemberFunctionCall classes. "
            "Use FunctionCall.getType() for ordinary call results; ConstructorCall.getType() "
            "is void, so use ConstructorCall.getTarget().getDeclaringType() for its Class. "
            "Template Class.getName() includes arguments; unwrap references and qualifiers "
            "with getUnderlyingType().getUnspecifiedType() before casting to Class, then "
            "use hasQualifiedName(\"std\", ...). "
            "PointerDereferenceExpr uses getOperand(), not getExpr(); "
            "OverloadedPointerDereferenceExpr uses getExpr() or getQualifier(), not "
            "getOperand(). Variable.getInitializer().getExpr() yields its initializing "
            "Expr. VariableAccess.getTarget() returns Variable with getType(); Declaration "
            "has no getType(). Location has no getStartOffset(). "
            "BasicBlock and Expr have getEnclosingFunction(), but ControlFlowNode does not. "
            "Compare within a block using BasicBlock.getNode(int pos) and pos1 < pos2. "
            "Across blocks use a private recursive BasicBlock.getASuccessor() predicate "
            "directly anchored by a.getEnclosingFunction() = f and "
            "b.getEnclosingFunction() = f; do not join Expr inside that recursion, use "
            "getASuccessor+(), recursively traverse getAChild(), or define a global "
            "Expr-to-Expr location or dominance predicate. "
            "Use bbDominates(BasicBlock dom, BasicBlock node) for dominance. "
            "Avoid QL keywords as variable names: from, where, select, exists, in, not, "
            "result, this, type, int, string, order, by, count, min, max, sum, rank. "
            "Avoid bindingset[ with pragma[noinline] and free variables introduced by not. "
            "Return complete QLL text."
        )
    role_set=set(roles)
    probes=([profile.probe_spec] if profile.probe_spec is not None else [])+list(profile.extra_probe_specs)
    probe_specs=tuple(probe for probe in probes
                      if probe["overlay_hook"] in role_set
                      and set(probe.get("base_overlay_hooks",{}))<=role_set)
    return {"root":out,"stem":stem,"family":family,"language":profile.language,
            "std":profile.std,"contract_roles":roles,"contract_file":contract,
            "declared_slots":profile.declared_slots,"contract_slots":profile.contract_slots,
            "slot_priorities":profile.slot_priorities,"default_priority":profile.default_priority,
            "primary_contract_hook":profile.primary_contract_hook,
            "probe_spec":profile.probe_spec,"probe_specs":probe_specs,"entries":entries,
            "spec_card":card + (" " + profile.codeql_card_addon if profile.codeql_card_addon else ""),
            "synth_guidance":profile.synth_guidance}
