import cpp
import generic_fmtstr_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

private predicate constantFmt(Expr e) {
  e instanceof StringLiteral or e instanceof CharLiteral
}

private predicate nonConstantFmt(Expr e) { not constantFmt(e) }

private predicate stdFmt(FunctionCall call, int idx, string slot) {
  exists(string name | name = call.getTarget().getName() |
    (name = "printf" or name = "vprintf") and idx = 0 and slot = "std_fmt_printf"
    or
    (name = "fprintf" or name = "vfprintf") and idx = 1 and slot = "std_fmt_printf"
    or
    (name = "sprintf" or name = "vsprintf") and idx = 1 and slot = "std_fmt_buffer"
    or
    (name = "snprintf" or name = "vsnprintf") and idx = 2 and slot = "std_fmt_buffer"
  )
}

private predicate wrapperFmtCall(FunctionCall call, int idx, string slot) {
  exists(Parameter p |
    customFormatWrapperParam(p) and
    call.getTarget().getParameter(idx) = p and
    nonConstantFmt(call.getArgument(idx))
  ) and
  slot = "contract_fmt_call"
}

private predicate isSink(FunctionCall call, int idx, string slot) {
  stdFmt(call, idx, slot) and nonConstantFmt(call.getArgument(idx))
  or
  customFormatCall(call, idx) and slot = "contract_fmt_call" and nonConstantFmt(call.getArgument(idx))
  or
  wrapperFmtCall(call, idx, slot)
}

private predicate formatVar(Expr e, Variable v) {
  e.(VariableAccess).getTarget() = v
  or
  exists(ArrayExpr ae | ae = e and ae.getArrayBase().(VariableAccess).getTarget() = v)
}

private predicate copyInto(Expr src, Variable v) {
  exists(FunctionCall c, string name |
    name = c.getTarget().getName() and
    (name = "strcpy" or name = "strncpy" or name = "memcpy" or name = "memmove") and
    src = c.getArgument(1) and
    formatVar(c.getArgument(0), v)
  )
}

private predicate sameLocalValue(Expr a, Expr b) {
  DataFlow::localExprFlow(a, b)
  or DataFlow::localExprFlow(b, a)
  or exists(Parameter p | a.(VariableAccess).getTarget() = p and b.(VariableAccess).getTarget() = p)
  or exists(GlobalVariable g | a.(VariableAccess).getTarget() = g and b.(VariableAccess).getTarget() = g)
}

private predicate percentCheck(FunctionCall chr, Expr arg) {
  exists(string name | name = chr.getTarget().getName() |
    (name = "strchr" or name = "strrchr")
  ) and
  arg = chr.getArgument(0) and
  exists(CharLiteral lit | lit = chr.getArgument(1) and lit.getValue() = "37")
}

private predicate guardNoPercent(Expr source, FunctionCall sink) {
  exists(GuardCondition g, FunctionCall chr, Expr arg |
    percentCheck(chr, arg) and
    g.controls(sink.getBasicBlock(), _) and
    g.ensuresEq(chr, 0, sink.getBasicBlock(), true) and
    sameLocalValue(arg, source)
  )
}

private predicate literalRebindSafe(Expr source, FunctionCall sink) {
  exists(int idx, Variable v, VariableAccess fmt, GuardCondition g, FunctionCall chr, Expr arg,
         AssignExpr a, Initializer init |
    fmt = sink.getArgument(idx) and
    fmt.getTarget() = v and
    percentCheck(chr, arg) and
    (sameLocalValue(arg, source) or formatVar(source, v)) and
    g.controls(a.getBasicBlock(), true) and
    g.ensuresEq(chr, 0, a.getBasicBlock(), false) and
    a.getLValue().(VariableAccess).getTarget() = v and
    constantFmt(a.getRValue()) and
    init.getDeclaration() = v and
    (sameLocalValue(init.getExpr(), source) or formatVar(source, v))
  )
}

private predicate literalDef(Variable v) {
  exists(AssignExpr a |
    a.getLValue().(VariableAccess).getTarget() = v and constantFmt(a.getRValue())
  )
  or
  exists(Initializer init | init.getDeclaration() = v and constantFmt(init.getExpr()))
}

private predicate nonLiteralDef(Variable v) {
  exists(AssignExpr a |
    a.getLValue().(VariableAccess).getTarget() = v and not constantFmt(a.getRValue())
  )
  or
  exists(Initializer init | init.getDeclaration() = v and not constantFmt(init.getExpr()))
}

private predicate literalOnly(Variable v) {
  literalDef(v) and not nonLiteralDef(v)
}

private predicate literalFormat(FunctionCall sink) {
  exists(int idx, Variable v |
    formatVar(sink.getArgument(idx), v) and literalOnly(v)
  )
}

private predicate safeTransformAtSink(Expr source, FunctionCall sink) {
  exists(FunctionCall t, int i, int idx, Expr srcArg, Expr fmtArg |
    customSafeFormatTransform(t, i) and
    srcArg = t.getArgument(i) and
    DataFlow::localExprFlow(t, fmtArg) and
    isSink(sink, idx, _) and
    fmtArg = sink.getArgument(idx) and
    sameLocalValue(source, srcArg) and
    (constantFmt(srcArg) or guardNoPercent(srcArg, sink) or literalRebindSafe(srcArg, sink))
  )
}

private predicate safeAtSink(Expr source, FunctionCall sink) {
  guardNoPercent(source, sink)
  or literalRebindSafe(source, sink)
  or safeTransformAtSink(source, sink)
  or literalFormat(sink)
}

private predicate attackerOrigin(Expr o) {
  exists(VariableAccess va | va = o |
    va.getTarget() instanceof Parameter or va.getTarget() instanceof GlobalVariable
  )
  or o instanceof FunctionCall
}

private predicate attackerControlled(Expr src) {
  exists(Expr o | (o = src or DataFlow::localExprFlow(o, src)) and attackerOrigin(o))
}

predicate site(Expr source, Expr sink, string slot) {
  exists(FunctionCall call, int idx, Expr fmt |
    isSink(call, idx, slot) and
    fmt = call.getArgument(idx) and
    sink = call and
    (
      source = fmt or DataFlow::localExprFlow(source, fmt)
      or exists(Variable v | formatVar(fmt, v) and copyInto(source, v))
    ) and
    source.getEnclosingFunction() = call.getEnclosingFunction()
  )
}

predicate alert(Expr source, Expr sink) {
  exists(FunctionCall call |
    site(source, call, _) and
    sink = call and
    attackerControlled(source) and
    not safeAtSink(source, call)
  )
}

predicate gap(Expr source, Expr sink) {
  exists(FunctionCall call |
    site(source, call, _) and
    sink = call and
    not attackerControlled(source) and
    not exists(Expr s | site(s, call, _) and (alert(s, call) or safeAtSink(s, call)))
  )
}
