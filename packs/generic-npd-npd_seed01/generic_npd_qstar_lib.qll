import cpp
import generic_npd_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness
import semmle.code.cpp.models.interfaces.Allocation

private predicate nullLiteral(Expr e) {
  e instanceof NullValue
  or exists(Literal l | l = e.getUnconverted() and l.getValue() = "0")
}

private predicate derefSink(Expr sink, Expr ptr) {
  exists(PointerDereferenceExpr d | d = sink and ptr = d.getOperand())
  or
  exists(PointerFieldAccess p | p = sink and ptr = p.getQualifier())
  or
  exists(ArrayExpr a | a = sink and ptr = a.getArrayBase())
}

private predicate standardNonnullArg(FunctionCall c, int i) {
  exists(string n | n = c.getTarget().getName() |
    (n = "memcpy" and (i = 0 or i = 1)) or
    (n = "memmove" and (i = 0 or i = 1)) or
    (n = "memset" and i = 0) or
    (n = "strlen" and i = 0) or
    (n = "strcmp" and (i = 0 or i = 1)) or
    (n = "strncmp" and (i = 0 or i = 1)) or
    (n = "strcpy" and (i = 0 or i = 1)) or
    (n = "strncpy" and (i = 0 or i = 1)) or
    (n = "strcat" and (i = 0 or i = 1)) or
    (n = "strncat" and (i = 0 or i = 1)) or
    (n = "strchr" and i = 0) or
    (n = "strrchr" and i = 0) or
    (n = "strstr" and (i = 0 or i = 1))
  )
}

private predicate sinkPointer(Expr sink, Expr ptr) {
  derefSink(sink, ptr)
  or
  exists(FunctionCall c, int i |
    c = sink and
    customNonnullArgument(c, i) and
    ptr = c.getArgument(i)
  )
  or
  exists(FunctionCall c, int i |
    c = sink and
    standardNonnullArg(c, i) and
    ptr = c.getArgument(i)
  )
}

private predicate defensiveGetter(Function f) {
  exists(ReturnStmt r, Parameter p |
    r.getEnclosingFunction() = f and
    r.getExpr().(VariableAccess).getTarget() = p and
    p.getFunction() = f
  )
}

private predicate functionNullableReturn(Function f) {
  exists(FunctionDeclarationEntry def | def = f.getDefinition()) and
  exists(ReturnStmt r |
    r.getEnclosingFunction() = f and
    nullLiteral(r.getExpr())
  ) and
  not defensiveGetter(f)
}

private predicate sourceExpr(Expr e, string slot) {
  exists(FunctionCall c |
    c = e and customNullableReturn(c) and slot = "contract_nullable_return"
  )
  or
  exists(Expr v |
    customNullableOutputValue(v, slot) and v = e
  )
  or
  exists(FunctionCall c |
    c = e and c.getTarget() instanceof AllocationFunction and slot = "std_nullable_return"
  )
  or
  exists(FunctionCall c |
    c = e and functionNullableReturn(c.getTarget()) and slot = "local_nullable_return"
  )
}

predicate site(Expr source, Expr sink, string slot) {
  exists(Expr ptr |
    sinkPointer(sink, ptr) and
    DataFlow::localExprFlow(source, ptr) and
    source.getEnclosingFunction() = sink.getEnclosingFunction() and
    sourceExpr(source, slot)
  )
}

private predicate guardNonNull(Expr source, Expr sink) {
  exists(GuardCondition g, Expr e, BasicBlock b |
    DataFlow::localExprFlow(source, e) and
    g.ensuresEq(e, 0, b, false) and
    bbDominates(b, sink.getBasicBlock())
  )
}

private predicate guardSomewhere(Expr source) {
  exists(GuardCondition g, Expr e |
    DataFlow::localExprFlow(source, e) and
    (g.ensuresEq(e, 0, _, false) or g.ensuresEq(e, 0, _, true))
  )
}

private predicate definitelyNonNull(Expr e) {
  e instanceof AddressOfExpr
  or e.getUnconverted() instanceof AddressOfExpr
}

private predicate nullGuardOn(Expr source, Variable v, BasicBlock bNull) {
  exists(GuardCondition g, Expr e |
    DataFlow::localExprFlow(source, e) and
    e.(VariableAccess).getTarget() = v and
    g.ensuresEq(e, 0, bNull, true)
  )
}

private predicate safeRebind(Expr source, Expr sink) {
  exists(Variable v, BasicBlock bNull, AssignExpr a, Expr ptr |
    sinkPointer(sink, ptr) and
    DataFlow::localExprFlow(source, ptr) and
    nullGuardOn(source, v, bNull) and
    a.getLValue().(VariableAccess).getTarget() = v and
    definitelyNonNull(a.getRValue()) and
    bbDominates(bNull, a.getBasicBlock()) and
    DataFlow::localExprFlow(a.getRValue(), ptr)
  )
}

predicate alert(Expr source, Expr sink) {
  site(source, sink, _) and
  not guardNonNull(source, sink) and
  not safeRebind(source, sink)
}

predicate gap(Expr source, Expr sink) {
  site(source, sink, _) and
  guardSomewhere(source) and
  not guardNonNull(source, sink) and
  not safeRebind(source, sink)
}
