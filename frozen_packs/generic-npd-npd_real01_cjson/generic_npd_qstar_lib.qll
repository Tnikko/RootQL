import cpp
import generic_npd_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

private predicate isNullExpr(Expr e) {
  e instanceof NullValue
  or
  exists(Literal l | l = e and l.getValue() = "0")
}

private predicate derefOf(Expr ptr, Expr sink) {
  sink.(PointerDereferenceExpr).getOperand() = ptr
  or sink.(PointerFieldAccess).getQualifier() = ptr
  or sink.(ArrayExpr).getArrayBase() = ptr
}

private predicate parameterNullableSource(Expr source, string slot) {
  exists(Parameter p, VariableAccess va |
    source = va and
    va.getTarget() = p and
    p.getType().getUnspecifiedType() instanceof PointerType and
    exists(FunctionCall call |
      call.getTarget() = p.getFunction() and
      isNullExpr(call.getArgument(p.getIndex()))
    )
  ) and
  slot = "local_nullable_return"
}

private predicate contractSource(Expr source, string slot) {
  exists(FunctionCall call |
    call = source and customNullableReturn(call) and
    slot = "contract_nullable_return"
  )
  or
  exists(Expr value |
    value = source and customNullableOutputValue(value, _) and
    slot = "contract_nullable_output"
  )
}

private predicate localReturnSource(Expr source, string slot) {
  exists(FunctionCall call, Function f |
    source = call and
    f = call.getTarget() and
    slot = "local_nullable_return" and
    exists(f.getDefinition()) and
    f.getType().getUnspecifiedType() instanceof PointerType and
    exists(ReturnStmt r |
      r.getEnclosingFunction() = f and
      exists(Expr re | re = r.getExpr().getUnconverted() and isNullExpr(re))
    ) and
    not exists(ReturnStmt r2 |
      r2.getEnclosingFunction() = f and
      exists(VariableAccess pv |
        pv = r2.getExpr().getUnconverted() and
        pv.getTarget() instanceof Parameter
      )
    )
  )
}

private predicate localNullSource(Expr source, string slot) {
  exists(AssignExpr a, VariableAccess lhs |
    source = a.getRValue() and
    isNullExpr(source) and
    lhs = a.getLValue().getUnconverted() and
    lhs.getTarget() instanceof LocalScopeVariable and
    lhs.getTarget().getType().getUnspecifiedType() instanceof PointerType
  ) and
  slot = "local_nullable_return"
}

private predicate sourceSlot(Expr source, string slot) {
  contractSource(source, slot)
  or localReturnSource(source, slot)
  or localNullSource(source, slot)
  or parameterNullableSource(source, slot)
}

private predicate nonnullArgument(FunctionCall call, int idx) {
  customNonnullArgument(call, idx)
  or
  exists(Parameter p |
    p = call.getTarget().getParameter(idx) and
    p.getType().getUnspecifiedType() instanceof PointerType and
    (
      p.getAnAttribute().getName().matches("%nonnull%")
      or
      call.getTarget().getAnAttribute().getName().matches("%nonnull%")
    )
  )
}

private predicate nullTestCondition(Expr cond, VariableAccess va) {
  exists(NotExpr ne | ne = cond and ne.getOperand().getUnconverted() = va)
  or
  exists(EQExpr eq |
    eq = cond and
    (
      (eq.getLeftOperand().getUnconverted() = va and isNullExpr(eq.getRightOperand()))
      or
      (eq.getRightOperand().getUnconverted() = va and isNullExpr(eq.getLeftOperand()))
    )
  )
}

private predicate thenAssignsNonNull(IfStmt ifs, VariableAccess ptrVa) {
  exists(ExprStmt es, AssignExpr a, VariableAccess lhs |
    (
      ifs.getThen() = es
      or
      exists(BlockStmt b | b = ifs.getThen() and b.getAStmt() = es)
    ) and
    es.getExpr() = a and
    lhs = a.getLValue().getUnconverted() and
    lhs.getTarget() = ptrVa.getTarget() and
    a.getRValue().getUnconverted() instanceof AddressOfExpr
  )
}

private predicate reboundAtSink(Expr source, Expr sink) {
  exists(VariableAccess ptrVa, IfStmt ifs, VariableAccess condVa |
    derefOf(ptrVa, sink) and
    (source = ptrVa or DataFlow::localExprFlow(source, ptrVa)) and
    ptrVa.getTarget() instanceof LocalScopeVariable and
    condVa.getTarget() = ptrVa.getTarget() and
    nullTestCondition(ifs.getCondition(), condVa) and
    thenAssignsNonNull(ifs, ptrVa) and
    bbDominates(ifs.getBasicBlock(), sink.getBasicBlock())
  )
}

private predicate guardedNonNull(Expr source, Expr sink) {
  exists(GuardCondition guard, Expr e |
    DataFlow::localExprFlow(source, e) and
    guard.ensuresEq(e, 0, sink.getBasicBlock(), false)
  )
  or
  reboundAtSink(source, sink)
}

predicate site(Expr source, Expr sink, string slot) {
  source.getEnclosingFunction() = sink.getEnclosingFunction() and
  sourceSlot(source, slot) and
  (
    exists(Expr ptr |
      derefOf(ptr, sink) and
      (source = ptr or DataFlow::localExprFlow(source, ptr))
    )
    or
    exists(FunctionCall call, int idx |
      nonnullArgument(call, idx) and
      sink = call and
      DataFlow::localExprFlow(source, call.getArgument(idx))
    )
  )
}

predicate alert(Expr source, Expr sink) {
  site(source, sink, _) and
  not guardedNonNull(source, sink)
}

predicate gap(Expr source, Expr sink) {
  site(source, sink, _) and
  guardedNonNull(source, sink)
}
