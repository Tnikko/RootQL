import cpp
import generic_npd_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

private predicate derefOf(Expr ptr, Expr sink) {
  sink.(PointerDereferenceExpr).getOperand() = ptr
  or sink.(PointerFieldAccess).getQualifier() = ptr
  or sink.(ArrayExpr).getArrayBase() = ptr
}

private predicate nullableCallSource(FunctionCall call, string slot) {
  call.getTarget().getType().getUnspecifiedType() instanceof PointerType and
  (
    exists(call.getTarget().getDefinition()) and slot = "local_nullable_return"
    or
    not exists(call.getTarget().getDefinition()) and slot = "std_nullable_return"
  )
}

private predicate contractSource(Expr source, string slot) {
  exists(FunctionCall call |
    call = source and
    customNullableReturn(call) and
    slot = "contract_nullable_return"
  )
  or
  exists(Expr value |
    value = source and
    customNullableOutputValue(value, _) and
    slot = "contract_nullable_output"
  )
}

private predicate guardedNonNull(Expr source, Expr sink) {
  exists(GuardCondition guard, Expr e |
    DataFlow::localExprFlow(source, e) and
    guard.ensuresEq(e, 0, sink.getBasicBlock(), false)
  )
}

predicate site(Expr source, Expr sink, string slot) {
  exists(Expr ptr |
    derefOf(ptr, sink) and
    DataFlow::localExprFlow(source, ptr) and
    source.getEnclosingFunction() = sink.getEnclosingFunction() and
    (
      exists(FunctionCall call |
        call = source and
        nullableCallSource(call, slot)
      )
      or
      contractSource(source, slot)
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
