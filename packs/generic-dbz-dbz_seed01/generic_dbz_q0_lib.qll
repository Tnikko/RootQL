import cpp
import generic_dbz_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

private predicate divRemOperand(Expr sink, Expr source, string slot) {
  (
    sink instanceof DivExpr and
    source = sink.(DivExpr).getRightOperand() and
    slot = "std_div_zero"
  ) or (
    sink instanceof RemExpr and
    source = sink.(RemExpr).getRightOperand() and
    slot = "std_rem_zero"
  ) or (
    sink instanceof AssignDivExpr and
    source = sink.(AssignDivExpr).getRValue() and
    slot = "std_div_zero"
  ) or (
    sink instanceof AssignRemExpr and
    source = sink.(AssignRemExpr).getRValue() and
    slot = "std_rem_zero"
  )
}

private predicate integralDivRem(Expr sink, Expr source) {
  sink.getType().getUnderlyingType() instanceof IntegralType and
  source.getType().getUnderlyingType() instanceof IntegralType
}

predicate site(Expr source, Expr sink, string slot) {
  divRemOperand(sink, source, slot) and
  integralDivRem(sink, source) and
  source.getEnclosingFunction() = sink.getEnclosingFunction()
}

private predicate nonzeroConstant(Expr e) {
  e.isConstant() and
  e.getValue() != "" and
  e.getValue() != "0" and
  e.getValue() != "-0"
}

private predicate guardedNonZero(Expr source, Expr sink) {
  exists(BasicBlock block | block = sink.getBasicBlock() |
    exists(Expr checked |
      DataFlow::localExprFlow(checked, source) |
      exists(GuardCondition gc | gc.ensuresEq(checked, 0, block, false)) or
      exists(GuardCondition gc | gc.ensuresLt(checked, 0, block, true)) or
      exists(GuardCondition gc | gc.ensuresLt(checked, 1, block, false)) or
      exists(GuardCondition gc, int k |
        gc.ensuresEq(checked, k, block, true) and k != 0
      )
    )
  )
}

predicate alert(Expr source, Expr sink) {
  exists(string slot | site(source, sink, slot)) and
  not nonzeroConstant(source) and
  not guardedNonZero(source, sink)
}

predicate gap(Expr source, Expr sink) {
  exists(string slot | site(source, sink, slot)) and
  guardedNonZero(source, sink)
}
