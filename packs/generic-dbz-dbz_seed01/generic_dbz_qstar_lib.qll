import cpp
import generic_dbz_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

private predicate zeroConst(Expr e) {
  e.isConstant() and (e.getValue() = "0" or e.getValue() = "-0")
}

private predicate nonzeroConstant(Expr e) {
  e.isConstant() and e.getValue() != "" and e.getValue() != "0" and e.getValue() != "-0"
}

private predicate unevaluated(Expr e) {
  exists(Expr anc |
    anc.getAChild*() = e and
    (anc instanceof SizeofOperator or anc instanceof AlignofOperator)
  )
}

private predicate divRemOperand(Expr sink, Expr source, string slot) {
  (sink instanceof DivExpr and source = sink.(DivExpr).getRightOperand() and slot = "std_div_zero") or
  (sink instanceof RemExpr and source = sink.(RemExpr).getRightOperand() and slot = "std_rem_zero") or
  (sink instanceof AssignDivExpr and source = sink.(AssignDivExpr).getRValue() and slot = "std_div_zero") or
  (sink instanceof AssignRemExpr and source = sink.(AssignRemExpr).getRValue() and slot = "std_rem_zero")
}

private predicate integralDivRem(Expr sink, Expr source) {
  sink.getType().getUnderlyingType() instanceof IntegralType and
  source.getType().getUnderlyingType() instanceof IntegralType
}

predicate site(Expr source, Expr sink, string slot) {
  divRemOperand(sink, source, slot) and
  integralDivRem(sink, source) and
  source.getEnclosingFunction() = sink.getEnclosingFunction() and
  not unevaluated(sink) and
  not unevaluated(source)
}

private predicate provablyNonZero(Expr e) {
  nonzeroConstant(e) or
  exists(BitwiseOrExpr bo, Expr c |
    bo = e and nonzeroConstant(c) and
    (bo.getLeftOperand() = c or bo.getRightOperand() = c)
  ) or
  exists(LShiftExpr ls, Expr c |
    ls = e and nonzeroConstant(c) and ls.getLeftOperand() = c
  ) or
  exists(AddExpr ad, Expr c |
    ad = e and nonzeroConstant(c) and
    (ad.getLeftOperand() = c or ad.getRightOperand() = c) and
    e.getType().getUnderlyingType().(IntegralType).isUnsigned()
  )
}

private predicate neZeroTest(Expr test, Expr source) {
  exists(NEExpr ne, Expr checked |
    ne = test and DataFlow::localExprFlow(checked, source) |
    (ne.getLeftOperand() = checked and zeroConst(ne.getRightOperand())) or
    (ne.getRightOperand() = checked and zeroConst(ne.getLeftOperand()))
  )
}

private predicate eqZeroTest(Expr test, Expr source) {
  exists(EQExpr eq, Expr checked |
    eq = test and DataFlow::localExprFlow(checked, source) |
    (eq.getLeftOperand() = checked and zeroConst(eq.getRightOperand())) or
    (eq.getRightOperand() = checked and zeroConst(eq.getLeftOperand()))
  )
}

private predicate shortCircuitGuarded(Expr source, Expr sink) {
  exists(LogicalAndExpr la |
    la.getRightOperand().getAChild*() = sink and
    neZeroTest(la.getLeftOperand(), source)
  ) or
  exists(LogicalOrExpr lo |
    lo.getRightOperand().getAChild*() = sink and
    eqZeroTest(lo.getLeftOperand(), source)
  )
}

private predicate clampGuarded(Expr source, Expr sink) {
  exists(IfStmt ifs, Variable v, AssignExpr a, VariableAccess sv, VariableAccess lv, EQExpr eq |
    sv = source and sv.getTarget() = v and
    eq = ifs.getCondition() and
    (
      (eq.getLeftOperand().(VariableAccess).getTarget() = v and zeroConst(eq.getRightOperand())) or
      (eq.getRightOperand().(VariableAccess).getTarget() = v and zeroConst(eq.getLeftOperand()))
    ) and
    lv = a.getLValue() and lv.getTarget() = v and
    nonzeroConstant(a.getRValue()) and
    exists(Stmt s | s = ifs.getThen() and s.getAChild*() = a) and
    bbDominates(ifs.getCondition().getBasicBlock(), sink.getBasicBlock()) and
    (bbDominates(a.getBasicBlock(), sink.getBasicBlock()) or
     not bbDominates(ifs.getThen().getBasicBlock(), sink.getBasicBlock()))
  )
}

private predicate guardedNonZero(Expr source, Expr sink) {
  clampGuarded(source, sink) or
  shortCircuitGuarded(source, sink) or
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
  not provablyNonZero(source) and
  not guardedNonZero(source, sink)
}

predicate gap(Expr source, Expr sink) {
  exists(string slot | site(source, sink, slot)) and
  guardedNonZero(source, sink)
}
