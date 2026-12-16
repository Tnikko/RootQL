/**
 * DBZ detection for integer division/remainder by zero.
 */

import cpp
import generic_dbz_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

private predicate divRemSink(Expr sink, Expr source, string slot) {
  exists(DivExpr d | d = sink | source = d.getRightOperand() and slot = "std_div_zero")
  or
  exists(RemExpr r | r = sink | source = r.getRightOperand() and slot = "std_rem_zero")
  or
  exists(AssignDivExpr d | d = sink | source = d.getRValue() and slot = "std_div_zero")
  or
  exists(AssignRemExpr r | r = sink | source = r.getRValue() and slot = "std_rem_zero")
}

private predicate sameValue(Expr a, Expr b) {
  DataFlow::localExprFlow(a, b)
  or
  DataFlow::localExprFlow(b, a)
}

private predicate nonzeroConstant(Expr e) {
  e.isConstant() and
  exists(string v | v = e.getValue() |
    v != "" and v != "0" and v != "-0" and v != "0x0"
  )
}

private predicate noReassignBetween(Variable v, Expr gx, Expr source) {
  not exists(AssignExpr a, BasicBlock ab |
    a.getLValue().(VariableAccess).getTarget() = v and
    ab = a.getBasicBlock() and
    ab != gx.getBasicBlock() and
    bbDominates(gx.getBasicBlock(), ab) and
    bbDominates(ab, source.getBasicBlock())
  )
}

private predicate guardEnsuresNonZero(Expr gx, Expr sink) {
  exists(BasicBlock bb, GuardCondition g |
    bb = sink.getBasicBlock() and
    (
      g.ensuresEq(gx, 0, bb, false)
      or
      g.ensuresLt(gx, 0, bb, true)
      or
      g.ensuresLt(gx, 1, bb, false)
    )
  )
}

private predicate guardedNonZero(Expr source, Expr sink) {
  exists(Expr gx, Variable v |
    source instanceof VariableAccess and
    source.(VariableAccess).getTarget() = v and
    gx instanceof VariableAccess and
    gx.(VariableAccess).getTarget() = v and
    noReassignBetween(v, gx, source) and
    guardEnsuresNonZero(gx, sink)
  )
  or
  exists(Expr gx |
    not source instanceof VariableAccess and
    sameValue(source, gx) and
    guardEnsuresNonZero(gx, sink)
  )
}

private predicate clampNonZero(Expr source, Expr sink) {
  site(source, sink, _) and
  exists(Variable v, IfStmt ifs, Expr gx, AssignExpr a |
    source instanceof VariableAccess and
    source.(VariableAccess).getTarget() = v and
    gx instanceof VariableAccess and
    gx.(VariableAccess).getTarget() = v and
    bbDominates(ifs.getBasicBlock(), sink.getBasicBlock()) and
    not bbDominates(ifs.getThen().getBasicBlock(), sink.getBasicBlock()) and
    exists(GuardCondition g |
      g.ensuresEq(gx, 0, ifs.getThen().getBasicBlock(), true)
    ) and
    nonzeroConstant(a.getRValue()) and
    a.getLValue().(VariableAccess).getTarget() = v and
    (
      ifs.getThen().(ExprStmt).getExpr() = a
      or
      exists(BlockStmt b |
        b = ifs.getThen() and
        b.getLastStmt().(ExprStmt).getExpr() = a
      )
    ) and
    not exists(AssignExpr later |
      later != a and
      later.getLValue().(VariableAccess).getTarget() = v and
      bbDominates(ifs.getBasicBlock(), later.getBasicBlock()) and
      bbDominates(later.getBasicBlock(), sink.getBasicBlock())
    )
  )
}

private predicate provablyNonZero(Expr source, Expr sink) {
  site(source, sink, _) and
  (
    nonzeroConstant(source)
    or guardedNonZero(source, sink)
    or clampNonZero(source, sink)
  )
}

predicate site(Expr source, Expr sink, string slot) {
  divRemSink(sink, source, slot) and
  source.getEnclosingFunction() = sink.getEnclosingFunction() and
  sink.getType().getUnderlyingType() instanceof IntegralType and
  source.getType().getUnderlyingType() instanceof IntegralType
}

predicate gap(Expr source, Expr sink) {
  site(source, sink, _) and
  provablyNonZero(source, sink)
}

predicate alert(Expr source, Expr sink) {
  site(source, sink, _) and
  not provablyNonZero(source, sink)
}
