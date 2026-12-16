/**
 * DBZ (division/remainder by zero) detection for C/C++.
 *
 * Slots:
 *   std_div_zero : integer `/`  (DivExpr)   and `/=` (AssignDivExpr)
 *   std_rem_zero : integer `%`  (RemExpr)   and `%=` (AssignRemExpr)
 *
 * For each site, `source` is the divisor expression (never a Variable) and
 * `sink` is the division/remainder expression itself.
 */

import cpp
import generic_dbz_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

/** Maps a division/remainder `sink` to its divisor `source` and its slot. */
private predicate divRemSink(Expr sink, Expr source, string slot) {
  exists(DivExpr d | d = sink | source = d.getRightOperand() and slot = "std_div_zero")
  or
  exists(RemExpr r | r = sink | source = r.getRightOperand() and slot = "std_rem_zero")
  or
  exists(AssignDivExpr d | d = sink | source = d.getRValue() and slot = "std_div_zero")
  or
  exists(AssignRemExpr r | r = sink | source = r.getRValue() and slot = "std_rem_zero")
}

/** Holds when the two expressions denote the same local value (either flow direction). */
private predicate sameValue(Expr a, Expr b) {
  DataFlow::localExprFlow(a, b)
  or
  DataFlow::localExprFlow(b, a)
}

/** A compile-time non-zero constant expression. */
private predicate nonzeroConstant(Expr e) {
  e.isConstant() and
  exists(string v | v = e.getValue() |
    v != "" and v != "0" and v != "-0" and v != "0x0"
  )
}

/** A guard dominating the sink proves the divisor cannot be zero. */
private predicate guardedNonZero(Expr source, Expr sink) {
  site(source, sink, _) and
  exists(Expr checked, BasicBlock bb |
    bb = sink.getBasicBlock() and
    sameValue(source, checked) and
    (
      exists(GuardCondition g | g.ensuresEq(checked, 0, bb, false))
      or
      exists(GuardCondition g | g.ensuresLt(checked, 0, bb, true))
      or
      exists(GuardCondition g | g.ensuresLt(checked, 1, bb, false))
    )
  )
}

/**
 * The divisor is provably non-zero at the sink.
 *
 * Anchored on `site` so that `sink` is bound in every disjunct and the
 * predicate never ranges over the whole database.
 */
private predicate provablyNonZero(Expr source, Expr sink) {
  site(source, sink, _) and
  (
    nonzeroConstant(source)
    or
    guardedNonZero(source, sink)
  )
}

/**
 * All division/remainder sites with an integer divisor, restricted to the
 * enclosing function so local flow reasoning is sound.
 */
predicate site(Expr source, Expr sink, string slot) {
  divRemSink(sink, source, slot) and
  source.getEnclosingFunction() = sink.getEnclosingFunction() and
  sink.getType().getUnderlyingType() instanceof IntegralType and
  source.getType().getUnderlyingType() instanceof IntegralType
}

/**
 * Guarded sites: a dominating non-zero check (or a non-zero constant) makes
 * the divisor safe, i.e. the slack between the raw site set and the alerts.
 */
predicate gap(Expr source, Expr sink) {
  site(source, sink, _) and
  provablyNonZero(source, sink)
}

/** Unguarded sites: the divisor is not provably non-zero at the sink. */
predicate alert(Expr source, Expr sink) {
  site(source, sink, _) and
  not provablyNonZero(source, sink)
}
