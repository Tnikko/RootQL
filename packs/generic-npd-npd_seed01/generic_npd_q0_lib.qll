import cpp
import generic_npd_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

/** A dereference-like operation and the pointer expression it consumes. */
private predicate derefSink(Expr sink, Expr ptr) {
  exists(PointerDereferenceExpr d | d = sink and ptr = d.getOperand())
  or
  exists(PointerFieldAccess p | p = sink and ptr = p.getQualifier())
  or
  exists(ArrayExpr a | a = sink and ptr = a.getArrayBase())
}

/** Value produced by a declared nullable contract (return or output slot). */
private predicate contractSource(Expr e, string slot) {
  exists(FunctionCall c |
    c = e and customNullableReturn(c) and slot = "contract_nullable_return"
  )
  or
  exists(string s |
    customNullableOutputValue(e, s) and slot = "contract_nullable_output"
  )
}

/** Value that is not contract-declared: a call result or any other local value. */
private predicate nonContractSource(Expr e, string slot) {
  not contractSource(e, _) and
  (
    e instanceof FunctionCall and slot = "std_nullable_return"
    or
    not e instanceof FunctionCall and slot = "local_nullable_return"
  )
}

/** Every nullable-value/dereference pair tracked by the model, with its slot. */
predicate site(Expr source, Expr sink, string slot) {
  exists(Expr ptr |
    derefSink(sink, ptr) and
    DataFlow::localExprFlow(source, ptr) and
    source.getEnclosingFunction() = sink.getEnclosingFunction() and
    (contractSource(source, slot) or nonContractSource(source, slot))
  )
}

/** A non-null guard on a value derived from source dominates the sink. */
private predicate guardNonNull(Expr source, Expr sink) {
  exists(GuardCondition g, Expr e, BasicBlock b |
    DataFlow::localExprFlow(source, e) and
    g.ensuresEq(e, 0, b, false) and
    bbDominates(b, sink.getBasicBlock())
  )
}

/** Some null test exists on a value derived from source, on either branch. */
private predicate guardSomewhere(Expr source) {
  exists(GuardCondition g, Expr e |
    DataFlow::localExprFlow(source, e) and
    (g.ensuresEq(e, 0, _, false) or g.ensuresEq(e, 0, _, true))
  )
}

/** Unguarded nullable value reaching a dereference. */
predicate alert(Expr source, Expr sink) {
  site(source, sink, _) and
  not guardNonNull(source, sink)
}

/** A guard exists for the value but it does not dominate the sink (coverage gap). */
predicate gap(Expr source, Expr sink) {
  site(source, sink, _) and
  guardSomewhere(source) and
  not guardNonNull(source, sink)
}
