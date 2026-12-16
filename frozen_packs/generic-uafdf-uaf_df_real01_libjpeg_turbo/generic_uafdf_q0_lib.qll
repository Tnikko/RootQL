import cpp
import generic_uafdf_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

/** A call that releases the block reachable through argument `idx`. */
private predicate releaseCall(FunctionCall fc, int idx, string kind) {
  fc.getTarget().hasGlobalName("free") and idx = 0 and kind = "std"
  or
  fc.getTarget().hasGlobalName("realloc") and idx = 0 and kind = "std"
  or
  exists(int i | customFreeCall(fc, i) and idx = i and kind = "contract")
  or
  exists(int i | customReallocCall(fc, i) and idx = i and kind = "contract")
}

/** The argument expression whose block is released by a release call. */
private predicate releaseSrc(Expr src, string kind) {
  exists(FunctionCall fc, int idx |
    releaseCall(fc, idx, kind) and
    src = fc.getArgument(idx)
  )
}

/** `src` is evaluated strictly before `sink` inside the same function body. */
private predicate evalBefore(Expr src, Expr sink) {
  src.getEnclosingFunction() = sink.getEnclosingFunction() and
  src != sink and
  (
    exists(BasicBlock b1, BasicBlock b2 |
      b1 = src.getBasicBlock() and
      b2 = sink.getBasicBlock() and
      b1 != b2 and
      bbDominates(b1, b2)
    )
    or
    exists(BasicBlock b, int p1, int p2 |
      b = src.getBasicBlock() and
      b = sink.getBasicBlock() and
      b.getNode(p1) = src.getUnconverted() and
      b.getNode(p2) = sink.getUnconverted() and
      p1 < p2
    )
  )
}

/** Expression whose value is directly read through as a pointer. */
private predicate isDerefOperand(Expr e) {
  exists(PointerDereferenceExpr pde | pde.getOperand() = e)
  or
  exists(PointerFieldAccess pfa | pfa.getQualifier() = e)
  or
  exists(ArrayExpr ae | ae.getArrayBase() = e)
}

/** Dereference of a block that was already released. */
private predicate derefSink(Expr sink, Expr src) {
  DataFlow::localExprFlow(src, sink) and
  isDerefOperand(sink) and
  evalBefore(src, sink)
}

/** Released pointer handed to a library routine that consumes it. */
private predicate argSink(Expr sink, Expr src) {
  exists(FunctionCall fc, int i |
    sink = fc.getArgument(i) and
    not releaseCall(fc, i, _) and
    not exists(fc.getTarget().getDefinition()) and
    DataFlow::localExprFlow(src, sink) and
    evalBefore(src, sink)
  )
}

/** Second release of the same block. */
private predicate doubleFreeSink(Expr sink, Expr src) {
  exists(FunctionCall fc, int i |
    releaseCall(fc, i, _) and
    sink = fc.getArgument(i) and
    DataFlow::localExprFlow(src, sink) and
    evalBefore(src, sink)
  )
}

predicate site(Expr source, Expr sink, string slot) {
  exists(string kind |
    releaseSrc(source, kind) and
    (
      kind = "std" and
      (
        (derefSink(sink, source) and slot = "std_uaf_deref")
        or
        (argSink(sink, source) and slot = "std_uaf_arg")
        or
        (doubleFreeSink(sink, source) and slot = "std_double_free")
      )
      or
      kind = "contract" and
      (
        (derefSink(sink, source) and slot = "contract_uaf_deref")
        or
        (argSink(sink, source) and slot = "contract_uaf_arg")
        or
        (doubleFreeSink(sink, source) and slot = "contract_double_free")
      )
    )
  )
}

/** A null test on the released value holds at the block of the sink. */
private predicate nullTestedAt(Expr src, BasicBlock b) {
  exists(GuardCondition g, Expr e |
    DataFlow::localExprFlow(src, e) and
    g.ensuresEq(e, 0, b, false)
  )
}

predicate alert(Expr source, Expr sink) {
  site(source, sink, _) and
  not nullTestedAt(source, sink.getBasicBlock())
}

predicate gap(Expr source, Expr sink) {
  site(source, sink, _) and
  nullTestedAt(source, sink.getBasicBlock())
}
