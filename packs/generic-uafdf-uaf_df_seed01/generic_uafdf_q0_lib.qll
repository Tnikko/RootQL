import cpp
import generic_uafdf_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

private predicate isFreeCall(FunctionCall fc) { fc.getTarget().getName() = "free" }
private predicate isReallocCall(FunctionCall fc) { fc.getTarget().getName() = "realloc" }
private predicate isStdReleaseCall(FunctionCall fc) { isFreeCall(fc) or isReallocCall(fc) }
private predicate stdReleaseArg(FunctionCall fc, Expr arg) {
  (isFreeCall(fc) and fc.getArgument(0) = arg) or
  (isReallocCall(fc) and fc.getArgument(0) = arg)
}
private predicate contractReleaseArg(FunctionCall fc, Expr arg) {
  exists(int i | customFreeCall(fc, i) and fc.getArgument(i) = arg) or
  exists(int i | customReallocCall(fc, i) and fc.getArgument(i) = arg)
}
private predicate isContractReleaseCall(FunctionCall fc) {
  customFreeCall(fc, _) or customReallocCall(fc, _)
}
private predicate isReleaseCall(FunctionCall fc) {
  isStdReleaseCall(fc) or isContractReleaseCall(fc)
}
private predicate releaseArg(FunctionCall fc, Expr arg) {
  stdReleaseArg(fc, arg) or contractReleaseArg(fc, arg)
}

private predicate sameBlockBefore(Expr earlier, Expr later) {
  exists(BasicBlock bb, int i, int j |
    bb = earlier.getBasicBlock() and bb = later.getBasicBlock() and
    bb.getNode(i) = earlier.getUnconverted() and
    bb.getNode(j) = later.getUnconverted() and i < j
  )
}
private predicate before(Expr earlier, Expr later) {
  sameBlockBefore(earlier, later) or
  exists(BasicBlock b1, BasicBlock b2 |
    b1 = earlier.getBasicBlock() and b2 = later.getBasicBlock() and
    b1 != b2 and bbDominates(b1, b2)
  )
}

private predicate derefOperand(Expr op, Expr ptr) {
  exists(PointerDereferenceExpr pde | pde = op and pde.getOperand() = ptr) or
  exists(PointerFieldAccess pfa | pfa = op and pfa.getQualifier() = ptr) or
  exists(ArrayExpr ae | ae = op and ae.getArrayBase() = ptr)
}
private predicate nonReleaseCallArg(Expr e) {
  exists(FunctionCall fc | fc.getAnArgument() = e and not isReleaseCall(fc))
}
private predicate freeCallArg(Expr e) {
  exists(FunctionCall fc | isFreeCall(fc) and fc.getAnArgument() = e)
}
private predicate customFreeArg(Expr e) {
  exists(FunctionCall fc, int i | customFreeCall(fc, i) and fc.getArgument(i) = e)
}
private predicate freeOrCustomFreeArg(Expr e) { freeCallArg(e) or customFreeArg(e) }

predicate site(Expr source, Expr sink, string slot) {
  exists(FunctionCall fc, Expr ptr |
    slot = "std_uaf_deref" and stdReleaseArg(fc, source) and
    derefOperand(sink, ptr) and DataFlow::localExprFlow(source, ptr) and
    before(fc, sink) and source.getEnclosingFunction() = sink.getEnclosingFunction()
  )
  or
  exists(FunctionCall fc |
    slot = "std_uaf_arg" and stdReleaseArg(fc, source) and
    nonReleaseCallArg(sink) and DataFlow::localExprFlow(source, sink) and
    before(fc, sink) and source.getEnclosingFunction() = sink.getEnclosingFunction()
  )
  or
  exists(FunctionCall fc |
    slot = "std_double_free" and stdReleaseArg(fc, source) and
    freeCallArg(sink) and DataFlow::localExprFlow(source, sink) and
    before(fc, sink) and source.getEnclosingFunction() = sink.getEnclosingFunction()
  )
  or
  exists(FunctionCall fc, Expr ptr |
    slot = "contract_uaf_deref" and contractReleaseArg(fc, source) and
    derefOperand(sink, ptr) and DataFlow::localExprFlow(source, ptr) and
    before(fc, sink) and source.getEnclosingFunction() = sink.getEnclosingFunction()
  )
  or
  exists(FunctionCall fc |
    slot = "contract_uaf_arg" and contractReleaseArg(fc, source) and
    nonReleaseCallArg(sink) and DataFlow::localExprFlow(source, sink) and
    before(fc, sink) and source.getEnclosingFunction() = sink.getEnclosingFunction()
  )
  or
  exists(FunctionCall fc |
    slot = "contract_double_free" and contractReleaseArg(fc, source) and
    freeOrCustomFreeArg(sink) and DataFlow::localExprFlow(source, sink) and
    before(fc, sink) and source.getEnclosingFunction() = sink.getEnclosingFunction()
  )
}

predicate alert(Expr source, Expr sink) {
  site(source, sink, _) and sameBlockBefore(source, sink)
}
predicate gap(Expr source, Expr sink) {
  site(source, sink, _) and not sameBlockBefore(source, sink)
}
