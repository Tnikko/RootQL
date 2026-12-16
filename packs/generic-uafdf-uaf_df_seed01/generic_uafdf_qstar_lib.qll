import cpp
import generic_uafdf_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

private predicate isFreeCall(FunctionCall fc) { fc.getTarget().getName() = "free" }

private predicate isReallocCall(FunctionCall fc) { fc.getTarget().getName() = "realloc" }

private predicate stdReleaseArg(FunctionCall fc, Expr arg) {
  (isFreeCall(fc) or isReallocCall(fc)) and fc.getArgument(0) = arg
}

private predicate contractReleaseArg(FunctionCall fc, Expr arg) {
  exists(int idx |
    (customFreeCall(fc, idx) or customReallocCall(fc, idx)) and fc.getArgument(idx) = arg
  )
}

private predicate freeCallArg(Expr e) {
  exists(FunctionCall fc | isFreeCall(fc) and fc.getArgument(0) = e)
}

private predicate customFreeArg(Expr e) {
  exists(FunctionCall fc, int idx | customFreeCall(fc, idx) and fc.getArgument(idx) = e)
}

private predicate freeOrCustomFreeArg(Expr e) { freeCallArg(e) or customFreeArg(e) }

private predicate isReleaseCall(FunctionCall fc) {
  stdReleaseArg(fc, _) or contractReleaseArg(fc, _)
}

private predicate isReallocRelease(FunctionCall fc) {
  isReallocCall(fc) or customReallocCall(fc, _)
}

private predicate sameBlockBefore(Expr earlier, Expr later) {
  exists(BasicBlock bb, int pos1, int pos2 |
    bb = earlier.getBasicBlock() and bb = later.getBasicBlock() and
    bb.getNode(pos1) = earlier.getUnconverted() and
    bb.getNode(pos2) = later.getUnconverted() and
    pos1 < pos2
  )
}

private predicate blockInFunction(BasicBlock bb, Function f) {
  exists(Expr e | e.getBasicBlock() = bb and e.getEnclosingFunction() = f)
}

private predicate hasReleaseIn(Function f) {
  exists(FunctionCall fc | isReleaseCall(fc) and fc.getEnclosingFunction() = f)
}

private predicate edgeIn(Function f, BasicBlock b1, BasicBlock b2) {
  hasReleaseIn(f) and blockInFunction(b1, f) and blockInFunction(b2, f) and
  b1.getASuccessor() = b2
}

private predicate reachBB(Function f, BasicBlock b1, BasicBlock b2) {
  edgeIn(f, b1, b2) or
  exists(BasicBlock mid | reachBB(f, b1, mid) and edgeIn(f, mid, b2))
}

private predicate releaseReaches(FunctionCall fc, Expr dst) {
  exists(BasicBlock b1, BasicBlock b2 |
    b1 = fc.getBasicBlock() and b2 = dst.getBasicBlock() and
    (b1 = b2 and sameBlockBefore(fc, dst) or
     b1 != b2 and reachBB(fc.getEnclosingFunction(), b1, b2))
  )
}

private predicate valueFrom(FunctionCall fc, Expr e) { e = fc or DataFlow::localExprFlow(fc, e) }

private predicate callAssignsTo(FunctionCall fc, Variable v) {
  exists(AssignExpr a, VariableAccess lhs |
    valueFrom(fc, a.getRValue()) and lhs = a.getLValue().(VariableAccess) and lhs.getTarget() = v)
  or exists(Initializer i | valueFrom(fc, i.getExpr()) and i.getDeclaration() = v)
}

private predicate reallocFailureAt(FunctionCall fc, BasicBlock bb) {
  exists(Variable v, VariableAccess acc, GuardCondition g |
    callAssignsTo(fc, v) and acc.getTarget() = v and DataFlow::localExprFlow(fc, acc) and
    g.ensuresEq(acc, 0, bb, true))
}

private predicate releaseBeforeSink(FunctionCall fc, Expr dst) {
  releaseReaches(fc, dst) and
  not (isReallocRelease(fc) and reallocFailureAt(fc, dst.getBasicBlock()))
}

private predicate derefOperand(Expr op, Expr ptr) {
  exists(PointerDereferenceExpr pde | pde = op and pde.getOperand() = ptr) or
  exists(PointerFieldAccess pfa | pfa = op and pfa.getQualifier() = ptr) or
  exists(ArrayExpr ae | ae = op and ae.getArrayBase() = ptr)
}

private predicate uafArgSink(Expr e) {
  exists(FunctionCall fc | fc.getAnArgument() = e) and
  not freeCallArg(e) and not customFreeArg(e) and not derefOperand(e, _)
}

private predicate copyDestAssign(Expr csrc, Expr cdest, Variable v2) {
  exists(AssignExpr a, VariableAccess lhs |
    a.getLValue() = lhs and lhs.getTarget() = v2 and a.getRValue() = csrc and lhs = cdest)
}

private predicate aliasReleased(Expr freeArg, Expr ptr) {
  exists(Expr csrc, Expr cdest, Expr origin, Variable v2 |
    copyDestAssign(csrc, cdest, v2) and csrc != freeArg and
    DataFlow::localExprFlow(cdest, ptr) and
    DataFlow::localExprFlow(origin, freeArg) and
    DataFlow::localExprFlow(origin, csrc) and origin != csrc)
  or exists(Expr csrc, Expr origin, Variable v2, VariableAccess acc |
    exists(Initializer i | i.getExpr() = csrc and i.getDeclaration() = v2) and
    csrc != freeArg and acc.getTarget() = v2 and
    DataFlow::localExprFlow(acc, ptr) and
    DataFlow::localExprFlow(origin, freeArg) and
    DataFlow::localExprFlow(origin, csrc) and origin != csrc)
}

private predicate releasedValueReaches(Expr freeArg, Expr ptr) {
  DataFlow::localExprFlow(freeArg, ptr) or aliasReleased(freeArg, ptr)
}

predicate site(Expr src, Expr dst, string slot) {
  exists(FunctionCall fc, Expr ptr |
    slot = "std_uaf_deref" and stdReleaseArg(fc, src) and derefOperand(dst, ptr) and
    releasedValueReaches(src, ptr) and releaseBeforeSink(fc, dst) and
    src.getEnclosingFunction() = dst.getEnclosingFunction())
  or exists(FunctionCall fc |
    slot = "std_uaf_arg" and stdReleaseArg(fc, src) and uafArgSink(dst) and
    releasedValueReaches(src, dst) and releaseBeforeSink(fc, dst) and
    src.getEnclosingFunction() = dst.getEnclosingFunction())
  or exists(FunctionCall fc |
    slot = "std_double_free" and stdReleaseArg(fc, src) and freeOrCustomFreeArg(dst) and
    releasedValueReaches(src, dst) and releaseBeforeSink(fc, dst) and
    src.getEnclosingFunction() = dst.getEnclosingFunction())
  or exists(FunctionCall fc, Expr ptr |
    slot = "contract_uaf_deref" and contractReleaseArg(fc, src) and derefOperand(dst, ptr) and
    releasedValueReaches(src, ptr) and releaseBeforeSink(fc, dst) and
    src.getEnclosingFunction() = dst.getEnclosingFunction())
  or exists(FunctionCall fc |
    slot = "contract_uaf_arg" and contractReleaseArg(fc, src) and uafArgSink(dst) and
    releasedValueReaches(src, dst) and releaseBeforeSink(fc, dst) and
    src.getEnclosingFunction() = dst.getEnclosingFunction())
  or exists(FunctionCall fc |
    slot = "contract_double_free" and contractReleaseArg(fc, src) and freeOrCustomFreeArg(dst) and
    releasedValueReaches(src, dst) and releaseBeforeSink(fc, dst) and
    src.getEnclosingFunction() = dst.getEnclosingFunction())
}

predicate alert(Expr src, Expr dst) { site(src, dst, _) }

predicate gap(Expr src, Expr dst) { site(src, dst, _) and not alert(src, dst) }
