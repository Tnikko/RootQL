import cpp
import generic_oob_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

private predicate unevaluated(Expr e) {
  exists(SizeofOperator s | s.getAChild*() = e)
  or exists(AlignofOperator a | a.getAChild*() = e)
}

private predicate isIntegral(Expr e) {
  e.getType().getUnspecifiedType() instanceof IntegralType
}

private int elemCount(Expr base) {
  exists(ArrayType at |
    at = base.getUnconverted().getType().getUnspecifiedType() and
    result = at.getArraySize() and result > 0)
}

private int byteCap(Expr base) {
  exists(ArrayType at |
    at = base.getUnconverted().getType().getUnspecifiedType() and
    result = at.getByteSize() and result > 0)
}

private predicate isConst(Expr e, int k) { e.getValue().toInt() = k }

private predicate stdCopyCall(FunctionCall fc, Expr dst, Expr len) {
  exists(string n |
    n = fc.getTarget().getName() and
    n in ["memcpy", "memmove", "strncpy", "memset"] and
    dst = fc.getArgument(0) and len = fc.getArgument(2) and isIntegral(len))
}

private predicate contractCopyCall(FunctionCall fc, Expr dst, Expr len) {
  exists(int di, int si, int li |
    customBoundedCopyCall(fc, di, si, li) and di != li and si != li and
    dst = fc.getArgument(di) and len = fc.getArgument(li) and isIntegral(len))
}

private predicate contractWriteCall(FunctionCall fc, Expr dst, Expr len) {
  exists(int di, int li |
    customFixedBufWriteCall(fc, di, li) and di != li and
    dst = fc.getArgument(di) and len = fc.getArgument(li) and isIntegral(len))
}

private predicate allocLen(FunctionCall fc, Expr sizeArg, Expr len) {
  exists(int si, int di, int li |
    customAllocCall(fc, si) and customAllocWriteSink(fc, di, li) and
    si != di and si != li and di != li and
    sizeArg = fc.getArgument(si) and len = fc.getArgument(li) and isIntegral(len))
}

/** Anchor relation: every guard/bounds helper is restricted to these pairs. */
private predicate candidateUse(Expr e, BasicBlock use) {
  exists(ArrayExpr ae |
    e = ae.getArrayOffset() and use = ae.getBasicBlock() and
    not unevaluated(ae) and isIntegral(e))
  or
  exists(FunctionCall fc |
    (stdCopyCall(fc, _, e) or contractCopyCall(fc, _, e) or
     contractWriteCall(fc, _, e) or allocLen(fc, _, e)) and
    use = fc.getBasicBlock())
}

private predicate sameTarget(Expr x, Expr y) {
  x.(VariableAccess).getTarget() = y.(VariableAccess).getTarget()
}

private predicate guardLt(Expr e, int k, BasicBlock use, boolean isLt) {
  candidateUse(e, use) and
  exists(GuardCondition g, Expr x |
    (DataFlow::localExprFlow(x, e) or sameTarget(x, e)) and
    g.ensuresLt(x, k, use, isLt))
}

private predicate maskValue(Expr e, int m) {
  exists(BitwiseAndExpr b |
    b = e and
    (isConst(b.getLeftOperand(), m) or isConst(b.getRightOperand(), m)) and
    m >= 0)
}

private predicate modValue(Expr e, int k) {
  exists(RemExpr r |
    r = e and
    r.getLeftOperand().getType().getUnspecifiedType().(IntegralType).isUnsigned() and
    isConst(r.getRightOperand(), k) and k > 0)
}

private predicate unsignedFits(Expr idx, Expr base) {
  exists(IntegralType it, int w, int cap |
    cap = elemCount(base) and
    it = idx.getType().getUnspecifiedType() and it.isUnsigned() and w = it.getSize() and
    ((w = 1 and cap >= 256) or (w = 2 and cap >= 65536)))
}

private predicate nonNegSource(Variable v) {
  exists(AssignExpr a, int k |
    a.getLValue().(VariableAccess).getTarget() = v and isConst(a.getRValue(), k) and k >= 0)
  or
  exists(Initializer i, int k | i.getDeclaration() = v and isConst(i.getExpr(), k) and k >= 0)
}

private predicate nonNegInit(Expr idx, BasicBlock use) {
  candidateUse(idx, use) and
  exists(Variable v |
    idx.(VariableAccess).getTarget() = v and
    nonNegSource(v) and
    not exists(AssignExpr a |
      a.getLValue().(VariableAccess).getTarget() = v and
      not exists(int k | isConst(a.getRValue(), k) and k >= 0)))
}

private predicate thenAssign(IfStmt ifs, AssignExpr a) {
  exists(ExprStmt es |
    es.getExpr() = a and
    (ifs.getThen() = es or exists(BlockStmt b | b = ifs.getThen() and b.getAStmt() = es)))
}

private predicate clampNonNeg(Expr e, BasicBlock use) {
  candidateUse(e, use) and
  exists(Variable v, IfStmt ifs, Expr cond, AssignExpr a, int k |
    e.(VariableAccess).getTarget() = v and
    ifs.getCondition() = cond and
    bbDominates(cond.getBasicBlock(), use) and
    cond instanceof LTExpr and
    sameTarget(cond.(LTExpr).getLeftOperand(), e) and
    isConst(cond.(LTExpr).getRightOperand(), 0) and
    thenAssign(ifs, a) and
    a.getLValue().(VariableAccess).getTarget() = v and
    isConst(a.getRValue(), k) and k >= 0)
}

private predicate nonNeg(Expr idx, BasicBlock use) {
  candidateUse(idx, use) and
  (exists(IntegralType it | it = idx.getType().getUnspecifiedType() and it.isUnsigned())
   or exists(int k | isConst(idx, k) and k >= 0)
   or exists(int m | maskValue(idx, m))
   or exists(int k | modValue(idx, k))
   or nonNegInit(idx, use)
   or guardLt(idx, 0, use, false)
   or clampNonNeg(idx, use))
}

private predicate clampBelow(Expr e, Expr container, BasicBlock use, boolean byteMode) {
  candidateUse(e, use) and
  exists(int cap, Variable v, IfStmt ifs, Expr cond, AssignExpr a, int k |
    ((byteMode = true and cap = byteCap(container)) or
     (byteMode = false and cap = elemCount(container))) and
    e.(VariableAccess).getTarget() = v and
    ifs.getCondition() = cond and
    bbDominates(cond.getBasicBlock(), use) and
    ((cond instanceof GEExpr and sameTarget(cond.(GEExpr).getLeftOperand(), e) and
      isConst(cond.(GEExpr).getRightOperand(), cap)) or
     (cond instanceof GTExpr and sameTarget(cond.(GTExpr).getLeftOperand(), e) and
      isConst(cond.(GTExpr).getRightOperand(), cap - 1))) and
    thenAssign(ifs, a) and
    a.getLValue().(VariableAccess).getTarget() = v and
    isConst(a.getRValue(), k) and k < cap)
}

private predicate inRange(Expr idx, Expr base, BasicBlock use) {
  candidateUse(idx, use) and
  exists(int cap | cap = elemCount(base) |
    (exists(int k | isConst(idx, k) and k < cap))
    or guardLt(idx, cap, use, true)
    or (exists(int m | maskValue(idx, m) and m < cap))
    or (exists(int k | modValue(idx, k) and k <= cap))
    or unsignedFits(idx, base)
    or clampBelow(idx, base, use, false))
}

private predicate callLike(Expr e) {
  e instanceof FunctionCall
  or e instanceof PointerDereferenceExpr
  or e instanceof PointerFieldAccess
}

private predicate uncontrolled(Expr e) {
  exists(VariableAccess va |
    va = e and (va.getTarget() instanceof Parameter or va.getTarget() instanceof Field))
  or callLike(e)
  or exists(VariableAccess va, AssignExpr a |
    va = e and
    a.getLValue().(VariableAccess).getTarget() = va.getTarget() and
    callLike(a.getRValue()))
  or exists(VariableAccess va, Initializer i |
    va = e and i.getDeclaration() = va.getTarget() and callLike(i.getExpr()))
}

private predicate negRisk(Expr idx, BasicBlock use) {
  candidateUse(idx, use) and
  exists(IntegralType it | it = idx.getType().getUnspecifiedType() and it.isSigned()) and
  uncontrolled(idx) and
  not nonNeg(idx, use)
}

private predicate indexSite(Expr idx, ArrayExpr ae, string slot) {
  exists(Expr base, int cap, BasicBlock use |
    use = ae.getBasicBlock() and
    candidateUse(idx, use) and
    idx = ae.getArrayOffset() and
    base = ae.getArrayBase() and
    cap = elemCount(base) |
    (slot = "std_oob_index" and not inRange(idx, base, use))
    or (slot = "std_neg_index" and negRisk(idx, use)))
}

private predicate lenBounded(Expr len, Expr dst, BasicBlock use) {
  candidateUse(len, use) and
  nonNeg(len, use) and
  exists(int cap | cap = byteCap(dst) |
    (exists(int k | isConst(len, k) and k <= cap))
    or guardLt(len, cap + 1, use, true)
    or guardLt(len, cap, use, true)
    or (exists(int m | maskValue(len, m) and m <= cap))
    or (exists(int k | modValue(len, k) and k <= cap))
    or clampBelow(len, dst, use, true))
}

private predicate lenBoundedBySize(Expr len, Expr sizeArg, BasicBlock use) {
  candidateUse(len, use) and
  nonNeg(len, use) and
  exists(int sz | isConst(sizeArg, sz) and sz > 0 |
    (exists(int k | isConst(len, k) and k <= sz))
    or guardLt(len, sz + 1, use, true)
    or guardLt(len, sz, use, true)
    or (exists(int m | maskValue(len, m) and m <= sz))
    or (exists(int k | modValue(len, k) and k <= sz)))
}

private predicate stdCopySite(FunctionCall fc, Expr len, string slot) {
  exists(Expr dst, BasicBlock use |
    stdCopyCall(fc, dst, len) and
    use = fc.getBasicBlock() and
    slot = "std_oob_copy" and
    (exists(int c | c = byteCap(dst) and not lenBounded(len, dst, use))
     or (not exists(int c | c = byteCap(dst)) and negRisk(len, use))))
}

private predicate contractCopySite(FunctionCall fc, Expr len, string slot) {
  exists(Expr dst, BasicBlock use |
    contractCopyCall(fc, dst, len) and
    use = fc.getBasicBlock() and
    slot = "contract_oob_copy" and
    exists(int c | c = byteCap(dst) and not lenBounded(len, dst, use)))
}

private predicate contractWriteSite(FunctionCall fc, Expr len, string slot) {
  exists(Expr dst, BasicBlock use |
    contractWriteCall(fc, dst, len) and
    use = fc.getBasicBlock() and
    slot = "contract_oob_write" and
    exists(int c | c = byteCap(dst) and not lenBounded(len, dst, use)))
}

private predicate allocSite(FunctionCall fc, Expr sizeArg, string slot) {
  exists(Expr len, BasicBlock use, int sz |
    allocLen(fc, sizeArg, len) and
    use = fc.getBasicBlock() and
    slot = "contract_alloc_oob" and
    isConst(sizeArg, sz) and sz > 0 and
    not lenBoundedBySize(len, sizeArg, use))
}

predicate site(Expr source, Expr sink, string slot) {
  source.getEnclosingFunction() = sink.getEnclosingFunction() and
  (exists(ArrayExpr ae | indexSite(source, ae, slot) and sink = ae)
   or exists(FunctionCall fc | stdCopySite(fc, source, slot) and sink = fc)
   or exists(FunctionCall fc | contractCopySite(fc, source, slot) and sink = fc)
   or exists(FunctionCall fc | contractWriteSite(fc, source, slot) and sink = fc)
   or exists(FunctionCall fc | allocSite(fc, source, slot) and sink = fc))
}

predicate alert(Expr source, Expr sink) {
  exists(string slot | site(source, sink, slot))
}

predicate gap(Expr source, Expr sink) { none() }
