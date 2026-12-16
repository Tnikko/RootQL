import cpp
import generic_oob_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

private int arrayElemCount(Expr base) {
  result = base.getType().getUnspecifiedType().(ArrayType).getArraySize()
  or
  result = base.getUnconverted().getType().getUnspecifiedType().(ArrayType).getArraySize()
}

private int destByteCapacity(Expr dst) {
  result = dst.getType().getUnspecifiedType().(ArrayType).getByteSize()
  or
  result = dst.getUnconverted().getType().getUnspecifiedType().(ArrayType).getByteSize()
  or
  exists(AddressOfExpr aoe, ArrayType at |
    aoe = dst and
    at = aoe.getOperand().getType().getUnspecifiedType() and
    result = at.getByteSize()
  )
  or
  exists(AddressOfExpr aoe, ArrayType at |
    aoe = dst.getUnconverted() and
    at = aoe.getOperand().getType().getUnspecifiedType() and
    result = at.getByteSize()
  )
}

private predicate isPtrOrArray(Expr e) {
  e.getType().getUnspecifiedType() instanceof PointerType or
  e.getType().getUnspecifiedType() instanceof ArrayType or
  e.getUnconverted().getType().getUnspecifiedType() instanceof PointerType or
  e.getUnconverted().getType().getUnspecifiedType() instanceof ArrayType
}

private predicate upperClampedForArray(Expr use, Expr base) {
  exists(int bound, Variable v, VariableAccess useVa, IfStmt ifs, AssignExpr a, Expr rhs |
    bound = arrayElemCount(base) and
    use = useVa and
    useVa.getTarget() = v and
    bbDominates(ifs.getCondition().getBasicBlock(), use.getBasicBlock()) and
    (
      exists(GEExpr ge, int k |
        ifs.getCondition().(GEExpr) = ge and
        ge.getLeftOperand().(VariableAccess).getTarget() = v and
        k = ge.getRightOperand().getValue().toInt() and
        k <= bound
      )
      or
      exists(GTExpr gt, int k |
        ifs.getCondition().(GTExpr) = gt and
        gt.getLeftOperand().(VariableAccess).getTarget() = v and
        k = gt.getRightOperand().getValue().toInt() and
        k < bound
      )
    ) and
    ifs.getThen().getAChild*() = a and
    a.getLValue().(VariableAccess).getTarget() = v and
    rhs = a.getRValue() and
    rhs.getValue().toInt() >= 0 and
    rhs.getValue().toInt() < bound
  )
}

private predicate lowerClampedAt(Expr use) {
  exists(Variable v, VariableAccess useVa, IfStmt ifs, AssignExpr a, Expr rhs |
    use = useVa and
    useVa.getTarget() = v and
    bbDominates(ifs.getCondition().getBasicBlock(), use.getBasicBlock()) and
    (
      exists(LTExpr lt, int k |
        ifs.getCondition().(LTExpr) = lt and
        lt.getLeftOperand().(VariableAccess).getTarget() = v and
        k = lt.getRightOperand().getValue().toInt() and
        k <= 0
      )
      or
      exists(LEExpr le, int k |
        ifs.getCondition().(LEExpr) = le and
        le.getLeftOperand().(VariableAccess).getTarget() = v and
        k = le.getRightOperand().getValue().toInt() and
        k < 0
      )
    ) and
    ifs.getThen().getAChild*() = a and
    a.getLValue().(VariableAccess).getTarget() = v and
    rhs = a.getRValue() and
    rhs.getValue().toInt() >= 0
  )
}

private predicate upperBoundedForArray(Expr use, Expr base) {
  exists(int bound | bound = arrayElemCount(base) |
    exists(GuardCondition g, Expr ge |
      DataFlow::localExprFlow(ge, use) and
      g.ensuresLt(ge, bound, use.getBasicBlock(), true)
    )
    or
    upperClampedForArray(use, base)
    or
    exists(int v | v = use.getValue().toInt() and v < bound)
  )
}

private predicate lowerBoundedAt(Expr use) {
  exists(GuardCondition g, Expr ge |
    DataFlow::localExprFlow(ge, use) and
    g.ensuresLt(ge, 0, use.getBasicBlock(), false)
  )
  or
  lowerClampedAt(use)
}

private predicate nonNegativeAt(Expr e) {
  exists(int v | v = e.getValue().toInt() and v >= 0)
  or
  lowerBoundedAt(e)
}

private predicate lenAtMostCap(Expr e, Expr dst) {
  exists(int bound | bound = destByteCapacity(dst) and bound >= 0 |
    exists(int v | v = e.getValue().toInt() and v <= bound)
    or
    exists(GuardCondition g, Expr ge |
      DataFlow::localExprFlow(ge, e) and
      g.ensuresLt(ge, bound + 1, e.getBasicBlock(), true)
    )
  )
}

private predicate positiveAt(Expr e) {
  exists(int v | v = e.getValue().toInt() and v > 0)
  or
  exists(GuardCondition g, Expr ge |
    DataFlow::localExprFlow(ge, e) and
    g.ensuresLt(ge, 1, e.getBasicBlock(), false)
  )
}

private predicate copyLengthViolates(Expr dst, Expr len) {
  exists(int cap | cap = destByteCapacity(dst) and cap >= 0 |
    not nonNegativeAt(len) or not lenAtMostCap(len, dst)
  )
  or
  (
    not exists(int cap | cap = destByteCapacity(dst) and cap >= 0) and
    not nonNegativeAt(len)
  )
}

private predicate stdCopyCall(FunctionCall c, Expr dst, Expr src, Expr len) {
  exists(int d, int s, int l |
    dst = c.getArgument(d) and
    src = c.getArgument(s) and
    len = c.getArgument(l) and
    d != s and d != l and s != l and
    isPtrOrArray(dst) and
    isPtrOrArray(src) and
    len.getType().getUnspecifiedType() instanceof IntegralType and
    c.getTarget().getName() in ["memcpy", "memmove", "strncpy", "strncat", "snprintf", "__builtin_memcpy"]
  )
}

private predicate arrayIndexSite(Expr source, Expr sink, string slot) {
  exists(ArrayExpr ae, Expr idx, Expr base |
    sink = ae and
    source = idx and
    idx = ae.getArrayOffset() and
    base = ae.getArrayBase() and
    exists(int sz | sz = arrayElemCount(base) and sz > 0 |
      (
        exists(int v | v = idx.getValue().toInt() |
          v < 0 and slot = "std_neg_index"
          or
          v >= sz and slot = "std_oob_index"
        )
        or
        (
          not exists(int v | v = idx.getValue().toInt()) and
          not upperBoundedForArray(idx, base) and
          slot = "std_oob_index"
        )
      )
    )
  )
}

private predicate stdCopySite(Expr source, Expr sink, string slot) {
  exists(FunctionCall c, Expr dst, Expr src, Expr len |
    stdCopyCall(c, dst, src, len) and
    sink = c and
    source = len and
    copyLengthViolates(dst, len) and
    slot = "std_oob_copy"
  )
}

private predicate contractCopySite(Expr source, Expr sink, string slot) {
  exists(FunctionCall c, int d, int s, int l, Expr dst, Expr len |
    customBoundedCopyCall(c, d, s, l) and
    dst = c.getArgument(d) and
    len = c.getArgument(l) and
    source = len and
    sink = c and
    copyLengthViolates(dst, len) and
    slot = "contract_oob_copy"
  )
}

private predicate contractWriteSite(Expr source, Expr sink, string slot) {
  exists(FunctionCall c, int d, int l, Expr dst, Expr len |
    (
      customFixedBufWriteCall(c, d, l)
      or
      customAllocWriteSink(c, d, l)
    ) and
    dst = c.getArgument(d) and
    len = c.getArgument(l) and
    source = len and
    sink = c and
    copyLengthViolates(dst, len) and
    slot = "contract_oob_write"
  )
}

private predicate contractAllocSite(Expr source, Expr sink, string slot) {
  exists(FunctionCall c, int si, Expr sz |
    customAllocCall(c, si) and
    sz = c.getArgument(si) and
    source = sz and
    sink = c and
    not positiveAt(sz) and
    slot = "contract_alloc_oob"
  )
}

predicate site(Expr source, Expr sink, string slot) {
  source.getEnclosingFunction() = sink.getEnclosingFunction() and
  (
    arrayIndexSite(source, sink, slot)
    or
    stdCopySite(source, sink, slot)
    or
    contractCopySite(source, sink, slot)
    or
    contractWriteSite(source, sink, slot)
    or
    contractAllocSite(source, sink, slot)
  )
}

predicate alert(Expr source, Expr sink) {
  site(source, sink, _)
}

predicate gap(Expr source, Expr sink) {
  none()
}
