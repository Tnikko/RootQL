import cpp
import generic_oob_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

private int elemCount(Expr base) {
  result = base.getType().getUnspecifiedType().(ArrayType).getArraySize()
}

private int byteCap(Expr base) {
  result = base.getType().getUnspecifiedType().(ArrayType).getByteSize()
}

private Expr arrayBaseOf(Expr buf) {
  result = buf
  or
  exists(ArrayExpr ae | ae = buf | result = ae.getArrayBase())
  or
  exists(AddressOfExpr ao | ao = buf | result = arrayBaseOf(ao.getOperand()))
}

private int bufByteCap(Expr buf) {
  exists(Expr b | b = arrayBaseOf(buf) and result = byteCap(b))
}

private predicate guardedLt(Expr idx, int bound, Expr sink) {
  exists(GuardCondition g, Expr x, BasicBlock tb |
    g.ensuresLt(x, bound, tb, true) and
    bbDominates(tb, sink.getBasicBlock()) and
    DataFlow::localExprFlow(idx, x))
}

private predicate guardedNonNeg(Expr idx, Expr sink) {
  exists(GuardCondition g, Expr x, BasicBlock tb |
    g.ensuresLt(x, 0, tb, false) and
    bbDominates(tb, sink.getBasicBlock()) and
    DataFlow::localExprFlow(idx, x))
}

private predicate stdCopyArgs(FunctionCall fc, Expr dst, Expr len) {
  exists(string n | n = fc.getTarget().getName() |
    n in ["memcpy", "memmove", "memset", "strncpy"] and
    dst = fc.getArgument(0) and
    len = fc.getArgument(2))
}

private predicate indexSite(ArrayExpr ae, Expr off, string slot) {
  off = ae.getArrayOffset() and
  exists(int cap | cap = elemCount(ae.getArrayBase()) and cap > 0 |
    (slot = "std_oob_index" and not guardedLt(off, cap, ae))
    or
    (slot = "std_neg_index" and
     off.getType().getUnspecifiedType().(IntegralType).isSigned() and
     not guardedNonNeg(off, ae)))
}

private predicate copySite(FunctionCall fc, Expr len, string slot) {
  exists(Expr dst, int cap |
    stdCopyArgs(fc, dst, len) and
    cap = bufByteCap(dst) and
    not guardedLt(len, cap, fc) and
    slot = "std_oob_copy")
}

private predicate contractCopySite(FunctionCall fc, Expr len, string slot) {
  exists(int di, int si, int li, Expr dst, int cap |
    customBoundedCopyCall(fc, di, si, li) and
    dst = fc.getArgument(di) and
    len = fc.getArgument(li) and
    cap = bufByteCap(dst) and
    not guardedLt(len, cap, fc) and
    slot = "contract_oob_copy")
}

private predicate contractWriteSite(FunctionCall fc, Expr len, string slot) {
  exists(int di, int li, Expr dst, int cap |
    customFixedBufWriteCall(fc, di, li) and
    dst = fc.getArgument(di) and
    len = fc.getArgument(li) and
    cap = bufByteCap(dst) and
    not guardedLt(len, cap, fc) and
    slot = "contract_oob_write")
}

private predicate allocSite(FunctionCall fc, Expr sizeArg, string slot) {
  exists(int si, int di, int li, Expr len, int cap |
    customAllocCall(fc, si) and
    customAllocWriteSink(fc, di, li) and
    sizeArg = fc.getArgument(si) and
    len = fc.getArgument(li) and
    cap = sizeArg.getValue().toInt() and
    not guardedLt(len, cap, fc) and
    slot = "contract_alloc_oob")
}

predicate site(Expr source, Expr sink, string slot) {
  source.getEnclosingFunction() = sink.getEnclosingFunction() and
  (exists(ArrayExpr ae | indexSite(ae, source, slot) and sink = ae)
   or
   exists(FunctionCall fc | copySite(fc, source, slot) and sink = fc)
   or
   exists(FunctionCall fc | contractCopySite(fc, source, slot) and sink = fc)
   or
   exists(FunctionCall fc | contractWriteSite(fc, source, slot) and sink = fc)
   or
   exists(FunctionCall fc | allocSite(fc, source, slot) and sink = fc))
}

private predicate strongSite(Expr source, Expr sink) {
  exists(string slot |
    site(source, sink, slot) and
    (exists(source.getValue()) or slot = "std_neg_index"))
}

predicate alert(Expr source, Expr sink) {
  strongSite(source, sink)
}

predicate gap(Expr source, Expr sink) {
  exists(string slot | site(source, sink, slot)) and not strongSite(source, sink)
}
