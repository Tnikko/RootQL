import cpp
import generic_oob_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

private int arrayElemCount(Expr base) {
  result = base.getType().getUnspecifiedType().(ArrayType).getArraySize()
}

private int destByteCapacity(Expr dst) {
  result = dst.getType().getUnspecifiedType().(ArrayType).getByteSize()
  or
  exists(AddressOfExpr aoe, ArrayType at |
    aoe = dst and
    at = aoe.getOperand().getType().getUnspecifiedType() and
    result = at.getByteSize()
  )
}

private predicate oobIndexSite(Expr source, Expr sink, string slot) {
  exists(ArrayExpr ae, int v, int sz |
    sink = ae and
    DataFlow::localExprFlow(source, ae.getArrayOffset()) and
    v = source.getValue().toInt() and
    sz = arrayElemCount(ae.getArrayBase()) and
    (
      slot = "std_oob_index" and v >= 0 and sz > 0 and v >= sz
      or
      slot = "std_neg_index" and v < 0
    )
  )
}

private predicate copySite(Expr source, Expr sink, string slot) {
  exists(FunctionCall c, Expr dst, Expr len, int d, int l, int cap |
    dst = c.getArgument(d) and len = c.getArgument(l) and d != l and
    (dst.getType().getUnspecifiedType() instanceof PointerType or dst.getType().getUnspecifiedType() instanceof ArrayType) and
    len.getType().getUnspecifiedType() instanceof IntegralType and
    cap = destByteCapacity(dst) and cap >= 0 and
    len.getValue().toInt() > cap and
    sink = c and source = len
  | slot = "std_oob_copy" )
  or
  exists(FunctionCall c, int d, int s, int l, int cap |
    customBoundedCopyCall(c, d, s, l) and
    cap = destByteCapacity(c.getArgument(d)) and cap >= 0 and
    c.getArgument(l).getValue().toInt() > cap and
    sink = c and source = c.getArgument(l)
  | slot = "contract_oob_copy" )
  or
  exists(FunctionCall c, int d, int l, int cap |
    customFixedBufWriteCall(c, d, l) and
    cap = destByteCapacity(c.getArgument(d)) and cap >= 0 and
    c.getArgument(l).getValue().toInt() > cap and
    sink = c and source = c.getArgument(l)
  | slot = "contract_oob_write" )
  or
  exists(FunctionCall c, int d, int l, int cap |
    customAllocWriteSink(c, d, l) and
    cap = destByteCapacity(c.getArgument(d)) and cap >= 0 and
    c.getArgument(l).getValue().toInt() > cap and
    sink = c and source = c.getArgument(l)
  | slot = "contract_oob_write" )
  or
  exists(FunctionCall c, int si |
    customAllocCall(c, si) and
    c.getArgument(si).getValue().toInt() <= 0 and
    sink = c and source = c.getArgument(si)
  | slot = "contract_alloc_oob" )
}

predicate site(Expr source, Expr sink, string slot) {
  source.getEnclosingFunction() = sink.getEnclosingFunction() and
  (
    oobIndexSite(source, sink, slot)
    or
    copySite(source, sink, slot)
  )
}

predicate alert(Expr source, Expr sink) {
  site(source, sink, _) and
  exists(int v | v = source.getValue().toInt())
}

predicate gap(Expr source, Expr sink) {
  site(source, sink, _) and not alert(source, sink)
}
