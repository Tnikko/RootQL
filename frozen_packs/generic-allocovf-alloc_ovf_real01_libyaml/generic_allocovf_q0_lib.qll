import cpp
import generic_allocovf_contract
import semmle.code.cpp.dataflow.new.DataFlow

private predicate stdAllocCall(FunctionCall call, int idx) {
  call.getTarget().hasGlobalName("malloc") and idx = 0
  or
  call.getTarget().hasGlobalName("realloc") and idx = 1
}

private predicate stdSizeArg(FunctionCall call, Expr arg, int idx) {
  stdAllocCall(call, idx) and arg = call.getArgument(idx)
}

private predicate contractSizeArg(FunctionCall call, Expr arg, int idx) {
  customAllocCall(call, idx) and
  not customSafeAllocCall(call) and
  arg = call.getArgument(idx)
}

private predicate mulOperandFlowsTo(Expr src, Expr dst) {
  exists(MulExpr m |
    DataFlow::localExprFlow(m, dst) and
    (src = m.getLeftOperand() or src = m.getRightOperand())
  )
}

private predicate addOperandFlowsTo(Expr src, Expr dst) {
  exists(AddExpr a |
    DataFlow::localExprFlow(a, dst) and
    (src = a.getLeftOperand() or src = a.getRightOperand())
  )
}

private predicate narrowFlowsTo(Expr src, Expr dst) {
  exists(Expr a |
    DataFlow::localExprFlow(a, dst) and
    (a instanceof AddExpr or a instanceof MulExpr or a instanceof SubExpr) and
    a.getType().getUnspecifiedType().(IntegralType).isUnsigned() and
    a.getType().getUnspecifiedType().(IntegralType).getSize() <= 4 and
    src = a
  )
}

private predicate contractArithFlowsTo(Expr src, Expr dst) {
  exists(Expr a |
    DataFlow::localExprFlow(a, dst) and
    (a instanceof AddExpr or a instanceof MulExpr or a instanceof SubExpr) and
    src = a
  )
}

predicate site(Expr source, Expr sink, string slot) {
  exists(FunctionCall call, Expr arg, int idx |
    stdSizeArg(call, arg, idx) and
    (
      (slot = "std_alloc_mul_ovf" and mulOperandFlowsTo(source, arg)) or
      (slot = "std_alloc_add_ovf" and addOperandFlowsTo(source, arg)) or
      (slot = "std_alloc_narrow_ovf" and narrowFlowsTo(source, arg))
    ) and
    (sink = arg or sink = call) and
    source.getEnclosingFunction() = sink.getEnclosingFunction()
  )
  or
  exists(FunctionCall call, Expr arg, int idx |
    contractSizeArg(call, arg, idx) and
    contractArithFlowsTo(source, arg) and
    slot = "contract_alloc_ovf" and
    (sink = arg or sink = call) and
    source.getEnclosingFunction() = sink.getEnclosingFunction()
  )
}

predicate alert(Expr source, Expr sink) {
  site(source, sink, "std_alloc_mul_ovf") or
  site(source, sink, "std_alloc_add_ovf") or
  site(source, sink, "contract_alloc_ovf")
}

predicate gap(Expr source, Expr sink) {
  site(source, sink, "std_alloc_narrow_ovf")
}
