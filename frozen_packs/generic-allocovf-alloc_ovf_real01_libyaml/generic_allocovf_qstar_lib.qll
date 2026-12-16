import cpp
import generic_allocovf_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

private predicate stdAllocCall(FunctionCall call, int idx) {
  call.getTarget().hasGlobalName("malloc") and idx = 0
  or
  call.getTarget().hasGlobalName("realloc") and idx = 1
}

private predicate stdSizeArg(FunctionCall call, Expr arg, int idx) {
  stdAllocCall(call, idx) and arg = call.getArgument(idx)
}

private predicate contractSizeArg(FunctionCall call, Expr arg, int idx) {
  customAllocCall(call, idx) and not customSafeAllocCall(call) and arg = call.getArgument(idx)
}

private predicate constantFloat(Expr e, float f) {
  exists(string s | s = e.getValue() and f = s.toFloat())
  or
  exists(DivExpr d, string ls, string rs, float l, float r |
    e = d and
    ls = d.getLeftOperand().getValue() and
    rs = d.getRightOperand().getValue() and
    l = ls.toFloat() and r = rs.toFloat() and r != 0.0 and f = l / r
  )
  or
  exists(SizeofOperator s, Type t | e = s.getUnconverted() and t = s.getTypeOperand() and f = t.getSize() * 1.0)
  or
  exists(SizeofExprOperator s, Expr x | e = s.getUnconverted() and x = s.getExprOperand() and f = x.getType().getSize() * 1.0)
}

private float unsignedMax(int sz) {
  sz = 1 and result = 255.0 or
  sz = 2 and result = 65535.0 or
  sz = 4 and result = 4294967296.0 or
  sz = 8 and result = 18446744073709551616.0
}

private float signedMax(int sz) {
  sz = 1 and result = 128.0 or
  sz = 2 and result = 32768.0 or
  sz = 4 and result = 2147483648.0 or
  sz = 8 and result = 9223372036854775808.0
}

private float signedMin(int sz) {
  sz = 1 and result = -128.0 or
  sz = 2 and result = -32768.0 or
  sz = 4 and result = -2147483648.0 or
  sz = 8 and result = -9223372036854775808.0
}

private predicate dominatesSink(BasicBlock bb, Expr sink) {
  bb = sink.getBasicBlock() or bbDominates(bb, sink.getBasicBlock())
}

private predicate isExitingStmt(Stmt s) {
  s instanceof ReturnStmt or s instanceof GotoStmt or s instanceof BreakStmt or s instanceof ContinueStmt
}

private predicate thenExits(IfStmt ifs) {
  exists(Stmt last |
    (
      ifs.getThen() instanceof BlockStmt and last = ifs.getThen().(BlockStmt).getLastStmt()
      or
      not ifs.getThen() instanceof BlockStmt and last = ifs.getThen()
    ) and isExitingStmt(last)
  )
}

private predicate thenDominates(IfStmt ifs, Expr sink) {
  dominatesSink(ifs.getThen().getBasicBlock(), sink)
}

bindingset[limit]
private predicate upperGuard(Expr operand, float limit, Expr sink) {
  exists(IfStmt ifs, RelationalOperation rop, Expr guardOperand, Expr boundExpr, float guardBound |
    rop = ifs.getCondition().getUnconverted() and
    guardOperand = rop.getLeftOperand() and
    boundExpr = rop.getRightOperand() and
    constantFloat(boundExpr, guardBound) and
    guardBound <= limit and
    (operand = guardOperand or
     exists(Variable v | operand.(VariableAccess).getTarget() = v and guardOperand.(VariableAccess).getTarget() = v)) and
    (
      (rop instanceof LEExpr or rop instanceof LTExpr) and thenDominates(ifs, sink)
      or
      (rop instanceof GTExpr or rop instanceof GEExpr) and thenExits(ifs) and dominatesSink(ifs.getBasicBlock(), sink)
    )
  )
}

bindingset[limit]
private predicate lowerGuard(Expr operand, float limit, Expr sink) {
  exists(IfStmt ifs, RelationalOperation rop, Expr guardOperand, Expr boundExpr, float guardBound |
    rop = ifs.getCondition().getUnconverted() and
    guardOperand = rop.getLeftOperand() and
    boundExpr = rop.getRightOperand() and
    constantFloat(boundExpr, guardBound) and
    guardBound >= limit and
    (operand = guardOperand or
     exists(Variable v | operand.(VariableAccess).getTarget() = v and guardOperand.(VariableAccess).getTarget() = v)) and
    (
      (rop instanceof GEExpr or rop instanceof GTExpr) and thenDominates(ifs, sink)
      or
      (rop instanceof LEExpr or rop instanceof LTExpr) and thenExits(ifs) and dominatesSink(ifs.getBasicBlock(), sink)
    )
  )
}

bindingset[limit]
private predicate clampedOperand(Expr operand, float limit, Expr sink) {
  exists(IfStmt ifs, RelationalOperation rop, Expr guardOperand, Expr boundExpr, float guardBound,
         Variable v, AssignExpr a, Expr rv, float c |
    rop = ifs.getCondition().getUnconverted() and
    guardOperand = rop.getLeftOperand() and
    boundExpr = rop.getRightOperand() and
    constantFloat(boundExpr, guardBound) and
    guardBound <= limit and
    (rop instanceof GTExpr or rop instanceof GEExpr) and
    guardOperand.(VariableAccess).getTarget() = v and
    operand.(VariableAccess).getTarget() = v and
    ifs.getThen().getAChild*() = a and
    a.getLValue().(VariableAccess).getTarget() = v and
    rv = a.getRValue().getUnconverted() and
    constantFloat(rv, c) and
    c <= guardBound and
    dominatesSink(ifs.getBasicBlock(), sink)
  )
}

private predicate safeMul(MulExpr m) {
  exists(Expr factor, Expr operand, float f |
    (factor = m.getLeftOperand() and operand = m.getRightOperand()
     or factor = m.getRightOperand() and operand = m.getLeftOperand()) and
    constantFloat(factor, f) and
    (
      (f >= 0.0 and f <= 1.0)
      or
      exists(IntegralType t, float lim |
        t = m.getType().getUnspecifiedType() and f > 1.0 and
        (
          t.isUnsigned() and lim = unsignedMax(t.getSize()) / f and
          (upperGuard(operand, lim, m) or clampedOperand(operand, lim, m))
          or
          t.isSigned() and lim = signedMax(t.getSize()) / f and
          upperGuard(operand, lim, m) and
          exists(float low | low = signedMin(t.getSize()) / f and lowerGuard(operand, low, m))
        )
      )
    )
  )
}

private predicate safeAdd(AddExpr a) {
  exists(Expr operand, Expr kexpr, float k |
    (operand = a.getLeftOperand() and kexpr = a.getRightOperand()
     or operand = a.getRightOperand() and kexpr = a.getLeftOperand()) and
    constantFloat(kexpr, k) and
    (
      k = 0.0
      or
      exists(IntegralType t, float lim |
        t = a.getType().getUnspecifiedType() and t.isUnsigned() and k > 0.0 and
        lim = unsignedMax(t.getSize()) - k and
        (upperGuard(operand, lim, a) or clampedOperand(operand, lim, a))
      )
    )
  )
}

private predicate narrowExpr(Expr e) {
  (e instanceof MulExpr or e instanceof AddExpr or e instanceof SubExpr) and
  exists(IntegralType t | t = e.getType().getUnspecifiedType() and t.isUnsigned() and t.getSize() <= 4)
}

private predicate safeArith(Expr e) {
  exists(MulExpr m | m = e and safeMul(m))
  or
  exists(AddExpr a | a = e and safeAdd(a))
}

private predicate candidate(Expr source, Expr sink, string slot) {
  exists(FunctionCall call, Expr arg, int idx |
    stdSizeArg(call, arg, idx) and
    (
      exists(MulExpr m | m = source and DataFlow::localExprFlow(m, arg) and slot = "std_alloc_mul_ovf")
      or
      exists(AddExpr a | a = source and DataFlow::localExprFlow(a, arg) and slot = "std_alloc_add_ovf")
      or
      (narrowExpr(source) and DataFlow::localExprFlow(source, arg) and slot = "std_alloc_narrow_ovf")
    ) and
    (sink = arg or sink = call) and
    source.getEnclosingFunction() = sink.getEnclosingFunction()
  )
  or
  exists(FunctionCall call, Expr arg, int idx |
    contractSizeArg(call, arg, idx) and
    (source instanceof MulExpr or source instanceof AddExpr or source instanceof SubExpr) and
    DataFlow::localExprFlow(source, arg) and
    slot = "contract_alloc_ovf" and
    (sink = arg or sink = call) and
    source.getEnclosingFunction() = sink.getEnclosingFunction()
  )
}

private predicate vulnerable(Expr source, Expr sink, string slot) {
  candidate(source, sink, slot) and
  (
    (slot = "std_alloc_mul_ovf" and exists(MulExpr m | m = source and not safeMul(m)))
    or
    (slot = "std_alloc_add_ovf" and exists(AddExpr a | a = source and not safeAdd(a)))
    or
    (slot = "std_alloc_narrow_ovf" and not safeArith(source))
    or
    (slot = "contract_alloc_ovf" and not safeArith(source))
  )
}

predicate site(Expr source, Expr sink, string slot) {
  candidate(source, sink, slot)
}

predicate alert(Expr source, Expr sink) {
  exists(string slot | vulnerable(source, sink, slot))
}

predicate gap(Expr source, Expr sink) {
  site(source, sink, "std_alloc_narrow_ovf") and not alert(source, sink)
}
