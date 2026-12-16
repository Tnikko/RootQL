import cpp
import generic_allocovf_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

private predicate stdAllocSize(FunctionCall call, Expr size) {
  exists(string n |
    n = call.getTarget().getName() and
    (
      (n = "malloc" and size = call.getArgument(0)) or
      (n = "realloc" and size = call.getArgument(1))
    )
  )
}

private predicate customAllocSize(FunctionCall call, Expr size) {
  exists(int idx |
    customAllocCall(call, idx) and
    not customSafeAllocCall(call) and
    size = call.getArgument(idx)
  )
}

private predicate arithInSize(Expr src, Expr size) {
  (src = size or src = size.getAChild*()) and
  (
    src instanceof MulExpr or
    src instanceof AddExpr or
    src instanceof SubExpr
  )
}

private predicate narrowArith(Expr e) {
  (e instanceof MulExpr or e instanceof AddExpr or e instanceof SubExpr) and
  exists(IntegralType t | t = e.getType().getUnspecifiedType() |
    t.isUnsigned() and t.getSize() <= 4
  )
}

private predicate guarded(Expr src, Expr sink) {
  exists(GuardCondition g, BasicBlock bb, Expr e, boolean b |
    g.controls(bb, b) and
    bbDominates(bb, sink.getBasicBlock()) and
    DataFlow::localExprFlow(src, e) and
    (
      exists(int k | g.ensuresEq(e, k, bb, b)) or
      exists(int k | g.ensuresLt(e, k, bb, b))
    )
  )
}

predicate site(Expr source, Expr sink, string slot) {
  exists(Expr size |
    exists(FunctionCall call | stdAllocSize(call, size)) and
    sink = size and
    arithInSize(source, size) and
    source instanceof MulExpr and
    source.getEnclosingFunction() = sink.getEnclosingFunction()
  ) and slot = "std_alloc_mul_ovf"
  or
  exists(Expr size |
    exists(FunctionCall call | stdAllocSize(call, size)) and
    sink = size and
    arithInSize(source, size) and
    source instanceof AddExpr and
    source.getEnclosingFunction() = sink.getEnclosingFunction()
  ) and slot = "std_alloc_add_ovf"
  or
  exists(Expr size |
    exists(FunctionCall call | stdAllocSize(call, size)) and
    sink = size and
    arithInSize(source, size) and
    narrowArith(source) and
    source.getEnclosingFunction() = sink.getEnclosingFunction()
  ) and slot = "std_alloc_narrow_ovf"
  or
  exists(Expr size |
    exists(FunctionCall call | customAllocSize(call, size)) and
    sink = size and
    arithInSize(source, size) and
    (source instanceof MulExpr or source instanceof AddExpr or source instanceof SubExpr) and
    source.getEnclosingFunction() = sink.getEnclosingFunction()
  ) and slot = "contract_alloc_ovf"
}

predicate alert(Expr source, Expr sink) {
  site(source, sink, _) and not guarded(source, sink)
}

predicate gap(Expr source, Expr sink) {
  site(source, sink, _) and guarded(source, sink)
}
