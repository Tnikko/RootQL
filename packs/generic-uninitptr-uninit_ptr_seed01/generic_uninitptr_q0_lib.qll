import cpp
import generic_uninitptr_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

private predicate uninitVar(LocalVariable v) {
  not v.hasInitializer() and
  not v.isStatic() and
  not v.isThreadLocal() and
  not v.hasSpecifier("extern") and
  exists(v.getFunction()) and
  (
    (v.getType().getUnspecifiedType() instanceof PointerType and
     not (v.getType().getUnspecifiedType() instanceof FunctionPointerType))
    or
    (v.getType().getUnspecifiedType() instanceof Struct and
     not (v.getType().getUnspecifiedType() instanceof Union))
  )
}

private predicate evaluated(Expr e) {
  not exists(Expr anc |
    anc.getAChild*() = e and
    (anc instanceof SizeofOperator or anc instanceof AlignofOperator)
  )
}

private predicate written(LocalVariable v, Expr e) {
  exists(AssignExpr a, Expr lv |
    e = a and lv = a.getLValue() and
    (
      (lv instanceof VariableAccess and lv.(VariableAccess).getTarget() = v)
      or
      (lv instanceof FieldAccess and
       exists(VariableAccess q | q = lv.(FieldAccess).getQualifier() and q.getTarget() = v))
    )
  )
  or
  exists(AddressOfExpr ao |
    e = ao and evaluated(ao) and
    exists(VariableAccess va | va = ao.getOperand() and va.getTarget() = v)
  )
}

private predicate killInBlock(LocalVariable v, BasicBlock b) {
  exists(Expr k | written(v, k) and k.getBasicBlock() = b)
}

private predicate killBefore(LocalVariable v, Expr sink) {
  exists(BasicBlock b, Expr k, int ki, int si |
    b = sink.getBasicBlock() and
    written(v, k) and
    k.getBasicBlock() = b and
    b.getNode(ki) = k.getUnconverted() and
    b.getNode(si) = sink.getUnconverted() and
    ki < si
  )
  or
  exists(BasicBlock kb |
    killInBlock(v, kb) and
    bbDominates(kb, sink.getBasicBlock()) and
    not kb = sink.getBasicBlock()
  )
}

private predicate flowsFromVar(LocalVariable v, Expr src) {
  exists(VariableAccess va |
    va.getTarget() = v and
    (src = va or DataFlow::localExprFlow(va, src))
  ) and
  src.getEnclosingFunction() = v.getFunction()
}

private predicate uninitReaches(LocalVariable v, Expr sink) {
  uninitVar(v) and
  sink.getEnclosingFunction() = v.getFunction() and
  not killBefore(v, sink) and
  exists(BasicBlock entry |
    entry = v.getFunction().getEntryPoint().getBasicBlock() and
    bbDominates(entry, sink.getBasicBlock())
  )
}

private predicate derefSite(Expr source, Expr sink) {
  exists(LocalVariable v |
    uninitReaches(v, sink) and
    (
      exists(PointerDereferenceExpr pde |
        sink = pde and source = pde.getOperand() and flowsFromVar(v, source)
      )
      or
      exists(PointerFieldAccess pfa |
        sink = pfa and source = pfa.getQualifier() and flowsFromVar(v, source)
      )
      or
      exists(ArrayExpr ae |
        sink = ae and source = ae.getArrayBase() and
        source.getType().getUnspecifiedType() instanceof PointerType and
        flowsFromVar(v, source)
      )
    )
  )
}

private predicate freeSite(Expr source, Expr sink) {
  exists(LocalVariable v, FunctionCall call |
    uninitReaches(v, sink) and
    sink = call and
    call.getTarget().getName() in ["free", "realloc"] and
    source = call.getArgument(0) and
    flowsFromVar(v, source)
  )
}

private predicate argSite(Expr source, Expr sink) {
  exists(LocalVariable v, FunctionCall call |
    uninitReaches(v, sink) and
    sink = call and
    call.getTarget().getName() in [
      "strlen", "memcpy", "memmove", "memset", "strcpy",
      "strncpy", "strcmp", "strncmp", "memcmp"
    ] and
    exists(Expr arg | arg = call.getAnArgument() and source = arg and flowsFromVar(v, arg))
  )
}

private predicate contractSite(Expr source, Expr sink) {
  exists(LocalVariable v, FunctionCall call, int idx |
    uninitReaches(v, sink) and
    sink = call and
    (customFreeCall(call, idx) or customReallocCall(call, idx)) and
    source = call.getArgument(idx) and
    flowsFromVar(v, source)
  )
}

predicate site(Expr source, Expr sink, string slot) {
  slot = "std_uninit_deref" and derefSite(source, sink)
  or
  slot = "std_uninit_free" and freeSite(source, sink)
  or
  slot = "std_uninit_arg" and argSite(source, sink)
  or
  slot = "contract_uninit_free" and contractSite(source, sink)
}

predicate alert(Expr source, Expr sink) {
  exists(string slot | site(source, sink, slot))
}

predicate gap(Expr source, Expr sink) {
  none()
}
