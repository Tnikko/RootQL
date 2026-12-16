import cpp
import generic_uninitptr_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

private predicate uninitVar(LocalVariable v) {
  not v.hasInitializer() and not v.isStatic() and not v.isThreadLocal() and
  not v.hasSpecifier("extern") and not v.isCompilerGenerated() and
  exists(v.getFunction()) and
  (
    (v.getType().getUnspecifiedType() instanceof PointerType and
     not (v.getType().getUnspecifiedType() instanceof FunctionPointerType))
    or
    exists(Type t | t = v.getType().getUnspecifiedType() and t instanceof Struct and
      not (t instanceof Union) and
      exists(Field f | f.getDeclaringType() = t and
        f.getType().getUnspecifiedType() instanceof PointerType and
        not (f.getType().getUnspecifiedType() instanceof FunctionPointerType)))
  )
}

private predicate evaluated(Expr e) {
  not exists(Expr anc | anc.getAChild*() = e and
    (anc instanceof SizeofOperator or anc instanceof AlignofOperator))
}

private predicate rootedAt(Expr e, LocalVariable v) {
  (e instanceof VariableAccess and e.(VariableAccess).getTarget() = v)
  or
  (e instanceof FieldAccess and rootedAt(e.(FieldAccess).getQualifier(), v))
}

private predicate written(LocalVariable v, Expr e) {
  exists(AssignExpr a, Expr lv | e = a and lv = a.getLValue() and rootedAt(lv, v))
  or
  exists(AddressOfExpr ao | e = ao and evaluated(ao) and rootedAt(ao.getOperand(), v))
}

private predicate killInBlock(LocalVariable v, BasicBlock b) {
  exists(Expr k | written(v, k) and k.getBasicBlock() = b)
}

private predicate killBefore(LocalVariable v, Expr e) {
  exists(BasicBlock b, Expr k, int ki, int ei |
    b = e.getBasicBlock() and written(v, k) and k.getBasicBlock() = b and
    b.getNode(ki) = k.getUnconverted() and b.getNode(ei) = e.getUnconverted() and
    ki < ei)
}

private predicate killedDominating(LocalVariable v, Expr e) {
  exists(BasicBlock kb, BasicBlock eb |
    killInBlock(v, kb) and eb = e.getBasicBlock() and eb != kb and
    bbDominates(kb, eb))
}

private predicate reachNoKill(LocalVariable v, BasicBlock b) {
  uninitVar(v) and
  (
    b = v.getFunction().getEntryPoint().getBasicBlock()
    or
    exists(BasicBlock pred |
      reachNoKill(v, pred) and not killInBlock(v, pred) and
      pred.getASuccessor() = b)
  )
}

private predicate uninitReaches(LocalVariable v, Expr sink) {
  uninitVar(v) and sink.getEnclosingFunction() = v.getFunction() and
  not killBefore(v, sink) and reachNoKill(v, sink.getBasicBlock())
}

private predicate flowsFromVar(LocalVariable v, Expr src) {
  src.getEnclosingFunction() = v.getFunction() and
  (
    rootedAt(src, v)
    or
    exists(VariableAccess va |
      va.getTarget() = v and DataFlow::localExprFlow(va, src) and
      not exists(AssignExpr a | a.getLValue() = va) and
      not killBefore(v, va) and not killedDominating(v, va))
  )
}

private predicate derefSite(Expr source, Expr sink) {
  evaluated(sink) and
  exists(LocalVariable v |
    uninitReaches(v, sink) and
    (
      exists(PointerDereferenceExpr pde |
        sink = pde and source = pde.getOperand() and flowsFromVar(v, source))
      or
      exists(PointerFieldAccess pfa |
        sink = pfa and source = pfa.getQualifier() and flowsFromVar(v, source))
      or
      exists(ArrayExpr ae |
        sink = ae and source = ae.getArrayBase() and
        source.getType().getUnspecifiedType() instanceof PointerType and
        flowsFromVar(v, source))
    ))
}

private predicate freeSite(Expr source, Expr sink) {
  evaluated(sink) and
  exists(LocalVariable v, FunctionCall call |
    uninitReaches(v, sink) and sink = call and
    call.getTarget().getName() in ["free", "realloc"] and
    source = call.getArgument(0) and flowsFromVar(v, source))
}

private predicate argSite(Expr source, Expr sink) {
  evaluated(sink) and
  exists(LocalVariable v, FunctionCall call, Expr arg |
    uninitReaches(v, sink) and sink = call and
    call.getTarget().getName() in [
      "strlen", "memcpy", "memmove", "memset", "strcpy",
      "strncpy", "strcmp", "strncmp", "memcmp"] and
    arg = call.getAnArgument() and source = arg and flowsFromVar(v, arg))
}

private predicate contractSite(Expr source, Expr sink) {
  evaluated(sink) and
  exists(LocalVariable v, FunctionCall call, int idx |
    uninitReaches(v, sink) and sink = call and
    (customFreeCall(call, idx) or customReallocCall(call, idx)) and
    source = call.getArgument(idx) and flowsFromVar(v, source))
}

predicate site(Expr source, Expr sink, string slot) {
  source.getEnclosingFunction() = sink.getEnclosingFunction() and
  (
    (slot = "std_uninit_deref" and derefSite(source, sink))
    or
    (slot = "std_uninit_free" and freeSite(source, sink))
    or
    (slot = "std_uninit_arg" and argSite(source, sink))
    or
    (slot = "contract_uninit_free" and contractSite(source, sink))
  )
}

predicate alert(Expr source, Expr sink) {
  exists(string slot | site(source, sink, slot))
}

predicate gap(Expr source, Expr sink) { none() }
