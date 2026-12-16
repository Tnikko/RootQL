import cpp
import generic_uninitptr_contract
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import semmle.code.cpp.controlflow.Dominance
import semmle.code.cpp.controlflow.Nullness

private predicate unevaluated(Expr e) {
  exists(Expr anc |
    anc.getAChild*() = e and
    (anc instanceof SizeofOperator or anc instanceof AlignofOperator)
  )
}

private predicate qualifyingPtr(LocalVariable v) {
  v.getType().getUnspecifiedType() instanceof PointerType and
  not v.getType().getUnspecifiedType() instanceof FunctionPointerType and
  not v.hasInitializer() and
  not v.isStatic() and
  not v.isThreadLocal() and
  not v.hasSpecifier("extern")
}

private predicate killExpr(LocalVariable v, Expr kill) {
  exists(AssignExpr a |
    a.getLValue().(VariableAccess).getTarget() = v and kill = a
  )
  or
  exists(AddressOfExpr ao |
    ao.getOperand().(VariableAccess).getTarget() = v and
    not unevaluated(ao) and kill = ao
  )
}

private predicate beforeInBlock(Expr e1, Expr e2) {
  exists(BasicBlock bb, int p1, int p2 |
    bb = e1.getBasicBlock() and
    bb = e2.getBasicBlock() and
    bb.getNode(p1) = e1.getUnconverted() and
    bb.getNode(p2) = e2.getUnconverted() and
    p1 < p2
  )
}

private predicate reachesBefore(Expr e1, Expr e2) {
  exists(BasicBlock b1, BasicBlock b2 |
    b1 = e1.getBasicBlock() and b2 = e2.getBasicBlock() |
    (b1 != b2 and bbDominates(b1, b2)) or
    (b1 = b2 and beforeInBlock(e1, e2))
  )
}

private predicate uninitAccess(Expr src, LocalVariable v) {
  src instanceof VariableAccess and
  src.(VariableAccess).getTarget() = v and
  qualifyingPtr(v) and
  not exists(Expr kill | killExpr(v, kill) and reachesBefore(kill, src))
}

private predicate stdArgName(string name) {
  name in ["strlen", "memcpy", "memmove", "memset", "strcpy", "strncpy", "strcmp", "strncmp", "memcmp"]
}

predicate site(Expr source, Expr sink, string slot) {
  exists(LocalVariable v |
    uninitAccess(source, v) and
    source.getEnclosingFunction() = sink.getEnclosingFunction() and
    (
      exists(PointerDereferenceExpr pd |
        sink = pd and source = pd.getOperand() and slot = "std_uninit_deref"
      )
      or
      exists(PointerFieldAccess pfa |
        sink = pfa and source = pfa.getQualifier() and slot = "std_uninit_deref"
      )
      or
      exists(ArrayExpr ae |
        sink = ae and source = ae.getArrayBase() and
        ae.getArrayBase().getType().getUnspecifiedType() instanceof PointerType and
        slot = "std_uninit_deref"
      )
      or
      exists(FunctionCall fc |
        sink = fc and
        (
          (fc.getTarget().getName() = "free" and source = fc.getArgument(0) and slot = "std_uninit_free")
          or
          (fc.getTarget().getName() = "realloc" and source = fc.getArgument(0) and slot = "std_uninit_free")
          or
          (stdArgName(fc.getTarget().getName()) and exists(int i | source = fc.getArgument(i)) and slot = "std_uninit_arg")
          or
          exists(int i | customFreeCall(fc, i) and source = fc.getArgument(i) and slot = "contract_uninit_free")
          or
          exists(int i | customReallocCall(fc, i) and source = fc.getArgument(i) and slot = "contract_uninit_free")
        )
      )
    )
  )
}

predicate alert(Expr source, Expr sink) {
  exists(string slot | site(source, sink, slot))
}

predicate gap(Expr source, Expr sink) {
  1 = 0
}
