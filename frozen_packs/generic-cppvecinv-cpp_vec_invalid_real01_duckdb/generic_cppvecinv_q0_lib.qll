import cpp
import generic_cppvecinv_contract
import semmle.code.cpp.controlflow.Dominance

private predicate isUserFunction(Function f) {
  f.getFile().getRelativePath() != "" and
  not f.getFile().getRelativePath().matches("/usr/%")
}

private predicate isVectorType(Type t) {
  exists(Class c |
    c = t.getUnderlyingType().getUnspecifiedType().(Class) and
    (c.hasQualifiedName("std", "vector") or c.getSimpleName() = "vector")
  )
}

private predicate isVectorExpr(Expr e) {
  isVectorType(e.getType())
}

private predicate vectorElementAccess(Expr e, Expr vec) {
  exists(OverloadedArrayExpr a |
    a = e and
    vec = a.getQualifier() and
    isVectorExpr(vec)
  )
  or
  exists(FunctionCall c |
    c = e and
    c.getTarget().getName() in ["front", "back", "at"] and
    vec = c.getQualifier() and
    isVectorExpr(vec)
  )
}

private predicate vectorMutator(FunctionCall c) {
  exists(string nm |
    nm = c.getTarget().getName() and
    nm in ["push_back", "emplace_back", "insert", "resize", "reserve", "clear", "assign"] and
    isVectorExpr(c.getQualifier())
  )
}

private predicate pointerCapture(Expr src, Expr vec) {
  exists(AddressOfExpr a |
    a = src and
    exists(Expr elem |
      vectorElementAccess(elem, vec) and
      elem = a.getOperand()
    )
  )
  or
  exists(FunctionCall c |
    c = src and
    c.getTarget().getName() = "data" and
    vec = c.getQualifier() and
    isVectorExpr(vec)
  )
}

private predicate referenceCapture(Expr src, Expr vec) {
  vectorElementAccess(src, vec)
}

private predicate aliasCapture(Variable var, Expr src, Expr vec, string slot) {
  exists(Expr init |
    init = var.getInitializer().getExpr().getUnconverted() and
    src = init and
    (
      slot = "vec_ptr_invalidation" and
      var.getType() instanceof PointerType and
      pointerCapture(src, vec)
      or
      slot = "vec_ref_invalidation" and
      var.getType() instanceof ReferenceType and
      referenceCapture(src, vec)
    )
  )
}

private BasicBlock blockOf(Expr e) {
  exists(int i | result.getNode(i) = e)
}

private predicate exprBefore(Expr a, Expr b) {
  exists(BasicBlock ba, BasicBlock bb |
    ba = blockOf(a) and
    bb = blockOf(b) and
    a.getEnclosingFunction() = b.getEnclosingFunction() and
    (
      ba = bb and
      exists(int i, int j |
        ba.getNode(i) = a and
        ba.getNode(j) = b and
        i < j
      )
      or
      ba != bb and bbDominates(ba, bb)
    )
  )
}

private predicate contractVectorArg(FunctionCall call, int idx, Expr vec) {
  customVecMutateCall(call, idx) and
  exists(Expr arg |
    arg = call.getArgument(idx).getUnconverted() and
    (
      vec = arg and isVectorExpr(vec)
      or
      exists(AddressOfExpr a |
        a = arg and
        vec = a.getOperand() and
        isVectorExpr(vec)
      )
    )
  )
}

private Variable resolvedVectorVar(Expr e) {
  result = e.(VariableAccess).getTarget()
  or
  exists(AddressOfExpr a |
    a = e and
    result = a.getOperand().(VariableAccess).getTarget()
  )
}

private predicate sameVector(Expr a, Expr b) {
  resolvedVectorVar(a) = resolvedVectorVar(b)
}

private predicate siteFor(Variable var, Expr source, Expr sink, string slot) {
  exists(Expr vec, string baseSlot |
    aliasCapture(var, source, vec, baseSlot) and
    (
      exists(FunctionCall c |
        c = sink and
        vectorMutator(c) and
        sameVector(vec, c.getQualifier()) and
        slot = baseSlot
      )
      or
      exists(FunctionCall c, int idx, Expr cvec |
        c = sink and
        contractVectorArg(c, idx, cvec) and
        sameVector(vec, cvec) and
        slot = "contract_vec_mutate"
      )
    ) and
    source.getEnclosingFunction() = sink.getEnclosingFunction() and
    isUserFunction(source.getEnclosingFunction()) and
    exprBefore(source, sink)
  )
}

private predicate guarded(Variable var, Expr source, Expr sink) {
  exists(Assignment a, VariableAccess lhs |
    lhs = a.getLValue() and
    lhs.getTarget() = var and
    exprBefore(source, a) and
    exprBefore(a, sink)
  )
}

predicate site(Expr source, Expr sink, string slot) {
  exists(Variable var | siteFor(var, source, sink, slot))
}

predicate alert(Expr source, Expr sink) {
  exists(Variable var, string slot |
    siteFor(var, source, sink, slot) and
    not guarded(var, source, sink)
  )
}

predicate gap(Expr source, Expr sink) {
  exists(Variable var, string slot |
    siteFor(var, source, sink, slot) and
    guarded(var, source, sink)
  )
}
