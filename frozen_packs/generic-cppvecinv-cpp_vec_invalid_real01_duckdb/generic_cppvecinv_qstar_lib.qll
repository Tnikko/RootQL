import cpp
import generic_cppvecinv_contract
import semmle.code.cpp.controlflow.Dominance

private predicate isUserFunction(Function fn) {
  fn.getFile().getRelativePath() != "" and
  not fn.getFile().getRelativePath().matches("/usr/%")
}

private predicate isVectorType(Type typ) {
  exists(Class cls |
    cls = typ.getUnderlyingType().getUnspecifiedType().(Class) and
    (cls.hasQualifiedName("std", "vector") or cls.getSimpleName() = "vector")
  )
}

private predicate isVectorExpr(Expr expr) {
  isVectorType(expr.getType())
}

private predicate vectorElementAccess(Expr elem, Expr vec) {
  exists(OverloadedArrayExpr arr |
    arr = elem and
    vec = arr.getQualifier() and
    isVectorExpr(vec)
  )
  or
  exists(FunctionCall call |
    call = elem and
    call.getTarget().getName() in ["front", "back", "at"] and
    vec = call.getQualifier() and
    isVectorExpr(vec)
  )
}

private predicate vectorMutator(FunctionCall call) {
  exists(string nm |
    nm = call.getTarget().getName() and
    nm in ["push_back", "emplace_back", "insert", "resize", "reserve", "clear", "assign"] and
    isVectorExpr(call.getQualifier())
  )
}

private predicate pointerCapture(Expr source, Expr vec) {
  exists(AddressOfExpr addr |
    addr = source and
    exists(Expr elem |
      vectorElementAccess(elem, vec) and
      elem = addr.getOperand()
    )
  )
  or
  exists(FunctionCall call |
    call = source and
    call.getTarget().getName() = "data" and
    vec = call.getQualifier() and
    isVectorExpr(vec)
  )
}

private predicate referenceCapture(Expr source, Expr vec) {
  vectorElementAccess(source, vec)
}

private predicate aliasCapture(Variable var, Expr source, Expr vec, string slot) {
  exists(Expr init |
    init = var.getInitializer().getExpr().getUnconverted() and
    source = init and
    (
      slot = "vec_ptr_invalidation" and
      var.getType() instanceof PointerType and
      pointerCapture(source, vec)
      or
      slot = "vec_ref_invalidation" and
      var.getType() instanceof ReferenceType and
      referenceCapture(source, vec)
    )
  )
}

private Variable resolveSimpleVector(Expr expr) {
  result = expr.(VariableAccess).getTarget()
}

private predicate sameObject(Expr objA, Expr objB) {
  exists(Variable varA, Variable varB |
    varA = objA.(VariableAccess).getTarget() and
    varB = objB.(VariableAccess).getTarget() and
    varA = varB
  )
  or
  (objA instanceof ThisExpr and objB instanceof ThisExpr)
  or
  exists(FieldAccess fldA, FieldAccess fldB |
    fldA = objA and
    fldB = objB and
    fldA.getTarget() = fldB.getTarget() and
    sameObject(fldA.getQualifier(), fldB.getQualifier())
  )
}

private predicate sameVector(Expr vecA, Expr vecB) {
  exists(Variable varA, Variable varB |
    varA = resolveSimpleVector(vecA) and
    varB = resolveSimpleVector(vecB) and
    varA = varB
  )
  or
  exists(FieldAccess fldA, FieldAccess fldB |
    fldA = vecA and
    fldB = vecB and
    fldA.getTarget() = fldB.getTarget() and
    sameObject(fldA.getQualifier(), fldB.getQualifier())
  )
}

private predicate aliasUse(Variable var, Expr sink) {
  exists(VariableAccess access | access.getTarget() = var |
    (
      var.getType() instanceof ReferenceType and
      sink = access and
      not exists(FieldAccess fld | fld.getQualifier() = access)
    )
    or
    exists(ReferenceDereferenceExpr deref |
      deref.getExpr() = access and
      sink = deref
    )
    or
    exists(FieldAccess fld |
      fld.getQualifier() = access and
      sink = fld
    )
  )
  or
  exists(PointerDereferenceExpr deref |
    deref.getOperand().(VariableAccess).getTarget() = var and
    sink = deref
  )
  or
  exists(ArrayExpr arr |
    arr.getArrayBase().(VariableAccess).getTarget() = var and
    sink = arr
  )
  or
  exists(PointerFieldAccess pfield |
    pfield.getQualifier().(VariableAccess).getTarget() = var and
    sink = pfield
  )
}

private BasicBlock blockOf(Expr expr) {
  exists(int pos | result.getNode(pos) = expr)
}

private predicate bbReaches(BasicBlock blkA, BasicBlock blkB) {
  exists(Function fn |
    blkA.getEnclosingFunction() = fn and
    blkB.getEnclosingFunction() = fn and
    (
      blkA.getASuccessor() = blkB
      or
      exists(BasicBlock mid |
        blkA.getASuccessor() = mid and
        bbReaches(mid, blkB)
      )
    )
  )
}

private predicate cfgBefore(Expr exprA, Expr exprB) {
  exists(BasicBlock blkA, BasicBlock blkB |
    blkA = blockOf(exprA) and
    blkB = blockOf(exprB) and
    exprA.getEnclosingFunction() = exprB.getEnclosingFunction() and
    (
      blkA = blkB and
      exists(int posA, int posB |
        blkA.getNode(posA) = exprA and
        blkA.getNode(posB) = exprB and
        posA < posB
      )
      or
      blkA != blkB and bbReaches(blkA, blkB)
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
      exists(AddressOfExpr addr |
        addr = arg and
        vec = addr.getOperand() and
        isVectorExpr(vec)
      )
    )
  )
}

private predicate stdMutationFor(Expr vec, Expr mut) {
  exists(FunctionCall call |
    call = mut and
    vectorMutator(call) and
    sameVector(vec, call.getQualifier())
  )
}

private predicate contractMutationFor(Expr vec, Expr mut) {
  exists(FunctionCall call, int idx, Expr callVec |
    call = mut and
    contractVectorArg(call, idx, callVec) and
    sameVector(vec, callVec)
  )
}

private predicate siteMutation(Variable var, Expr source, Expr sink, string slot, Expr mut) {
  exists(Expr vec, string baseSlot |
    aliasCapture(var, source, vec, baseSlot) and
    aliasUse(var, sink) and
    source.getEnclosingFunction() = sink.getEnclosingFunction() and
    isUserFunction(source.getEnclosingFunction()) and
    (
      stdMutationFor(vec, mut) and slot = baseSlot
      or
      contractMutationFor(vec, mut) and slot = "contract_vec_mutate"
    ) and
    cfgBefore(source, mut) and
    cfgBefore(mut, sink)
  )
}

private predicate rebindGuard(Variable var, Expr mut, Expr sink) {
  exists(Assignment assign, VariableAccess lhs |
    lhs = assign.getLValue() and
    lhs.getTarget() = var and
    cfgBefore(mut, assign) and
    cfgBefore(assign, sink)
  )
}

private predicate sourceReinitGuard(Variable var, Expr source, Expr mut, Expr sink) {
  cfgBefore(mut, source) and
  cfgBefore(source, sink)
}

private predicate guardedMutation(Variable var, Expr source, Expr mut, Expr sink) {
  exists(Expr vec, string baseSlot |
    aliasCapture(var, source, vec, baseSlot) and
    (
      rebindGuard(var, mut, sink)
      or
      sourceReinitGuard(var, source, mut, sink)
    )
  )
}

predicate site(Expr source, Expr sink, string slot) {
  exists(Variable var, Expr mut |
    siteMutation(var, source, sink, slot, mut)
  )
}

predicate alert(Expr source, Expr sink) {
  exists(Variable var, string slot, Expr mut |
    siteMutation(var, source, sink, slot, mut) and
    not guardedMutation(var, source, mut, sink)
  )
}

predicate gap(Expr source, Expr sink) {
  exists(Variable var, string slot |
    site(source, sink, slot) and
    not alert(source, sink)
  )
}
