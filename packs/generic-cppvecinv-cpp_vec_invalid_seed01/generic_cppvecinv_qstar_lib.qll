import cpp
import generic_cppvecinv_contract
import semmle.code.cpp.controlflow.Dominance

private predicate userFunction(Function f) {
  f.getFile().getRelativePath() != "" and
  not f.getFile().getRelativePath().matches("/usr/%")
}

private predicate isVectorVar(Variable v) {
  exists(Type t | t = v.getType().getUnderlyingType().getUnspecifiedType() |
    exists(Class c | c = t and (c.hasQualifiedName("std", "vector") or c.getSimpleName() = "vector"))
  )
}

private predicate exprVectorVar(Expr e, Variable v) {
  exists(VariableAccess va | va = e.getUnconverted() and v = va.getTarget() and isVectorVar(v))
}

private predicate vectorElementAccess(Expr e, Variable v) {
  exists(OverloadedArrayExpr oa | oa = e.getUnconverted() and exprVectorVar(oa.getQualifier(), v))
  or
  exists(FunctionCall m |
    m = e.getUnconverted() and
    (m.getTarget().getName() = "front" or m.getTarget().getName() = "back" or m.getTarget().getName() = "at") and
    exprVectorVar(m.getQualifier(), v)
  )
}

private predicate refCapture(Expr source, LocalScopeVariable refVar, Variable vecVar) {
  refVar.getType() instanceof ReferenceType and
  exists(Expr init |
    init = refVar.getInitializer().getExpr().getUnconverted() and
    vectorElementAccess(init, vecVar) and
    source = init
  )
}

private predicate ptrCapture(Expr source, LocalScopeVariable ptrVar, Variable vecVar) {
  ptrVar.getType() instanceof PointerType and
  exists(Expr init |
    init = ptrVar.getInitializer().getExpr().getUnconverted() and
    (
      exists(FunctionCall m |
        m = init and
        m.getTarget().getName() = "data" and
        exprVectorVar(m.getQualifier(), vecVar)
      )
      or
      exists(AddressOfExpr a |
        a = init and
        vectorElementAccess(a.getOperand().getUnconverted(), vecVar)
      )
    ) and
    source = init
  )
}

private predicate capturedElement(Expr source, LocalScopeVariable elemVar, Variable vecVar) {
  refCapture(source, elemVar, vecVar) or ptrCapture(source, elemVar, vecVar)
}

private predicate refRead(Expr sink, LocalScopeVariable refVar) {
  exists(VariableAccess va |
    va = sink and
    va.getTarget() = refVar and
    not exists(Assignment a | a.getLValue().getUnconverted() = va)
  )
  or
  exists(ReferenceDereferenceExpr r |
    r = sink and
    exists(VariableAccess va | va = r.getExpr() and va.getTarget() = refVar)
  )
}

private predicate ptrRead(Expr sink, LocalScopeVariable ptrVar) {
  exists(PointerDereferenceExpr pd |
    pd = sink and
    exists(VariableAccess va | va = pd.getOperand().getUnconverted() and va.getTarget() = ptrVar)
  )
  or
  exists(ArrayExpr ae |
    ae = sink and
    exists(VariableAccess va | va = ae.getArrayBase().getUnconverted() and va.getTarget() = ptrVar)
  )
  or
  exists(PointerFieldAccess pfa |
    pfa = sink and
    exists(VariableAccess va | va = pfa.getQualifier().getUnconverted() and va.getTarget() = ptrVar)
  )
}

private predicate readElement(Expr sink, LocalScopeVariable elemVar) {
  refRead(sink, elemVar) or ptrRead(sink, elemVar)
}

private predicate builtinVectorMutatorCall(FunctionCall call, Variable v) {
  exists(string nm |
    (
      nm = "push_back" or
      nm = "emplace_back" or
      nm = "insert" or
      nm = "resize" or
      nm = "reserve" or
      nm = "clear" or
      nm = "assign"
    ) and
    call.getTarget().getName() = nm and
    exprVectorVar(call.getQualifier(), v)
  )
}

private predicate contractArgVector(Expr arg, Variable v) {
  exists(VariableAccess va |
    va = arg.getUnconverted() and
    v = va.getTarget() and
    isVectorVar(v)
  )
  or
  exists(AddressOfExpr a |
    a = arg.getUnconverted() and
    exists(VariableAccess va |
      va = a.getOperand().getUnconverted() and
      v = va.getTarget() and
      isVectorVar(v)
    )
  )
}

private predicate contractVectorMutatorCall(FunctionCall call, Variable v) {
  exists(int ai |
    customVecMutateCall(call, ai) and
    contractArgVector(call.getArgument(ai), v)
  )
}

private predicate sameBlockBefore(Expr a, Expr b) {
  exists(BasicBlock bb, int i, int j |
    bb = a.getBasicBlock() and
    bb = b.getBasicBlock() and
    bb.getNode(i) = a and
    bb.getNode(j) = b and
    i < j
  )
}

private predicate blockReaches(BasicBlock fromBB, BasicBlock toBB) {
  fromBB.getEnclosingFunction() = toBB.getEnclosingFunction() and
  (
    fromBB.getASuccessor() = toBB
    or
    exists(BasicBlock mid |
      fromBB.getASuccessor() = mid and
      blockReaches(mid, toBB)
    )
  )
}

private predicate blockReachesAvoiding(BasicBlock fromBB, BasicBlock avoidBB, BasicBlock toBB) {
  fromBB.getEnclosingFunction() = toBB.getEnclosingFunction() and
  toBB != avoidBB and
  (
    fromBB.getASuccessor() = toBB
    or
    exists(BasicBlock mid |
      fromBB.getASuccessor() = mid and
      mid != avoidBB and
      blockReachesAvoiding(mid, avoidBB, toBB)
    )
  )
}

private predicate blockOrder(BasicBlock aBB, Expr a, BasicBlock bBB, Expr b) {
  aBB = a.getBasicBlock() and
  bBB = b.getBasicBlock() and
  aBB.getEnclosingFunction() = bBB.getEnclosingFunction() and
  (
    (aBB = bBB and sameBlockBefore(a, b))
    or
    (aBB != bBB and blockReaches(aBB, bBB))
  )
}

private predicate mutationBeforeSink(BasicBlock cBB, Expr call, BasicBlock kBB, Expr sink, BasicBlock sBB, Expr source) {
  cBB = call.getBasicBlock() and
  kBB = sink.getBasicBlock() and
  sBB = source.getBasicBlock() and
  (
    (cBB = kBB and sameBlockBefore(call, sink))
    or
    (cBB != kBB and blockReachesAvoiding(cBB, sBB, kBB))
  )
}

private predicate reboundBetween(LocalScopeVariable ptrVar, BasicBlock cBB, Expr call, BasicBlock kBB, Expr sink) {
  exists(Assignment a, VariableAccess va, BasicBlock aBB |
    va = a.getLValue().getUnconverted() and
    va.getTarget() = ptrVar and
    aBB = a.getBasicBlock() and
    blockOrder(cBB, call, aBB, a) and
    blockOrder(aBB, a, kBB, sink)
  )
}

private predicate candidateSite(Expr source, Expr sink, Variable vecVar, LocalScopeVariable elemVar, FunctionCall call) {
  exists(Function f, BasicBlock sBB, BasicBlock cBB, BasicBlock kBB |
    f = source.getEnclosingFunction() and
    f = sink.getEnclosingFunction() and
    f = call.getEnclosingFunction() and
    userFunction(f) and
    capturedElement(source, elemVar, vecVar) and
    (
      builtinVectorMutatorCall(call, vecVar)
      or
      contractVectorMutatorCall(call, vecVar)
    ) and
    readElement(sink, elemVar) and
    sBB = source.getBasicBlock() and
    cBB = call.getBasicBlock() and
    kBB = sink.getBasicBlock() and
    blockOrder(sBB, source, cBB, call) and
    mutationBeforeSink(cBB, call, kBB, sink, sBB, source)
  )
}

private predicate invalidationCandidate(Expr source, Expr sink, string slot) {
  exists(Variable vecVar, LocalScopeVariable elemVar, FunctionCall call,
         BasicBlock cBB, BasicBlock kBB |
    candidateSite(source, sink, vecVar, elemVar, call) and
    cBB = call.getBasicBlock() and
    kBB = sink.getBasicBlock() and
    (
      (builtinVectorMutatorCall(call, vecVar) and
        (
          (slot = "vec_ref_invalidation" and elemVar.getType() instanceof ReferenceType)
          or
          (slot = "vec_ptr_invalidation" and elemVar.getType() instanceof PointerType and
            not reboundBetween(elemVar, cBB, call, kBB, sink))
        )
      )
      or
      (contractVectorMutatorCall(call, vecVar) and
        slot = "contract_vec_mutate" and
        (
          elemVar.getType() instanceof ReferenceType
          or
          (elemVar.getType() instanceof PointerType and
            not reboundBetween(elemVar, cBB, call, kBB, sink))
        )
      )
    )
  )
}

predicate site(Expr source, Expr sink, string slot) {
  invalidationCandidate(source, sink, slot)
}

predicate alert(Expr source, Expr sink) {
  site(source, sink, _)
}

predicate gap(Expr source, Expr sink) {
  none()
}
