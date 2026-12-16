import cpp
import generic_cppptruaf_contract
import semmle.code.cpp.controlflow.Dominance

private Class underlyingClass(Type t) {
  result = t.getUnderlyingType().getUnspecifiedType().(Class)
}

private predicate isUniquePtrType(Type t) {
  exists(Class c | c = underlyingClass(t) |
    c.hasQualifiedName("std", "unique_ptr") or
    c.getName().matches("unique_ptr%")
  )
  or
  t.toString().matches("%unique_ptr%")
  or
  t.getUnderlyingType().toString().matches("%unique_ptr%")
}

private predicate uniquePtrVar(Variable v) {
  isUniquePtrType(v.getType())
}

private predicate isGetCall(FunctionCall fc) {
  fc.getTarget().getName() = "get" and
  isUniquePtrType(fc.getQualifier().getType())
}

private predicate isResetCall(FunctionCall fc) {
  fc.getTarget().getName() = "reset" and
  isUniquePtrType(fc.getQualifier().getType())
}

private predicate exprRefersToVariable(Expr e, Variable v) {
  exists(VariableAccess va |
    (va = e or va = e.getAChild+()) and
    va.getTarget() = v
  )
  or
  exists(FieldAccess fa |
    (fa = e or fa = e.getAChild+()) and
    fa.getTarget() = v
  )
  or
  exists(PointerFieldAccess pfa |
    (pfa = e or pfa = e.getAChild+()) and
    pfa.getTarget() = v
  )
}

private predicate rawFromGet(Variable raw, Variable owner, FunctionCall g) {
  isGetCall(g) and
  uniquePtrVar(owner) and
  exprRefersToVariable(g.getQualifier(), owner) and
  (
    raw.getInitializer().getExpr() = g
    or
    exists(AssignExpr a |
      a.getRValue().getAChild*() = g and
      exprRefersToVariable(a.getLValue(), raw)
    )
  )
}

private predicate rawUse(Expr use, Variable raw) {
  exists(PointerDereferenceExpr pd |
    pd = use and
    exprRefersToVariable(pd.getOperand(), raw)
  )
  or
  exists(PointerFieldAccess pfa |
    pfa = use and
    exprRefersToVariable(pfa.getQualifier(), raw)
  )
}

private predicate resetOrReassign(Expr kill, Variable owner) {
  exists(FunctionCall r |
    isResetCall(r) and
    exprRefersToVariable(r.getQualifier(), owner) and
    kill = r
  )
  or
  exists(AssignExpr a |
    exprRefersToVariable(a.getLValue(), owner) and
    kill = a
  )
  or
  exists(FunctionCall op |
    (op.getTarget().getName() = "operator=" or op.getTarget().getName().matches("operator%=")) and
    exprRefersToVariable(op.getQualifier(), owner) and
    kill = op
  )
}

private predicate moveCallForOwner(Expr e, Variable owner) {
  exists(FunctionCall mv |
    (e = mv or e.getAChild+() = mv) and
    (mv.getTarget().hasQualifiedName("std", "move") or
     mv.getTarget().getName() = "move" or
     mv.getTarget().getName().matches("move%")) and
    exprRefersToVariable(mv.getArgument(0), owner)
  )
}

private predicate byValueMove(Expr kill, Variable owner) {
  exists(FunctionCall lock, int idx |
    kill = lock and
    exists(Parameter p | p = lock.getTarget().getParameter(idx) |
      (isUniquePtrType(p.getType()) or p.getType().toString().matches("%unique_ptr%")) and
      not p.getType() instanceof ReferenceType
    ) and
    moveCallForOwner(lock.getArgument(idx), owner)
  )
}

private predicate contractInvalidate(Expr kill, Variable owner) {
  exists(FunctionCall call, int idx |
    customOwnerInvalidateCall(call, idx) and
    (idx >= 0 or idx < 0) and
    kill = call and
    (
      exprRefersToVariable(call.getQualifier(), owner)
      or
      exists(int i | exprRefersToVariable(call.getArgument(i), owner))
    )
  )
}

private predicate blockReaches(Function f, BasicBlock b1, BasicBlock b2) {
  b1.getEnclosingFunction() = f and
  b2.getEnclosingFunction() = f and
  (
    b1 = b2
    or
    blockReaches(f, b1.getASuccessor(), b2)
  )
}

private predicate exprPrecedes(Expr e1, Expr e2) {
  exists(Function f |
    f = e1.getEnclosingFunction() and
    f = e2.getEnclosingFunction() and
    exists(BasicBlock b1, BasicBlock b2 |
      b1 = e1.getBasicBlock() and
      b2 = e2.getBasicBlock() |
      (b1 = b2 and
        exists(int i, int j |
          b1.getNode(i) = e1 and
          b1.getNode(j) = e2 and
          i < j
        ))
      or
      (b1 != b2 and blockReaches(f, b1, b2))
    )
  )
}

private predicate rawReboundBetween(Variable raw, Expr kill, Expr sink) {
  exists(AssignExpr a, VariableAccess lhs |
    lhs = a.getLValue().(VariableAccess) and
    lhs.getTarget() = raw and
    exprPrecedes(kill, a) and
    exprPrecedes(a, sink)
  )
}

predicate site(Expr source, Expr sink, string slot) {
  exists(Function f, Variable raw, Variable owner, FunctionCall g |
    f = g.getEnclosingFunction() and
    f = sink.getEnclosingFunction() and
    f.getFile().getRelativePath() != "" and
    not f.getFile().getRelativePath().matches("/usr/%") and
    rawFromGet(raw, owner, g) and
    source = g and
    rawUse(sink, raw) and
    (
      exists(Expr kill |
        resetOrReassign(kill, owner) and
        kill.getEnclosingFunction() = f and
        slot = "owner_reset_or_reassign" and
        exprPrecedes(source, kill) and
        exprPrecedes(kill, sink) and
        not rawReboundBetween(raw, kill, sink)
      )
      or
      exists(Expr kill |
        byValueMove(kill, owner) and
        kill.getEnclosingFunction() = f and
        slot = "owner_by_value_move" and
        exprPrecedes(source, kill) and
        exprPrecedes(kill, sink) and
        not rawReboundBetween(raw, kill, sink)
      )
      or
      exists(Expr kill |
        contractInvalidate(kill, owner) and
        kill.getEnclosingFunction() = f and
        slot = "contract_owner_invalidate" and
        exprPrecedes(source, kill) and
        exprPrecedes(kill, sink) and
        not rawReboundBetween(raw, kill, sink)
      )
    )
  )
}

predicate alert(Expr source, Expr sink) {
  exists(string slot | site(source, sink, slot))
}

predicate gap(Expr source, Expr sink) {
  exists(string slot | site(source, sink, slot)) and
  not alert(source, sink)
}
