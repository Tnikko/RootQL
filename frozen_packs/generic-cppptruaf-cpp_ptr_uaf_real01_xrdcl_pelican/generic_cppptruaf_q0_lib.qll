import cpp
import generic_cppptruaf_contract
import semmle.code.cpp.controlflow.Dominance

/** Strip references, qualifiers and typedefs, then interpret as a Class. */
private Class underlyingClass(Type t) {
  result = t.getUnderlyingType().getUnspecifiedType()
}

private predicate isUniquePtrType(Type t) {
  exists(Class c | c = underlyingClass(t) |
    c.hasQualifiedName("std", "unique_ptr") or
    c.getName().matches("unique_ptr<%")
  )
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

/** A raw pointer obtained from owner.get() and stored into a local variable raw. */
private predicate rawFromGet(Variable raw, Variable owner, FunctionCall g) {
  isGetCall(g) and
  uniquePtrVar(owner) and
  exists(VariableAccess q | q = g.getQualifier() and q.getTarget() = owner) and
  raw.getInitializer().getExpr() = g
}

/** Uses of the escaped raw pointer: *raw or raw->field. */
private predicate rawUse(Expr use, Variable raw) {
  exists(PointerDereferenceExpr pd |
    pd = use and
    pd.getOperand().(VariableAccess).getTarget() = raw
  )
  or
  exists(PointerFieldAccess pfa |
    pfa = use and
    pfa.getQualifier().(VariableAccess).getTarget() = raw
  )
}

private predicate resetOrReassign(Expr kill, Variable owner) {
  exists(FunctionCall r |
    isResetCall(r) and
    r.getQualifier().(VariableAccess).getTarget() = owner and
    kill = r
  )
  or
  exists(Assignment a, VariableAccess lhs |
    lhs = a.getLValue() and
    lhs.getTarget() = owner and
    kill = a
  )
}

private predicate byValueMove(Expr kill, Variable owner) {
  exists(FunctionCall lock, FunctionCall mv, Parameter p, int idx |
    mv.getTarget().hasQualifiedName("std", "move") and
    exists(VariableAccess va | va = mv.getArgument(0) and va.getTarget() = owner) and
    lock.getArgument(idx) = mv and
    p = lock.getTarget().getParameter(idx) and
    isUniquePtrType(p.getType()) and
    not p.getType() instanceof ReferenceType and
    kill = mv
  )
}

private predicate contractInvalidate(Expr kill, Variable owner) {
  exists(FunctionCall call, int idx |
    customOwnerInvalidateCall(call, idx) and
    call.getArgument(idx).(VariableAccess).getTarget() = owner and
    kill = call
  )
}

/** Basic-block reachability anchored to a single enclosing function (recursive, no +). */
private predicate blockReaches(BasicBlock b1, BasicBlock b2) {
  b1.getEnclosingFunction() = b2.getEnclosingFunction() and
  (
    b1 = b2
    or
    blockReaches(b1.getASuccessor(), b2)
  )
}

/** Control-flow ordering between two expressions in the same function. */
private predicate exprPrecedes(Expr e1, Expr e2) {
  exists(Function f |
    f = e1.getEnclosingFunction() and
    f = e2.getEnclosingFunction() and
    exists(BasicBlock b1, BasicBlock b2 |
      b1 = e1.getBasicBlock() and b2 = e2.getBasicBlock() |
      (b1 = b2 and
        exists(int i, int j | b1.getNode(i) = e1 and b1.getNode(j) = e2 and i < j))
      or
      (b1 != b2 and blockReaches(b1, b2))
    )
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
        exprPrecedes(source, kill) and exprPrecedes(kill, sink))
      or
      exists(Expr kill |
        byValueMove(kill, owner) and
        kill.getEnclosingFunction() = f and
        slot = "owner_by_value_move" and
        exprPrecedes(source, kill) and exprPrecedes(kill, sink))
      or
      exists(Expr kill |
        contractInvalidate(kill, owner) and
        kill.getEnclosingFunction() = f and
        slot = "contract_owner_invalidate" and
        exprPrecedes(source, kill) and exprPrecedes(kill, sink))
    )
  )
}

predicate alert(Expr source, Expr sink) {
  exists(string slot |
    site(source, sink, slot) and
    (slot = "owner_reset_or_reassign" or slot = "owner_by_value_move") and
    sink instanceof PointerDereferenceExpr
  )
}

predicate gap(Expr source, Expr sink) {
  exists(string slot |
    site(source, sink, slot) and
    not alert(source, sink)
  )
}