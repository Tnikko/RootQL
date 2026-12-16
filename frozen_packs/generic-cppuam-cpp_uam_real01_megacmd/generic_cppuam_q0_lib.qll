import cpp
import generic_cppuam_contract
import semmle.code.cpp.controlflow.Dominance

private predicate userFunc(Function fn) {
  fn.getFile().getRelativePath() != "" and
  not fn.getFile().getRelativePath().matches("/usr/%")
}

private predicate uniquePtrType(Type ty) {
  ty.getUnderlyingType().getUnspecifiedType().(Class).hasQualifiedName("std", "unique_ptr")
}

private predicate accessVar(Expr ex, Variable v) {
  ex.(VariableAccess).getTarget() = v
}

private predicate moveVar(FunctionCall m, Variable v) {
  m.getTarget().hasQualifiedName("std", "move") and
  accessVar(m.getArgument(0), v)
}

private predicate derefOfVar(Variable v, Expr snk) {
  exists(PointerFieldAccess pfa, FunctionCall op |
    snk = pfa and
    op = pfa.getQualifier() and
    op.getTarget().getName() = "operator->" and
    op.getTarget().getDeclaringType().getUnspecifiedType().(Class).hasQualifiedName("std", "unique_ptr") and
    accessVar(op.getQualifier(), v)
  )
  or
  exists(PointerFieldAccess pfa |
    snk = pfa and accessVar(pfa.getQualifier(), v)
  )
  or
  exists(FunctionCall op |
    snk = op and
    op.getTarget().getName() = "operator*" and
    op.getTarget().getDeclaringType().getUnspecifiedType().(Class).hasQualifiedName("std", "unique_ptr") and
    accessVar(op.getQualifier(), v)
  )
}

private predicate byValueUniquePtrParam(FunctionCall c, int idx) {
  exists(Parameter p |
    p = c.getTarget().getParameter(idx) and
    uniquePtrType(p.getType()) and
    not p.getType() instanceof ReferenceType
  )
}

private predicate argMoveOrAccess(Expr ex, Variable v) {
  accessVar(ex, v)
  or
  exists(FunctionCall m | ex = m and moveVar(m, v))
}

private predicate siteCandidate(Expr src, Expr snk, string slotName) {
  exists(FunctionCall m, Variable v |
    moveVar(m, v) and
    uniquePtrType(v.getType()) and
    derefOfVar(v, snk) and
    src = m and
    slotName = "std_move_transfer"
  )
  or
  exists(FunctionCall m, Variable v, FunctionCall outer, int idx |
    moveVar(m, v) and
    uniquePtrType(v.getType()) and
    outer.getArgument(idx) = m and
    byValueUniquePtrParam(outer, idx) and
    derefOfVar(v, snk) and
    src = outer and
    slotName = "by_value_move_call"
  )
  or
  exists(FunctionCall c, int idx, Variable v |
    customMoveConsumeCall(c, idx) and
    argMoveOrAccess(c.getArgument(idx), v) and
    uniquePtrType(v.getType()) and
    derefOfVar(v, snk) and
    src = c and
    slotName = "contract_move_consume"
  )
}

predicate site(Expr src, Expr snk, string slotName) {
  siteCandidate(src, snk, slotName) and
  src.getEnclosingFunction() = snk.getEnclosingFunction() and
  userFunc(src.getEnclosingFunction())
}

predicate alert(Expr src, Expr snk) {
  site(src, snk, _) and
  exists(BasicBlock ba, BasicBlock bb |
    ba = src.getBasicBlock() and
    bb = snk.getBasicBlock() and
    (
      ba = bb and
      exists(int pa, int pb |
        ba.getNode(pa) = src and ba.getNode(pb) = snk and pa < pb
      )
      or
      ba != bb and bbDominates(ba, bb)
    )
  )
}

predicate gap(Expr src, Expr snk) {
  site(src, snk, _) and
  not alert(src, snk)
}
