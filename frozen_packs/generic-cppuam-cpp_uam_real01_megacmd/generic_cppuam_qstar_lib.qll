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
  exists(VariableAccess va |
    ex = va and
    va.getTarget() = v
  )
}

private predicate moveVar(FunctionCall m, Variable v) {
  m.getTarget().hasQualifiedName("std", "move") and
  accessVar(m.getArgument(0), v)
}

private predicate derefBase(Expr q, Variable v) {
  accessVar(q, v)
  or
  exists(FunctionCall op |
    q = op and
    op.getTarget().getName() = "operator->" and
    accessVar(op.getQualifier(), v)
  )
  or
  exists(FunctionCall op |
    q = op and
    op.getTarget().getName() = "operator*" and
    accessVar(op.getQualifier(), v)
  )
}

private predicate derefOfVar(Variable v, Expr snk) {
  exists(PointerFieldAccess pfa |
    snk = pfa and
    derefBase(pfa.getQualifier(), v)
  )
  or
  exists(FunctionAccess fa |
    snk = fa and
    derefBase(fa.getQualifier(), v)
  )
  or
  exists(FunctionCall op |
    snk = op and
    op.getTarget().getName() = "operator*" and
    accessVar(op.getQualifier(), v)
  )
  or
  exists(FunctionCall op |
    snk = op and
    op.getTarget().getName() = "operator->" and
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
  exists(FunctionCall m |
    ex = m and
    moveVar(m, v)
  )
}

private predicate reinitExpr(Variable v, Expr e) {
  exists(AssignExpr a |
    e = a and
    accessVar(a.getLValue(), v)
  )
  or
  exists(FunctionCall c |
    e = c and
    c.getTarget().getName() = "operator=" and
    accessVar(c.getQualifier(), v)
  )
  or
  exists(FunctionCall c |
    e = c and
    c.getTarget().getName() = "reset" and
    accessVar(c.getQualifier(), v)
  )
}

private predicate blockReaches(BasicBlock a, BasicBlock b) {
  exists(Function f |
    a.getEnclosingFunction() = f and
    b.getEnclosingFunction() = f and
    b = a.getASuccessor()
  )
  or
  exists(Function f, BasicBlock mid |
    a.getEnclosingFunction() = f and
    mid.getEnclosingFunction() = f and
    b.getEnclosingFunction() = f and
    blockReaches(a, mid) and
    b = mid.getASuccessor()
  )
}

private predicate blockReachesOrSame(BasicBlock a, BasicBlock b) {
  a = b or blockReaches(a, b)
}

private predicate afterInBlock(Expr first, Expr second) {
  exists(BasicBlock b, int p1, int p2 |
    b = first.getBasicBlock() and
    b = second.getBasicBlock() and
    b.getNode(p1) = first and
    b.getNode(p2) = second and
    p1 < p2
  )
  or
  exists(BasicBlock b, Location l1, Location l2 |
    b = first.getBasicBlock() and
    b = second.getBasicBlock() and
    l1 = first.getLocation() and
    l2 = second.getLocation() and
    (
      l1.getStartLine() < l2.getStartLine()
      or
      (l1.getStartLine() = l2.getStartLine() and
       l1.getStartColumn() < l2.getStartColumn())
    )
  )
}

private predicate reachable(Expr src, Expr snk) {
  afterInBlock(src, snk)
  or
  exists(BasicBlock a, BasicBlock b |
    a = src.getBasicBlock() and
    b = snk.getBasicBlock() and
    a != b and
    blockReaches(a, b)
  )
}

private predicate bbDominatesOrSame(BasicBlock dom, BasicBlock node) {
  dom = node or bbDominates(dom, node)
}

private predicate reinitBetween(Variable v, Expr src, Expr snk) {
  exists(Expr e |
    reinitExpr(v, e) and
    reachable(src, e) and
    reachable(e, snk)
  )
  or
  exists(Expr e, BasicBlock sb, BasicBlock eb, BasicBlock kb |
    sb = src.getBasicBlock() and
    eb = e.getBasicBlock() and
    kb = snk.getBasicBlock() and
    reinitExpr(v, e) and
    bbDominatesOrSame(sb, eb) and
    (
      (sb = eb and afterInBlock(src, e))
      or
      (sb != eb and blockReaches(sb, eb))
    ) and
    (
      (eb = kb and afterInBlock(e, snk))
      or
      (eb != kb and blockReachesOrSame(eb, kb))
    )
  )
}

private predicate boolConvOfVar(Expr e, Variable v) {
  accessVar(e, v)
  or
  exists(FunctionCall c |
    e = c and
    c.getTarget().getName() = "operator bool" and
    accessVar(c.getQualifier(), v)
  )
}

private predicate nullTestCond(Expr cond, Variable v) {
  exists(NotExpr n |
    cond = n and
    boolConvOfVar(n.getOperand(), v)
  )
}

private predicate nonNullTestCond(Expr cond, Variable v) {
  boolConvOfVar(cond, v)
}

private predicate negativeExitingGuard(Variable v, Expr src, Expr snk) {
  exists(IfStmt ifs, Expr cond, BasicBlock cb, BasicBlock thenBb, BasicBlock kb |
    ifs.getCondition() = cond and
    nullTestCond(cond, v) and
    cb = cond.getBasicBlock() and
    thenBb = ifs.getThen().getBasicBlock() and
    kb = snk.getBasicBlock() and
    blockReachesOrSame(src.getBasicBlock(), cb) and
    bbDominatesOrSame(cb, kb) and
    not blockReachesOrSame(thenBb, kb)
  )
}

private predicate positiveGuard(Variable v, Expr src, Expr snk) {
  exists(IfStmt ifs, Expr cond, BasicBlock cb, BasicBlock thenBb, BasicBlock kb |
    ifs.getCondition() = cond and
    nonNullTestCond(cond, v) and
    cb = cond.getBasicBlock() and
    thenBb = ifs.getThen().getBasicBlock() and
    kb = snk.getBasicBlock() and
    blockReachesOrSame(src.getBasicBlock(), cb) and
    bbDominatesOrSame(cb, kb) and
    blockReachesOrSame(thenBb, kb) and
    exists(BasicBlock alt |
      cb.getASuccessor() = alt and
      alt != thenBb and
      not blockReachesOrSame(alt, kb)
    )
  )
}

private predicate guardSuppresses(Variable v, Expr src, Expr snk) {
  negativeExitingGuard(v, src, snk)
  or
  positiveGuard(v, src, snk)
}

private predicate siteCandidateVar(Expr src, Expr snk, string slotName, Variable v) {
  exists(FunctionCall m |
    moveVar(m, v) and
    uniquePtrType(v.getType()) and
    derefOfVar(v, snk) and
    src = m and
    slotName = "std_move_transfer"
  )
  or
  exists(FunctionCall m, FunctionCall outer, int idx |
    moveVar(m, v) and
    uniquePtrType(v.getType()) and
    outer.getArgument(idx) = m and
    byValueUniquePtrParam(outer, idx) and
    derefOfVar(v, snk) and
    src = outer and
    slotName = "by_value_move_call"
  )
  or
  exists(FunctionCall c, int idx |
    customMoveConsumeCall(c, idx) and
    argMoveOrAccess(c.getArgument(idx), v) and
    uniquePtrType(v.getType()) and
    derefOfVar(v, snk) and
    src = c and
    slotName = "contract_move_consume"
  )
}

predicate site(Expr src, Expr snk, string slotName) {
  exists(Variable v |
    siteCandidateVar(src, snk, slotName, v) and
    src.getEnclosingFunction() = snk.getEnclosingFunction() and
    userFunc(src.getEnclosingFunction())
  )
}

predicate alert(Expr src, Expr snk) {
  exists(Variable v, string slotName |
    siteCandidateVar(src, snk, slotName, v) and
    src.getEnclosingFunction() = snk.getEnclosingFunction() and
    userFunc(src.getEnclosingFunction()) and
    reachable(src, snk) and
    not reinitBetween(v, src, snk) and
    not guardSuppresses(v, src, snk)
  )
}

predicate gap(Expr src, Expr snk) {
  site(src, snk, _) and
  not alert(src, snk)
}
